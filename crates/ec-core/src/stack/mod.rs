pub mod stream;

use crate::error::{Result, EcError};
use crate::stack::stream::{TcpStreamShared, VpnTcpStream, VpnUdpSocket, STREAM_BUF_CAP};
use parking_lot::Mutex;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::socket::udp::{
    self, PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tracing::{debug, trace, warn};

const VPN_MTU: usize = 1400;
const TCP_SOCKET_BUF_SIZE: usize = 65536;
const UDP_META_SLOTS: usize = 64;
const UDP_PAYLOAD_BUF_SIZE: usize = 65536;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Live counters exposed to the Desktop UI and CLI status view.
#[derive(Debug, Default)]
pub struct StackStats {
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub packets_tx: AtomicU64,
    pub packets_rx: AtomicU64,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub total_tcp_conns: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct StatsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub active_tcp: u64,
    pub active_udp: u64,
    pub total_tcp_conns: u64,
}

impl StackStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            packets_tx: self.packets_tx.load(Ordering::Relaxed),
            packets_rx: self.packets_rx.load(Ordering::Relaxed),
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
            total_tcp_conns: self.total_tcp_conns.load(Ordering::Relaxed),
        }
    }
}

enum StackCommand {
    DialTcp {
        target: SocketAddrV4,
        reply: oneshot::Sender<Result<VpnTcpStream>>,
    },
    DialUdp {
        target: SocketAddrV4,
        reply: oneshot::Sender<Result<VpnUdpSocket>>,
    },
}

/// Handle to the pure-Rust userspace `smoltcp` TCP/IP stack.
///
/// Completely bypasses the OS network stack — creates NO virtual NIC / TUN device,
/// modifies NO routing tables, and requires NO root/administrator privileges.
#[derive(Clone)]
pub struct VpnStack {
    client_ip: Ipv4Addr,
    cmd_tx: mpsc::Sender<StackCommand>,
    reactor_wake: Arc<Notify>,
    stats: Arc<StackStats>,
}

impl VpnStack {
    /// Start the userspace `smoltcp` stack reactor.
    ///
    /// - `inbound_rx`: raw IPv4 packets received from the Sangfor L3IP tunnel (`RecvConn`).
    /// - `outbound_tx`: raw IPv4 packets produced by `smoltcp` to send via Sangfor L3IP (`SendConn`).
    pub fn start(
        client_ip: Ipv4Addr,
        inbound_rx: mpsc::Receiver<Vec<u8>>,
        outbound_tx: mpsc::Sender<Vec<u8>>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let reactor_wake = Arc::new(Notify::new());
        let stats = Arc::new(StackStats::default());

        let reactor_wake_clone = reactor_wake.clone();
        let stats_clone = stats.clone();

        tokio::spawn(async move {
            run_reactor(
                client_ip,
                inbound_rx,
                outbound_tx,
                cmd_rx,
                reactor_wake_clone,
                stats_clone,
                shutdown_rx,
            )
            .await;
        });

        Self {
            client_ip,
            cmd_tx,
            reactor_wake,
            stats,
        }
    }

    pub fn client_ip(&self) -> Ipv4Addr {
        self.client_ip
    }

    pub fn stats(&self) -> Arc<StackStats> {
        self.stats.clone()
    }

    pub async fn dial_tcp(&self, target: SocketAddrV4) -> Result<VpnTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::DialTcp {
                target,
                reply: reply_tx,
            })
            .await
            .map_err(|_| EcError::Stack("userspace TCP/IP stack stopped".into()))?;
        self.reactor_wake.notify_one();

        tokio::time::timeout(CONNECT_TIMEOUT, reply_rx)
            .await
            .map_err(|_| EcError::Stack(format!("VPN TCP connect to {target} timed out")))?
            .map_err(|_| EcError::Stack(format!("VPN TCP connect to {target} cancelled")))?
    }

    pub async fn dial_udp(&self, target: SocketAddrV4) -> Result<VpnUdpSocket> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::DialUdp {
                target,
                reply: reply_tx,
            })
            .await
            .map_err(|_| EcError::Stack("userspace TCP/IP stack stopped".into()))?;
        self.reactor_wake.notify_one();

        reply_rx
            .await
            .map_err(|_| EcError::Stack(format!("VPN UDP open to {target} cancelled")))?
    }
}

struct ManagedTcp {
    handle: SocketHandle,
    target: SocketAddrV4,
    shared: Arc<Mutex<TcpStreamShared>>,
    pending_connect: Option<oneshot::Sender<Result<VpnTcpStream>>>,
    created_at: Instant,
    closed_at: Option<Instant>,
}

struct ManagedUdp {
    handle: SocketHandle,
    target: IpEndpoint,
    app_tx_rx: mpsc::Receiver<Vec<u8>>,
    app_rx_tx: mpsc::Sender<Vec<u8>>,
}

struct ChannelDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl ChannelDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct ChannelRxToken(Vec<u8>);

impl RxToken for ChannelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for ChannelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken;
    type TxToken<'a> = ChannelTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((ChannelRxToken(pkt), ChannelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = VPN_MTU;
        caps
    }
}

struct EphemeralPortAlloc {
    next: u16,
}

impl EphemeralPortAlloc {
    fn new() -> Self {
        Self { next: 40000 }
    }

    fn alloc(&mut self) -> u16 {
        let p = self.next;
        self.next = if self.next >= 60999 {
            40000
        } else {
            self.next + 1
        };
        p
    }
}

async fn run_reactor(
    client_ip: Ipv4Addr,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<StackCommand>,
    reactor_wake: Arc<Notify>,
    stats: Arc<StackStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let start_time = Instant::now();
    let now_smol = || -> SmolInstant {
        SmolInstant::from_micros(start_time.elapsed().as_micros() as i64)
    };

    let mut device = ChannelDevice::new();
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut device, now_smol());
    let oct = client_ip.octets();
    let smol_ip = Ipv4Address::new(oct[0], oct[1], oct[2], oct[3]);

    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::Ipv4(smol_ip), 32))
            .expect("add client IP to smoltcp");
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_entries: Vec<ManagedTcp> = Vec::new();
    let mut udp_entries: Vec<ManagedUdp> = Vec::new();
    let mut ports = EphemeralPortAlloc::new();

    debug!(%client_ip, mtu = VPN_MTU, "userspace smoltcp TCP/IP stack started");

    loop {
        // 1. Drain commands
        while let Ok(cmd) = cmd_rx.try_recv() {
            handle_command(
                cmd,
                &mut iface,
                &mut sockets,
                &mut tcp_entries,
                &mut udp_entries,
                &mut ports,
                &reactor_wake,
                &stats,
            );
        }

        // 2. Drain inbound L3 IPv4 packets (split coalesced IPv4 packets if any)
        while let Ok(raw) = inbound_rx.try_recv() {
            for pkt in split_ipv4_packets(&raw) {
                stats.packets_rx.fetch_add(1, Ordering::Relaxed);
                stats.bytes_rx.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                device.rx_queue.push_back(pkt);
            }
        }

        // 3. Pump userspace TCP/IP stack & socket bridges
        for _ in 0..8 {
            pump_sockets(&mut sockets, &mut tcp_entries, &mut udp_entries, &stats);
            let ts = now_smol();
            let progressed = iface.poll(ts, &mut device, &mut sockets);
            pump_sockets(&mut sockets, &mut tcp_entries, &mut udp_entries, &stats);

            // Flush outbound IPv4 packets to Sangfor L3 sender
            while let Some(pkt) = device.tx_queue.pop_front() {
                stats.packets_tx.fetch_add(1, Ordering::Relaxed);
                stats.bytes_tx.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                if outbound_tx.try_send(pkt.clone()).is_err() {
                    // Backpressure: await send if channel full
                    if outbound_tx.send(pkt).await.is_err() {
                        debug!("L3 outbound channel closed, exiting smoltcp reactor");
                        return;
                    }
                }
            }

            if matches!(progressed, smoltcp::iface::PollResult::None) && device.rx_queue.is_empty() {
                break;
            }
        }

        // 4. Compute next poll deadline
        let delay = iface
            .poll_delay(now_smol(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or_else(|| {
                if tcp_entries.is_empty() && udp_entries.is_empty() {
                    Duration::from_secs(1)
                } else {
                    Duration::from_millis(50)
                }
            })
            .min(Duration::from_millis(250));

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    debug!("smoltcp reactor received shutdown signal");
                    break;
                }
            }
            maybe_pkt = inbound_rx.recv() => {
                match maybe_pkt {
                    Some(raw) => {
                        for pkt in split_ipv4_packets(&raw) {
                            stats.packets_rx.fetch_add(1, Ordering::Relaxed);
                            stats.bytes_rx.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                            device.rx_queue.push_back(pkt);
                        }
                    }
                    None => {
                        debug!("L3 inbound channel closed, exiting smoltcp reactor");
                        break;
                    }
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                if let Some(cmd) = maybe_cmd {
                    handle_command(
                        cmd,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_entries,
                        &mut udp_entries,
                        &mut ports,
                        &reactor_wake,
                        &stats,
                    );
                } else {
                    break;
                }
            }
            _ = reactor_wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }
    }

    // Wake any lingering streams on shutdown
    for entry in tcp_entries {
        let mut g = entry.shared.lock();
        g.peer_reset = true;
        g.rx_eof = true;
        if let Some(w) = g.rx_waker.take() {
            w.wake();
        }
        if let Some(w) = g.tx_waker.take() {
            w.wake();
        }
    }
    stats.active_tcp.store(0, Ordering::Relaxed);
    stats.active_udp.store(0, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn handle_command(
    cmd: StackCommand,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut Vec<ManagedTcp>,
    udp_entries: &mut Vec<ManagedUdp>,
    ports: &mut EphemeralPortAlloc,
    reactor_wake: &Arc<Notify>,
    stats: &Arc<StackStats>,
) {
    match cmd {
        StackCommand::DialTcp { target, reply } => {
            let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]);
            let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_SIZE]);
            let mut socket = TcpSocket::new(rx_buf, tx_buf);
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
            socket.set_nagle_enabled(false);

            let local_port = ports.alloc();
            let o = target.ip().octets();
            let remote = IpEndpoint::new(IpAddress::v4(o[0], o[1], o[2], o[3]), target.port());

            if let Err(e) = socket.connect(iface.context(), remote, local_port) {
                let _ = reply.send(Err(EcError::Stack(format!(
                    "smoltcp TCP connect({target}) error: {e:?}"
                ))));
                return;
            }

            let handle = sockets.add(socket);
            let shared = Arc::new(Mutex::new(TcpStreamShared::new(reactor_wake.clone())));
            stats.total_tcp_conns.fetch_add(1, Ordering::Relaxed);
            tcp_entries.push(ManagedTcp {
                handle,
                target,
                shared,
                pending_connect: Some(reply),
                created_at: Instant::now(),
                closed_at: None,
            });
            stats
                .active_tcp
                .store(tcp_entries.len() as u64, Ordering::Relaxed);
            trace!(%target, local_port, "initiated userspace TCP SYN");
        }
        StackCommand::DialUdp { target, reply } => {
            let rx_buf = UdpPacketBuffer::new(
                vec![UdpPacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_PAYLOAD_BUF_SIZE],
            );
            let tx_buf = UdpPacketBuffer::new(
                vec![UdpPacketMetadata::EMPTY; UDP_META_SLOTS],
                vec![0u8; UDP_PAYLOAD_BUF_SIZE],
            );
            let mut socket = UdpSocket::new(rx_buf, tx_buf);
            let local_port = ports.alloc();
            if let Err(e) = socket.bind(local_port) {
                let _ = reply.send(Err(EcError::Stack(format!(
                    "smoltcp UDP bind({local_port}) error: {e:?}"
                ))));
                return;
            }

            let handle = sockets.add(socket);
            let o = target.ip().octets();
            let remote = IpEndpoint::new(IpAddress::v4(o[0], o[1], o[2], o[3]), target.port());
            let (app_tx_tx, app_tx_rx) = mpsc::channel(64);
            let (app_rx_tx, app_rx_rx) = mpsc::channel(64);
            let udp_handle = VpnUdpSocket::new(target, app_tx_tx, app_rx_rx, reactor_wake.clone());
            udp_entries.push(ManagedUdp {
                handle,
                target: remote,
                app_tx_rx,
                app_rx_tx,
            });
            stats
                .active_udp
                .store(udp_entries.len() as u64, Ordering::Relaxed);
            let _ = reply.send(Ok(udp_handle));
        }
    }
}

fn pump_sockets(
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut Vec<ManagedTcp>,
    udp_entries: &mut Vec<ManagedUdp>,
    stats: &Arc<StackStats>,
) {
    let mut tcp_remove = Vec::new();
    for (idx, entry) in tcp_entries.iter_mut().enumerate() {
        let socket = sockets.get_mut::<TcpSocket>(entry.handle);
        let state = socket.state();

        // 1. Handle pending connect handshake
        if entry.pending_connect.is_some() {
            if matches!(
                state,
                tcp::State::Established | tcp::State::CloseWait
            ) {
                let reply = entry.pending_connect.take().unwrap();
                let stream = VpnTcpStream::new(entry.shared.clone(), entry.target);
                let _ = reply.send(Ok(stream));
            } else if state == tcp::State::Closed
                || entry.created_at.elapsed() > CONNECT_TIMEOUT
            {
                let reply = entry.pending_connect.take().unwrap();
                let _ = reply.send(Err(EcError::Stack(format!(
                    "VPN TCP connect to {} failed (state={:?})",
                    entry.target, state
                ))));
                socket.abort();
                tcp_remove.push(idx);
                continue;
            } else {
                continue;
            }
        }

        let mut g = entry.shared.lock();
        let mut wake_rx = false;
        let mut wake_tx = false;

        // 2. Application -> smoltcp TX
        while socket.can_send() && !g.tx_buf.is_empty() {
            let (first, _) = g.tx_buf.as_slices();
            match socket.send_slice(first) {
                Ok(n) if n > 0 => {
                    g.tx_buf.drain(..n);
                    wake_tx = true;
                }
                _ => break,
            }
        }

        // Half-close when app shuts down write half and all buffered bytes are sent
        if g.tx_shutdown && g.tx_buf.is_empty() && socket.may_send() {
            socket.close();
        }

        // 3. smoltcp -> Application RX (with automatic TCP window backpressure!)
        while socket.can_recv() {
            let avail = STREAM_BUF_CAP.saturating_sub(g.rx_buf.len());
            if avail == 0 {
                break;
            }
            let received = socket.recv(|data| {
                let take = data.len().min(avail);
                g.rx_buf.extend(&data[..take]);
                (take, take)
            });
            match received {
                Ok(n) if n > 0 => wake_rx = true,
                _ => break,
            }
        }

        // 4. Propagate remote FIN / RST
        if !socket.may_recv() && !socket.can_recv() && !g.rx_eof {
            g.rx_eof = true;
            wake_rx = true;
        }
        if state == tcp::State::Closed {
            if !g.rx_eof {
                g.rx_eof = true;
                g.peer_reset = true;
                wake_rx = true;
                wake_tx = true;
            }
            if entry.closed_at.is_none() {
                entry.closed_at = Some(Instant::now());
            }
        }

        let app_dropped = g.app_dropped;
        let tx_empty = g.tx_buf.is_empty();
        if wake_rx {
            if let Some(w) = g.rx_waker.take() {
                w.wake();
            }
        }
        if wake_tx {
            if let Some(w) = g.tx_waker.take() {
                w.wake();
            }
        }
        drop(g);

        // 5. Reap closed or fully dropped sockets
        let should_remove = if app_dropped {
            if state == tcp::State::Closed || state == tcp::State::TimeWait {
                true
            } else if tx_empty && !socket.may_send() {
                // Allow FIN to flush briefly, or abort if peer unresponsive
                entry
                    .closed_at
                    .get_or_insert_with(Instant::now)
                    .elapsed()
                    > Duration::from_secs(2)
            } else {
                false
            }
        } else {
            false
        };

        if should_remove {
            if state != tcp::State::Closed {
                socket.abort();
            }
            tcp_remove.push(idx);
        }
    }

    for idx in tcp_remove.into_iter().rev() {
        let entry = tcp_entries.swap_remove(idx);
        sockets.remove(entry.handle);
    }

    // Pump UDP sockets
    let mut udp_remove = Vec::new();
    for (idx, entry) in udp_entries.iter_mut().enumerate() {
        let socket = sockets.get_mut::<UdpSocket>(entry.handle);

        // App -> smoltcp UDP send
        let mut disconnected = false;
        while socket.can_send() {
            match entry.app_tx_rx.try_recv() {
                Ok(payload) => {
                    let meta = udp::UdpMetadata::from(entry.target);
                    if let Err(e) = socket.send_slice(&payload, meta) {
                        warn!(error = ?e, "smoltcp UDP send_slice failed");
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        // smoltcp -> App UDP recv
        while socket.can_recv() {
            match socket.recv() {
                Ok((data, _meta)) => {
                    if entry.app_rx_tx.try_send(data.to_vec()).is_err() {
                        if entry.app_rx_tx.is_closed() {
                            disconnected = true;
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        if disconnected || entry.app_rx_tx.is_closed() {
            udp_remove.push(idx);
        }
    }

    for idx in udp_remove.into_iter().rev() {
        let entry = udp_entries.swap_remove(idx);
        sockets.remove(entry.handle);
    }

    stats
        .active_tcp
        .store(tcp_entries.len() as u64, Ordering::Relaxed);
    stats
        .active_udp
        .store(udp_entries.len() as u64, Ordering::Relaxed);
}

/// Split one or more concatenated raw IPv4 packets cleanly using the IPv4 Total Length field.
pub fn split_ipv4_packets(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    let mut offset = 0usize;
    while offset + 20 <= buf.len() {
        let version = buf[offset] >> 4;
        if version != 4 {
            // Fallback: deliver whole buffer if non-standard
            if offset == 0 {
                packets.push(buf.to_vec());
            }
            break;
        }
        let total_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        if total_len < 20 || offset + total_len > buf.len() {
            if offset == 0 {
                packets.push(buf.to_vec());
            }
            break;
        }
        packets.push(buf[offset..offset + total_len].to_vec());
        offset += total_len;
    }
    packets
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// End-to-end test proving our pure-Rust userspace `smoltcp` TCP & UDP stack works
    /// without ANY OS TUN device or root privileges, by connecting two `smoltcp` stacks
    /// back-to-back over in-memory channels!
    #[tokio::test]
    async fn userspace_smoltcp_tcp_and_udp_end_to_end() {
        let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(256);
        let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_ip = Ipv4Addr::new(10, 99, 0, 2);
        let server_ip = Ipv4Addr::new(10, 99, 0, 1);

        let client_stack = VpnStack::start(client_ip, s2c_rx, c2s_tx, shutdown_rx);

        // Spawn a mock campus server running its own smoltcp stack on 10.99.0.1:8080 (TCP) and :5353 (UDP)
        let server_task = tokio::spawn(async move {
            let start = Instant::now();
            let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
            let mut dev = ChannelDevice::new();
            let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now());
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::v4(10, 99, 0, 1), 32))
                    .unwrap();
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

            let mut sockets = SocketSet::new(vec![]);
            let mut tcp_sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 16384]),
                TcpSocketBuffer::new(vec![0u8; 16384]),
            );
            tcp_sock.listen(8080).unwrap();
            let tcp_h = sockets.add(tcp_sock);

            let mut udp_sock = UdpSocket::new(
                UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 16], vec![0u8; 4096]),
                UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 16], vec![0u8; 4096]),
            );
            udp_sock.bind(5353).unwrap();
            let udp_h = sockets.add(udp_sock);

            let mut tcp_replied = false;
            let mut udp_replied = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                while let Ok(pkt) = c2s_rx.try_recv() {
                    dev.rx_queue.push_back(pkt);
                }
                iface.poll(now(), &mut dev, &mut sockets);

                // TCP echo
                let ts = sockets.get_mut::<TcpSocket>(tcp_h);
                if ts.can_recv() && !tcp_replied {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = ts.recv_slice(&mut buf) {
                        if n > 0 {
                            ts.send_slice(&buf[..n]).unwrap();
                            ts.close();
                            tcp_replied = true;
                        }
                    }
                }

                // UDP echo
                let us = sockets.get_mut::<UdpSocket>(udp_h);
                if us.can_recv() && !udp_replied {
                    if let Ok((data, meta)) = us.recv() {
                        let copy = data.to_vec();
                        us.send_slice(&copy, meta).unwrap();
                        udp_replied = true;
                    }
                }

                iface.poll(now(), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s2c_tx.send(pkt).await;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        // 1. Test TCP roundtrip through userspace smoltcp
        let mut tcp = client_stack
            .dial_tcp(SocketAddrV4::new(server_ip, 8080))
            .await
            .unwrap();
        tcp.write_all(b"hello vpn intranet!").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut echo = Vec::new();
        tcp.read_to_end(&mut echo).await.unwrap();
        assert_eq!(echo, b"hello vpn intranet!");

        // 2. Test UDP roundtrip through userspace smoltcp
        let mut udp = client_stack
            .dial_udp(SocketAddrV4::new(server_ip, 5353))
            .await
            .unwrap();
        udp.send(b"dns-query-ping").await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"dns-query-ping");

        let _ = shutdown_tx.send(true);
        server_task.abort();
    }
}
