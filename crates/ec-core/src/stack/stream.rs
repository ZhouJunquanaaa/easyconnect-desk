use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

pub const STREAM_BUF_CAP: usize = 128 * 1024;

/// Shared lock-free-friendly ring buffer bridge between an async `VpnTcpStream`
/// and the single-threaded `smoltcp` userspace TCP/IP reactor.
pub(crate) struct TcpStreamShared {
    pub rx_buf: VecDeque<u8>,
    pub tx_buf: VecDeque<u8>,
    pub rx_waker: Option<Waker>,
    pub tx_waker: Option<Waker>,
    pub rx_eof: bool,
    pub tx_shutdown: bool,
    pub peer_reset: bool,
    pub app_dropped: bool,
    pub reactor_wake: Arc<Notify>,
}

impl TcpStreamShared {
    pub fn new(reactor_wake: Arc<Notify>) -> Self {
        Self {
            rx_buf: VecDeque::with_capacity(16 * 1024),
            tx_buf: VecDeque::with_capacity(16 * 1024),
            rx_waker: None,
            tx_waker: None,
            rx_eof: false,
            tx_shutdown: false,
            peer_reset: false,
            app_dropped: false,
            reactor_wake,
        }
    }
}

/// Async TCP stream backed entirely by our userspace `smoltcp` TCP/IP stack (zero TUN/NIC!).
pub struct VpnTcpStream {
    shared: Arc<Mutex<TcpStreamShared>>,
    peer_addr: SocketAddrV4,
}

impl VpnTcpStream {
    pub(crate) fn new(shared: Arc<Mutex<TcpStreamShared>>, peer_addr: SocketAddrV4) -> Self {
        Self { shared, peer_addr }
    }

    pub fn peer_addr(&self) -> SocketAddrV4 {
        self.peer_addr
    }
}

impl AsyncRead for VpnTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut guard = self.shared.lock();
        if !guard.rx_buf.is_empty() {
            let to_read = buf.remaining().min(guard.rx_buf.len());
            let (first, second) = guard.rx_buf.as_slices();
            let n1 = to_read.min(first.len());
            buf.put_slice(&first[..n1]);
            if n1 < to_read {
                let n2 = to_read - n1;
                buf.put_slice(&second[..n2]);
            }
            guard.rx_buf.drain(..to_read);
            let wake = guard.reactor_wake.clone();
            drop(guard);
            wake.notify_one();
            return Poll::Ready(Ok(()));
        }
        if guard.rx_eof {
            return Poll::Ready(Ok(()));
        }
        if guard.peer_reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "VPN TCP connection reset by peer",
            )));
        }
        guard.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for VpnTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut guard = self.shared.lock();
        if guard.peer_reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VPN TCP connection closed",
            )));
        }
        if guard.tx_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write half shut down",
            )));
        }
        let space = STREAM_BUF_CAP.saturating_sub(guard.tx_buf.len());
        if space == 0 {
            guard.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = space.min(buf.len());
        guard.tx_buf.extend(&buf[..n]);
        let wake = guard.reactor_wake.clone();
        drop(guard);
        wake.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wake = self.shared.lock().reactor_wake.clone();
        wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wake = {
            let mut guard = self.shared.lock();
            guard.tx_shutdown = true;
            guard.reactor_wake.clone()
        };
        wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for VpnTcpStream {
    fn drop(&mut self) {
        let wake = {
            let mut guard = self.shared.lock();
            guard.app_dropped = true;
            guard.tx_shutdown = true;
            guard.reactor_wake.clone()
        };
        wake.notify_one();
    }
}

/// Async connected UDP socket backed by our userspace `smoltcp` stack.
pub struct VpnUdpSocket {
    peer_addr: SocketAddrV4,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    reactor_wake: Arc<Notify>,
}

impl VpnUdpSocket {
    pub(crate) fn new(
        peer_addr: SocketAddrV4,
        tx: mpsc::Sender<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
        reactor_wake: Arc<Notify>,
    ) -> Self {
        Self {
            peer_addr,
            tx,
            rx,
            reactor_wake,
        }
    }

    pub fn peer_addr(&self) -> SocketAddrV4 {
        self.peer_addr
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<usize> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "VPN UDP socket closed"))?;
        self.reactor_wake.notify_one();
        Ok(data.len())
    }

    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "VPN UDP socket closed"))
    }
}

impl Drop for VpnUdpSocket {
    fn drop(&mut self) {
        self.reactor_wake.notify_one();
    }
}
