use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use ec_core::dialer::SplitDialer;
use ec_core::protocol::resources::{DomainResourceIndex, IpResource, IpResourceIndex, ResourceProto};
use ec_core::proxy::http::serve_http_proxy;
use ec_core::proxy::socks5::{serve_socks5, SocksAuth};
use ec_core::resolve::TunnelResolver;
use ec_core::stack::VpnStack;

struct TestDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct TestRx(Vec<u8>);
impl RxToken for TestRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TestTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for TestTx<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for TestDev {
    type RxToken<'a> = TestRx;
    type TxToken<'a> = TestTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((TestRx(p), TestTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TestTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1400;
        c
    }
}

fn free_loopback_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// Spawns a mock campus server on virtual IP 10.99.0.1:8080 connected back-to-back
/// to our `VpnStack` over in-memory channels, then verifies:
/// 1. SOCKS5 CONNECT to campus IP traverses `smoltcp` and receives echo
/// 2. HTTP CONNECT to campus IP traverses `smoltcp` and receives echo
/// 3. Client-side ACL refuses unauthorized IP when `proxy_all = true`
#[tokio::test]
async fn socks5_and_http_proxy_end_to_end_over_smoltcp() {
    let (c2s_tx, mut c2s_rx) = mpsc::channel::<Vec<u8>>(256);
    let (s2c_tx, s2c_rx) = mpsc::channel::<Vec<u8>>(256);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let stack = VpnStack::start(
        Ipv4Addr::new(10, 99, 0, 2),
        s2c_rx,
        c2s_tx,
        shutdown_rx.clone(),
    );

    // Mock campus echo server on 10.99.0.1:8080 (supports 2 sequential connections)
    let server_task = tokio::spawn(async move {
        let start = Instant::now();
        let now = || SmolInstant::from_micros(start.elapsed().as_micros() as i64);
        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now());
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(10, 99, 0, 1), 32))
                .unwrap();
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut handles = Vec::new();
        for _ in 0..2 {
            let mut s = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 8192]),
                TcpSocketBuffer::new(vec![0u8; 8192]),
            );
            s.listen(8080).unwrap();
            handles.push((sockets.add(s), false));
        }

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            while let Ok(pkt) = c2s_rx.try_recv() {
                dev.rx.push_back(pkt);
            }
            iface.poll(now(), &mut dev, &mut sockets);
            for (h, done) in &mut handles {
                let s = sockets.get_mut::<TcpSocket>(*h);
                if !*done && s.can_recv() {
                    let mut buf = [0u8; 128];
                    if let Ok(n) = s.recv_slice(&mut buf) {
                        if n > 0 {
                            let mut resp = b"CAMPUS:".to_vec();
                            resp.extend_from_slice(&buf[..n]);
                            let _ = s.send_slice(&resp);
                            s.close();
                            *done = true;
                        }
                    }
                }
            }
            iface.poll(now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                let _ = s2c_tx.send(pkt).await;
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
    });

    // Whitelist ONLY 10.99.0.0/24 (and enable proxy_all to verify client-side ACL denial!)
    let ip_index = Arc::new(IpResourceIndex::new(vec![IpResource {
        ip_min: Ipv4Addr::new(10, 99, 0, 1),
        ip_max: Ipv4Addr::new(10, 99, 0, 254),
        port_min: 1,
        port_max: 65535,
        protocol: ResourceProto::All,
    }]));
    let domain_index = Arc::new(DomainResourceIndex::new(HashMap::new()));
    let resolver = Arc::new(TunnelResolver::new(
        stack.clone(),
        None,
        None,
        60,
        domain_index,
        HashMap::new(),
    ));
    let dialer = Arc::new(SplitDialer::new(
        stack.clone(),
        resolver,
        ip_index,
        true,
        true, // proxy_all=true -> forces ACL check on non-whitelisted IPs
        "",
    ));

    let socks_port = free_loopback_port();
    let http_port = free_loopback_port();
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let http_addr = format!("127.0.0.1:{http_port}");

    tokio::spawn(serve_socks5(
        socks_addr.clone(),
        dialer.clone(),
        SocksAuth::default(),
        shutdown_rx.clone(),
    ));
    tokio::spawn(serve_http_proxy(
        http_addr.clone(),
        dialer.clone(),
        shutdown_rx.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 1. Test SOCKS5 CONNECT to whitelisted campus server 10.99.0.1:8080
    {
        let mut s = TcpStream::connect(&socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);

        // CONNECT 10.99.0.1:8080
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 10, 99, 0, 1];
        req.extend_from_slice(&8080u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT should succeed");

        s.write_all(b"via-socks5").await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"CAMPUS:via-socks5");
    }

    // 2. Test HTTP CONNECT to whitelisted campus server 10.99.0.1:8080
    {
        let mut s = TcpStream::connect(&http_addr).await.unwrap();
        s.write_all(b"CONNECT 10.99.0.1:8080 HTTP/1.1\r\nHost: 10.99.0.1:8080\r\n\r\n")
            .await
            .unwrap();
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while !hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).await.unwrap();
            hdr.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hdr).contains("200 OK"));

        s.write_all(b"via-http-connect").await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"CAMPUS:via-http-connect");
    }

    // 3. Test client-side ACL blocks non-whitelisted destination 8.8.8.8:80 (SOCKS5 code 0x02)
    {
        let mut s = TcpStream::connect(&socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8];
        req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x02, "SOCKS5 should reject non-whitelisted destination with ACL denied (0x02)");
    }

    let stats = stack.stats().snapshot();
    assert!(stats.bytes_tx > 0 && stats.bytes_rx > 0);
    assert_eq!(stats.total_tcp_conns, 2);

    let _ = shutdown_tx.send(true);
    server_task.abort();
}
