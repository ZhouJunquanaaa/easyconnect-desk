use crate::error::{Result, EcError};
use crate::protocol::resources::{IpResourceIndex, ResourceProto};
use crate::resolve::TunnelResolver;
use crate::stack::stream::VpnTcpStream;
use crate::stack::VpnStack;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Unified async TCP stream returned by `SplitDialer` — either routed through the
/// userspace `smoltcp` VPN tunnel OR directly via OS/upstream proxy (which Clash TUN
/// transparently handles for non-campus traffic!).
pub enum RoutedStream {
    Vpn(VpnTcpStream),
    Direct(TcpStream),
}

impl AsyncRead for RoutedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            RoutedStream::Vpn(s) => Pin::new(s).poll_read(cx, buf),
            RoutedStream::Direct(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RoutedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            RoutedStream::Vpn(s) => Pin::new(s).poll_write(cx, buf),
            RoutedStream::Direct(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            RoutedStream::Vpn(s) => Pin::new(s).poll_flush(cx),
            RoutedStream::Direct(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            RoutedStream::Vpn(s) => Pin::new(s).poll_shutdown(cx),
            RoutedStream::Direct(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone)]
enum DirectProxy {
    None,
    Http(String),
    Socks5(String),
}

/// Split-tunnel router that decides whether a destination should traverse the Sangfor
/// userspace VPN stack or go direct / upstream proxy, with client-side ACL enforcement.
pub struct SplitDialer {
    stack: VpnStack,
    resolver: Arc<TunnelResolver>,
    ip_index: Arc<IpResourceIndex>,
    has_ip_whitelist: bool,
    proxy_all: bool,
    direct_proxy: DirectProxy,
}

impl SplitDialer {
    pub fn new(
        stack: VpnStack,
        resolver: Arc<TunnelResolver>,
        ip_index: Arc<IpResourceIndex>,
        has_ip_whitelist: bool,
        proxy_all: bool,
        dial_direct_proxy: &str,
    ) -> Self {
        let direct_proxy = parse_direct_proxy(dial_direct_proxy);
        Self {
            stack,
            resolver,
            ip_index,
            has_ip_whitelist,
            proxy_all,
            direct_proxy,
        }
    }

    pub fn stack(&self) -> &VpnStack {
        &self.stack
    }

    pub fn resolver(&self) -> &Arc<TunnelResolver> {
        &self.resolver
    }

    /// Dial a destination (`host` can be either a domain name or an IP literal).
    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<RoutedStream> {
        let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');

        // Fast path: IP literal
        if let Ok(ip) = IpAddr::from_str(clean_host) {
            return self.dial_tcp_ip(ip, port, None, None).await;
        }

        // Domain resolution via campus tunnel resolver
        let outcome = match self.resolver.resolve(clean_host).await {
            Ok(o) => o,
            Err(e) => {
                debug!(host = clean_host, error = %e, "tunnel resolve failed, dialing direct by hostname");
                return self.dial_direct_host(clean_host, port).await;
            }
        };

        self.dial_tcp_ip(
            outcome.ip,
            port,
            Some(clean_host),
            outcome.matched_domain_rules.as_deref(),
        )
        .await
    }

    async fn dial_tcp_ip(
        &self,
        ip: IpAddr,
        port: u16,
        original_host: Option<&str>,
        matched_domain_rules: Option<&[crate::protocol::resources::DomainResource]>,
    ) -> Result<RoutedStream> {
        let IpAddr::V4(v4) = ip else {
            return self
                .dial_direct_addr(SocketAddr::new(ip, port), original_host)
                .await;
        };

        let mut use_vpn = self.proxy_all;
        let mut matched_resource = false;

        if let Some(rules) = matched_domain_rules {
            if rules.iter().any(|r| {
                matches!(r.protocol, ResourceProto::All | ResourceProto::Tcp)
                    && r.port_min <= port
                    && port <= r.port_max
            }) {
                use_vpn = true;
                matched_resource = true;
            }
        }

        if !matched_resource && self.ip_index.matches(v4, "tcp", port) {
            use_vpn = true;
            matched_resource = true;
        }

        // Client-side ACL guard: prevents Sangfor from killing the whole tunnel (cmd 0x08 SHUTDOWN)
        // when `proxy_all` is enabled for a destination not in the authorized resource list.
        if use_vpn && !matched_resource && self.has_ip_whitelist {
            warn!(target = %format!("{v4}:{port}"), "ACL denied: destination not in Sangfor whitelist");
            return Err(EcError::AclDenied(format!("{v4}:{port}")));
        }

        if use_vpn {
            info!(
                target = %format!("{v4}:{port}"),
                host = original_host.unwrap_or(""),
                "-> VPN tunnel"
            );
            let stream = self.stack.dial_tcp(SocketAddrV4::new(v4, port)).await?;
            Ok(RoutedStream::Vpn(stream))
        } else {
            debug!(
                target = %format!("{v4}:{port}"),
                host = original_host.unwrap_or(""),
                "-> DIRECT"
            );
            self.dial_direct_addr(SocketAddr::new(IpAddr::V4(v4), port), original_host)
                .await
        }
    }

    async fn dial_direct_addr(
        &self,
        addr: SocketAddr,
        original_host: Option<&str>,
    ) -> Result<RoutedStream> {
        match &self.direct_proxy {
            DirectProxy::Http(proxy_addr) => {
                let target = original_host
                    .map(|h| format!("{h}:{}", addr.port()))
                    .unwrap_or_else(|| addr.to_string());
                let s = dial_via_http_proxy(proxy_addr, &target).await?;
                Ok(RoutedStream::Direct(s))
            }
            DirectProxy::Socks5(proxy_addr) => {
                let s = if let Some(h) = original_host {
                    dial_via_socks5_proxy(proxy_addr, h, addr.port()).await?
                } else {
                    dial_via_socks5_proxy(proxy_addr, &addr.ip().to_string(), addr.port()).await?
                };
                Ok(RoutedStream::Direct(s))
            }
            DirectProxy::None => {
                let s = tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(addr))
                    .await
                    .map_err(|_| EcError::Proxy(format!("direct connect {addr} timed out")))??;
                let _ = s.set_nodelay(true);
                Ok(RoutedStream::Direct(s))
            }
        }
    }

    async fn dial_direct_host(&self, host: &str, port: u16) -> Result<RoutedStream> {
        match &self.direct_proxy {
            DirectProxy::Http(proxy_addr) => {
                let s = dial_via_http_proxy(proxy_addr, &format!("{host}:{port}")).await?;
                Ok(RoutedStream::Direct(s))
            }
            DirectProxy::Socks5(proxy_addr) => {
                let s = dial_via_socks5_proxy(proxy_addr, host, port).await?;
                Ok(RoutedStream::Direct(s))
            }
            DirectProxy::None => {
                let s =
                    tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
                        .await
                        .map_err(|_| {
                            EcError::Proxy(format!("direct connect {host}:{port} timed out"))
                        })??;
                let _ = s.set_nodelay(true);
                Ok(RoutedStream::Direct(s))
            }
        }
    }
}

fn parse_direct_proxy(raw: &str) -> DirectProxy {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DirectProxy::None;
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        return DirectProxy::Http(rest.trim_end_matches('/').to_string());
    }
    if let Some(rest) = trimmed
        .strip_prefix("socks5://")
        .or_else(|| trimmed.strip_prefix("socks://"))
    {
        return DirectProxy::Socks5(rest.trim_end_matches('/').to_string());
    }
    warn!(proxy = trimmed, "unsupported dial_direct_proxy scheme, ignoring");
    DirectProxy::None
}

async fn dial_via_http_proxy(proxy_addr: &str, target: &str) -> Result<TcpStream> {
    let mut stream = tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| EcError::Proxy(format!("HTTP upstream proxy {proxy_addr} timed out")))??;
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") && resp.len() < 4096 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(EcError::Proxy("upstream HTTP proxy closed early".into()));
        }
        resp.push(byte[0]);
    }
    let status_line = String::from_utf8_lossy(&resp);
    if !status_line.contains(" 200") {
        return Err(EcError::Proxy(format!(
            "upstream HTTP proxy rejected CONNECT {target}: {}",
            status_line.lines().next().unwrap_or("")
        )));
    }
    Ok(stream)
}

async fn dial_via_socks5_proxy(proxy_addr: &str, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| EcError::Proxy(format!("SOCKS5 upstream proxy {proxy_addr} timed out")))??;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    if greet != [0x05, 0x00] {
        return Err(EcError::Proxy("upstream SOCKS5 auth handshake failed".into()));
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(IpAddr::V4(v4)) = IpAddr::from_str(host) {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else {
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(EcError::Proxy(format!(
            "upstream SOCKS5 CONNECT failed with code 0x{:02x}",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(stream)
}
