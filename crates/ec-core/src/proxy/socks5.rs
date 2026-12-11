use crate::dialer::SplitDialer;
use crate::error::{Result, EcError};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

#[derive(Clone, Default)]
pub struct SocksAuth {
    pub username: String,
    pub password: String,
}

impl SocksAuth {
    pub fn is_enabled(&self) -> bool {
        !self.username.is_empty() && !self.password.is_empty()
    }
}

pub async fn serve_socks5(
    bind_addr: String,
    dialer: Arc<SplitDialer>,
    auth: SocksAuth,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| EcError::Proxy(format!("SOCKS5 bind {bind_addr}: {e}")))?;
    let actual_addr = listener.local_addr()?;
    info!(addr = %actual_addr, "SOCKS5 server listening on {actual_addr}");

    if auth.is_enabled() {
        warn!("SOCKS5 username/password authentication enabled (unencrypted — keep bound to loopback!)");
    }

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("SOCKS5 server stopped");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let dialer = dialer.clone();
                        let auth = auth.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, dialer, auth).await {
                                debug!(%peer, error = %e, "SOCKS5 session ended");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "SOCKS5 accept error");
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    dialer: Arc<SplitDialer>,
    auth: SocksAuth,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(1..255)
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(EcError::Proxy(format!("unsupported SOCKS version {}", head[0])));
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    if auth.is_enabled() {
        if !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xff]).await;
            return Err(EcError::Proxy("SOCKS5 client does not support username/password auth".into()));
        }
        client.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 Username/Password subnegotiation
        let mut ver = [0u8; 1];
        client.read_exact(&mut ver).await?;
        if ver[0] != 0x01 {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err(EcError::Proxy("invalid SOCKS5 auth version".into()));
        }
        let mut ulen = [0u8; 1];
        client.read_exact(&mut ulen).await?;
        let mut uname = vec![0u8; ulen[0] as usize];
        client.read_exact(&mut uname).await?;

        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut passwd = vec![0u8; plen[0] as usize];
        client.read_exact(&mut passwd).await?;

        if uname != auth.username.as_bytes() || passwd != auth.password.as_bytes() {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return Err(EcError::Proxy("SOCKS5 authentication failed".into()));
        }
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&0x00) {
            let _ = client.write_all(&[0x05, 0xff]).await;
            return Err(EcError::Proxy("SOCKS5 no acceptable auth method".into()));
        }
        client.write_all(&[0x05, 0x00]).await?;
    }

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 {
        return Err(EcError::Proxy("invalid SOCKS5 request version".into()));
    }
    if req_hdr[1] != 0x01 {
        // Only CONNECT (0x01) supported
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(EcError::Proxy(format!(
            "unsupported SOCKS5 command 0x{:02x}",
            req_hdr[1]
        )));
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8(domain)
                .map_err(|_| EcError::Proxy("invalid UTF-8 SOCKS5 domain".into()))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        atyp => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(EcError::Proxy(format!("unsupported SOCKS5 ATYP 0x{atyp:02x}")));
        }
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    // 3. Dial destination (VPN tunnel or direct)
    let mut target = match dialer.dial_tcp(&host, port).await {
        Ok(s) => s,
        Err(e) => {
            let reply_code = match &e {
                EcError::AclDenied(_) => 0x02, // Connection not allowed by ruleset
                _ => 0x05,                      // Connection refused / unreachable
            };
            let _ = client
                .write_all(&[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // Reply success
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    // 4. Bidirectional relay
    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
    Ok(())
}
