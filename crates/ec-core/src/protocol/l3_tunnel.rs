use crate::error::{Result, EcError};
use crate::protocol::sangfor_tls::SangforTlsStream;
use crate::underlay::UnderlayDialer;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

const L3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Active Sangfor EasyConnect L3IP session parameters.
#[derive(Clone)]
pub struct L3SessionParams {
    pub host: String,
    pub port: u16,
    pub token: [u8; 48],
    pub client_ip: Ipv4Addr,
    pub ip_reverse: [u8; 4],
    pub underlay: Arc<UnderlayDialer>,
}

impl L3SessionParams {
    async fn open_l3_tls(&self) -> Result<SangforTlsStream<TcpStream>> {
        let tcp = self
            .underlay
            .connect_tcp(&self.host, self.port, L3_HANDSHAKE_TIMEOUT)
            .await?;
        let tls = tokio::time::timeout(L3_HANDSHAKE_TIMEOUT, SangforTlsStream::connect_l3ip(tcp))
            .await
            .map_err(|_| EcError::Tls("Sangfor L3IP TLS handshake timed out".into()))??;
        Ok(tls)
    }

    /// Open a Sangfor L3IP SEND stream (cmd `0x05`, expects reply `0x02`).
    pub async fn open_send_conn(&self) -> Result<SangforTlsStream<TcpStream>> {
        let mut conn = self.open_l3_tls().await?;
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(&[0x05, 0x00, 0x00, 0x00]);
        msg.extend_from_slice(&self.token);
        msg.extend_from_slice(&[0u8; 8]);
        msg.extend_from_slice(&self.ip_reverse);

        tokio::time::timeout(L3_HANDSHAKE_TIMEOUT, async {
            conn.write_app_data(&msg).await?;
            let reply = conn
                .read_app_record()
                .await?
                .ok_or_else(|| EcError::Protocol("SendConn closed before handshake reply".into()))?;
            if reply.is_empty() {
                return Err(EcError::Protocol("empty SendConn handshake reply".into()));
            }
            debug!(cmd = format_args!("0x{:02x}", reply[0]), len = reply.len(), "SendConn reply");
            match reply[0] {
                0x02 => Ok(conn),
                0x08 => {
                    warn!("SendConn: server returned SHUTDOWN (cmd 0x08)");
                    Err(EcError::SangforShutdown)
                }
                cmd @ (0x05 | 0x06 | 0x07 | 0x09) => {
                    warn!(cmd = format_args!("0x{cmd:02x}"), "SendConn: server returned RECONNECT_LATER");
                    Err(EcError::SangforReconnectLater(cmd))
                }
                other => Err(EcError::Protocol(format!(
                    "unexpected SendConn handshake reply: 0x{other:02x}"
                ))),
            }
        })
        .await
        .map_err(|_| EcError::Protocol("SendConn handshake timed out".into()))?
    }

    /// Open a Sangfor L3IP RECV stream (cmd `0x06`, expects reply `0x01`).
    pub async fn open_recv_conn(&self) -> Result<SangforTlsStream<TcpStream>> {
        let mut conn = self.open_l3_tls().await?;
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
        msg.extend_from_slice(&self.token);
        msg.extend_from_slice(&[0u8; 8]);
        msg.extend_from_slice(&self.ip_reverse);

        tokio::time::timeout(L3_HANDSHAKE_TIMEOUT, async {
            conn.write_app_data(&msg).await?;
            let reply = conn
                .read_app_record()
                .await?
                .ok_or_else(|| EcError::Protocol("RecvConn closed before handshake reply".into()))?;
            if reply.is_empty() {
                return Err(EcError::Protocol("empty RecvConn handshake reply".into()));
            }
            debug!(cmd = format_args!("0x{:02x}", reply[0]), len = reply.len(), "RecvConn reply");
            match reply[0] {
                0x01 => Ok(conn),
                0x08 => Err(EcError::SangforShutdown),
                cmd @ (0x05 | 0x06 | 0x07 | 0x09) => Err(EcError::SangforReconnectLater(cmd)),
                other => Err(EcError::Protocol(format!(
                    "unexpected RecvConn handshake reply: 0x{other:02x}"
                ))),
            }
        })
        .await
        .map_err(|_| EcError::Protocol("RecvConn handshake timed out".into()))?
    }
}

/// Perform the initial Sangfor L3IP `RequestIP` handshake.
///
/// **CRITICAL INVARIANT**: The returned `SangforTlsStream` MUST be kept alive for the
/// entire duration of the VPN session — closing it causes Sangfor to immediately kill
/// the `SendConn` and `RecvConn` streams.
pub async fn request_client_ip(
    underlay: Arc<UnderlayDialer>,
    host: &str,
    port: u16,
    token: [u8; 48],
) -> Result<(Ipv4Addr, [u8; 4], SangforTlsStream<TcpStream>)> {
    let tcp = underlay.connect_tcp(host, port, L3_HANDSHAKE_TIMEOUT).await?;
    let mut conn = tokio::time::timeout(L3_HANDSHAKE_TIMEOUT, SangforTlsStream::connect_l3ip(tcp))
        .await
        .map_err(|_| EcError::Tls("RequestIP TLS handshake timed out".into()))??;

    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    msg.extend_from_slice(&token);
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    msg.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);

    let reply = tokio::time::timeout(L3_HANDSHAKE_TIMEOUT, async {
        conn.write_app_data(&msg).await?;
        conn.read_app_record()
            .await?
            .ok_or_else(|| EcError::Protocol("RequestIP closed without reply".into()))
    })
    .await
    .map_err(|_| EcError::Protocol("RequestIP timed out".into()))??;

    if reply.len() < 8 || reply[0] != 0x00 {
        return Err(EcError::Protocol(format!(
            "unexpected RequestIP reply (len={}, first=0x{:02x})",
            reply.len(),
            reply.first().copied().unwrap_or(0xff)
        )));
    }

    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let ip_reverse = [reply[7], reply[6], reply[5], reply[4]];
    underlay.exclude_ip(std::net::IpAddr::V4(ip));
    info!(client_ip = %ip, "Client IP allocated by Sangfor gateway");
    Ok((ip, ip_reverse, conn))
}

/// Resilient L3IP outbound packet sender (auto-recreates `SendConn` up to 5 times on transient error,
/// immediately surfaces `SangforShutdown`).
pub struct L3Sender {
    params: L3SessionParams,
    conn: Option<SangforTlsStream<TcpStream>>,
    err_count: u32,
}

impl L3Sender {
    pub async fn connect(params: L3SessionParams) -> Result<Self> {
        let conn = params.open_send_conn().await?;
        Ok(Self {
            params,
            conn: Some(conn),
            err_count: 0,
        })
    }

    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        loop {
            if self.conn.is_none() {
                self.conn = Some(self.params.open_send_conn().await?);
            }
            let conn = self.conn.as_mut().unwrap();
            match conn.write_app_data(packet).await {
                Ok(()) => {
                    self.err_count = 0;
                    return Ok(());
                }
                Err(e) => {
                    self.conn = None;
                    self.err_count += 1;
                    warn!(attempt = self.err_count, error = %e, "L3 send error, reconnecting SendConn");
                    if self.err_count >= 5 {
                        return Err(e);
                    }
                    self.conn = Some(self.params.open_send_conn().await?);
                }
            }
        }
    }
}

/// Resilient L3IP inbound packet receiver (auto-recreates `RecvConn` up to 5 times on transient error).
pub struct L3Receiver {
    params: L3SessionParams,
    conn: Option<SangforTlsStream<TcpStream>>,
    err_count: u32,
}

impl L3Receiver {
    pub async fn connect(params: L3SessionParams) -> Result<Self> {
        let conn = params.open_recv_conn().await?;
        Ok(Self {
            params,
            conn: Some(conn),
            err_count: 0,
        })
    }

    pub async fn recv_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.conn.is_none() {
                self.conn = Some(self.params.open_recv_conn().await?);
            }
            let conn = self.conn.as_mut().unwrap();
            match conn.read_app_record().await {
                Ok(Some(pkt)) => {
                    self.err_count = 0;
                    return Ok(pkt);
                }
                Ok(None) => {
                    self.conn = None;
                    self.err_count += 1;
                    warn!(attempt = self.err_count, "L3 RecvConn EOF, reconnecting");
                    if self.err_count >= 5 {
                        return Err(EcError::Protocol("RecvConn closed repeatedly".into()));
                    }
                    self.conn = Some(self.params.open_recv_conn().await?);
                }
                Err(e) => {
                    self.conn = None;
                    self.err_count += 1;
                    warn!(attempt = self.err_count, error = %e, "L3 recv error, reconnecting RecvConn");
                    if self.err_count >= 5 {
                        return Err(e);
                    }
                    self.conn = Some(self.params.open_recv_conn().await?);
                }
            }
        }
    }
}
