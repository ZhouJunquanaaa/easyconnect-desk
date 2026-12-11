use crate::dialer::SplitDialer;
use crate::resolve::TunnelResolver;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Periodic L3 tunnel keep-alive (mirrors Go `service/keep_alive.go`).
pub fn spawn_tunnel_keepalive(
    resolver: Arc<TunnelResolver>,
    dialer: Arc<SplitDialer>,
    keep_alive_url: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await; // skip initial immediate tick

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if !keep_alive_url.trim().is_empty() {
                        match probe_http_url(&dialer, keep_alive_url.trim()).await {
                            Ok(()) => debug!(url = %keep_alive_url, "KeepAlive HTTP: OK"),
                            Err(e) => warn!(url = %keep_alive_url, error = %e, "KeepAlive HTTP failed"),
                        }
                    } else if resolver.remote_dns_server().is_some() {
                        match resolver.probe_remote_dns("www.baidu.com").await {
                            Ok(ip) => debug!(%ip, "KeepAlive remote DNS: OK"),
                            Err(e) => warn!(error = %e, "KeepAlive remote DNS failed"),
                        }
                    } else {
                        info!("KeepAlive skipped (remote DNS disabled and no keep_alive_url configured)");
                        break;
                    }
                }
            }
        }
    });
}

async fn probe_http_url(dialer: &SplitDialer, raw_url: &str) -> crate::error::Result<()> {
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| crate::error::EcError::Config(format!("invalid keep_alive_url: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| crate::error::EcError::Config("keep_alive_url missing host".into()))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path = if let Some(q) = parsed.query() {
        format!("{}?{q}", parsed.path())
    } else {
        parsed.path().to_string()
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = dialer.dial_tcp(host, port).await?;
        let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut buf = [0u8; 64];
        let _ = stream.read(&mut buf).await?;
        Ok::<(), crate::error::EcError>(())
    })
    .await
    .map_err(|_| crate::error::EcError::Proxy("keep_alive HTTP probe timed out".into()))?
}
