use crate::error::{Result, EcError};
use crate::stack::VpnStack;
use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

pub async fn serve_tcp_forward(
    stack: VpnStack,
    bind_addr: String,
    remote_addr: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let target = SocketAddrV4::from_str(&remote_addr)
        .map_err(|_| EcError::Config(format!("invalid TCP forward remote IPv4:port '{remote_addr}'")))?;
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| EcError::Proxy(format!("TCP forward bind {bind_addr}: {e}")))?;
    info!(%bind_addr, %target, "TCP port forwarding active");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut client, peer)) => {
                        let stack = stack.clone();
                        tokio::spawn(async move {
                            let _ = client.set_nodelay(true);
                            match stack.dial_tcp(target).await {
                                Ok(mut remote) => {
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                                }
                                Err(e) => debug!(%peer, %target, error = %e, "TCP forward dial failed"),
                            }
                        });
                    }
                    Err(e) => warn!(error = %e, "TCP forward accept error"),
                }
            }
        }
    }
    Ok(())
}

pub async fn serve_udp_forward(
    stack: VpnStack,
    bind_addr: String,
    remote_addr: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let target = SocketAddrV4::from_str(&remote_addr)
        .map_err(|_| EcError::Config(format!("invalid UDP forward remote IPv4:port '{remote_addr}'")))?;
    let listener = Arc::new(
        UdpSocket::bind(&bind_addr)
            .await
            .map_err(|e| EcError::Proxy(format!("UDP forward bind {bind_addr}: {e}")))?,
    );
    info!(%bind_addr, %target, "UDP port forwarding active");

    let mut sessions: HashMap<SocketAddr, (mpsc::Sender<Vec<u8>>, Instant)> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut cleanup = tokio::time::interval(Duration::from_secs(60));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = cleanup.tick() => {
                let cutoff = Instant::now() - Duration::from_secs(300);
                sessions.retain(|_, (_, last)| *last > cutoff);
            }
            recv = listener.recv_from(&mut buf) => {
                let (n, peer) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "UDP forward recv error");
                        continue;
                    }
                };
                let packet = buf[..n].to_vec();
                let now = Instant::now();

                let tx = if let Some((tx, last)) = sessions.get_mut(&peer) {
                    *last = now;
                    tx.clone()
                } else {
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                    sessions.insert(peer, (tx.clone(), now));
                    let stack = stack.clone();
                    let listener = listener.clone();
                    tokio::spawn(async move {
                        let Ok(mut vpn_udp) = stack.dial_udp(target).await else {
                            return;
                        };
                        loop {
                            tokio::select! {
                                Some(pkt) = rx.recv() => {
                                    if vpn_udp.send(&pkt).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(reply) = vpn_udp.recv() => {
                                    let _ = listener.send_to(&reply, peer).await;
                                }
                                else => break,
                            }
                        }
                    });
                    tx
                };
                let _ = tx.try_send(packet);
            }
        }
    }
    Ok(())
}
