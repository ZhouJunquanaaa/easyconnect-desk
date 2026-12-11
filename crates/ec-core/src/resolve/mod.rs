use crate::error::{Result, EcError};
use crate::protocol::resources::{normalize_hostname, DomainResource, DomainResourceIndex};
use crate::stack::VpnStack;
use dashmap::DashMap;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, watch};
use tracing::{debug, info, warn};

const TCP_FALLBACK_DELAY: Duration = Duration::from_millis(300);
const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const PREFER_TCP_WINDOW: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct ResolveOutcome {
    pub ip: IpAddr,
    pub matched_domain_rules: Option<Vec<DomainResource>>,
}

struct CacheEntry {
    ip: IpAddr,
    expires_at: Option<Instant>,
}

/// Tunnel-side DNS resolver:
/// 1. Permanent custom DNS entries (`config.custom_dns`)
/// 2. Server-pushed static DNS entries (`rclist.csp <Dns data="...">`, round-robin)
/// 3. TTL cache
/// 4. Campus internal DNS queried through `VpnStack` (UDP 53 with 300ms TCP 53 fallback + singleflight dedup)
/// 5. Secondary DNS fallback (direct UDP 53 or system DNS)
pub struct TunnelResolver {
    stack: VpnStack,
    remote_dns: Option<Ipv4Addr>,
    secondary_dns: Option<Ipv4Addr>,
    ttl: Duration,
    domain_index: Arc<DomainResourceIndex>,
    dns_resources: HashMap<String, (Vec<Ipv4Addr>, AtomicUsize)>,
    cache: DashMap<String, CacheEntry>,
    in_flight: Mutex<HashMap<String, broadcast::Sender<std::result::Result<IpAddr, String>>>>,
    prefer_tcp: AtomicBool,
    prefer_tcp_until: Mutex<Option<Instant>>,
}

impl TunnelResolver {
    pub fn new(
        stack: VpnStack,
        remote_dns: Option<Ipv4Addr>,
        secondary_dns: Option<Ipv4Addr>,
        ttl_secs: u64,
        domain_index: Arc<DomainResourceIndex>,
        dns_resources: HashMap<String, Vec<Ipv4Addr>>,
    ) -> Self {
        let map = dns_resources
            .into_iter()
            .map(|(k, v)| (normalize_hostname(&k), (v, AtomicUsize::new(0))))
            .collect();
        Self {
            stack,
            remote_dns,
            secondary_dns,
            ttl: Duration::from_secs(ttl_secs.max(10)),
            domain_index,
            dns_resources: map,
            cache: DashMap::new(),
            in_flight: Mutex::new(HashMap::new()),
            prefer_tcp: AtomicBool::new(false),
            prefer_tcp_until: Mutex::new(None),
        }
    }

    pub fn set_permanent_dns(&self, host: &str, ip: IpAddr) {
        let norm = normalize_hostname(host);
        if !norm.is_empty() {
            self.cache.insert(
                norm,
                CacheEntry {
                    ip,
                    expires_at: None,
                },
            );
        }
    }

    pub fn domain_index(&self) -> &Arc<DomainResourceIndex> {
        &self.domain_index
    }

    pub fn remote_dns_server(&self) -> Option<Ipv4Addr> {
        self.remote_dns
    }

    /// Resolve a hostname, tagging whether it matched any campus `DomainResource`.
    pub async fn resolve(&self, host: &str) -> Result<ResolveOutcome> {
        let norm = normalize_hostname(host);
        if let Ok(ip) = IpAddr::from_str(&norm) {
            return Ok(ResolveOutcome {
                ip,
                matched_domain_rules: None,
            });
        }

        let matched_domain_rules = self.domain_index.find_rules(&norm);

        // 1. Check TTL / permanent cache
        if let Some(entry) = self.cache.get(&norm) {
            let valid = entry
                .expires_at
                .map(|exp| Instant::now() < exp)
                .unwrap_or(true);
            if valid {
                debug!(host = %norm, ip = %entry.ip, "DNS cache hit");
                return Ok(ResolveOutcome {
                    ip: entry.ip,
                    matched_domain_rules,
                });
            }
        }

        // 2. Check server-provided static DNS resource map
        if let Some((ips, cursor)) = self.dns_resources.get(&norm) {
            if !ips.is_empty() {
                let idx = cursor.fetch_add(1, Ordering::Relaxed) % ips.len();
                let ip = IpAddr::V4(ips[idx]);
                debug!(host = %norm, %ip, "DNS static server resource hit");
                return Ok(ResolveOutcome {
                    ip,
                    matched_domain_rules,
                });
            }
        }

        // 3. Query tunnel remote DNS (if enabled) with singleflight deduplication
        if let Some(remote_dns) = self.remote_dns {
            match self.resolve_remote_dedup(&norm, remote_dns).await {
                Ok(ip) => {
                    info!(host = %norm, %ip, "resolved via campus remote DNS");
                    return Ok(ResolveOutcome {
                        ip,
                        matched_domain_rules,
                    });
                }
                Err(e) => {
                    debug!(host = %norm, error = %e, "remote DNS failed, falling back to secondary DNS");
                }
            }
        }

        // 4. Secondary DNS fallback
        let ip = self.resolve_secondary(&norm).await?;
        debug!(host = %norm, %ip, "resolved via secondary DNS");
        Ok(ResolveOutcome {
            ip,
            matched_domain_rules,
        })
    }

    /// Directly probe the campus remote DNS over the VPN tunnel (used by KeepAlive).
    pub async fn probe_remote_dns(&self, domain: &str) -> Result<Ipv4Addr> {
        let remote_dns = self
            .remote_dns
            .ok_or_else(|| EcError::Dns("remote DNS disabled".into()))?;
        let query = build_a_query(domain)?;
        let resp = self.query_tunnel_udp_or_tcp(remote_dns, &query).await?;
        extract_first_a(&resp)
            .ok_or_else(|| EcError::Dns(format!("no A record for {domain}")))
    }

    async fn resolve_remote_dedup(&self, norm: &str, remote_dns: Ipv4Addr) -> Result<IpAddr> {
        let maybe_rx = {
            let mut map = self.in_flight.lock();
            if let Some(tx) = map.get(norm) {
                Some(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(8);
                map.insert(norm.to_string(), tx);
                None
            }
        };

        if let Some(mut rx) = maybe_rx {
            return match rx.recv().await {
                Ok(Ok(ip)) => Ok(ip),
                Ok(Err(msg)) => Err(EcError::Dns(msg)),
                Err(_) => Err(EcError::Dns("DNS singleflight waiter cancelled".into())),
            };
        }

        let query_res = async {
            let query = build_a_query(norm)?;
            let resp = self.query_tunnel_udp_or_tcp(remote_dns, &query).await?;
            let v4 = extract_first_a(&resp)
                .ok_or_else(|| EcError::Dns(format!("no A record for {norm}")))?;
            let ip = IpAddr::V4(v4);
            self.cache.insert(
                norm.to_string(),
                CacheEntry {
                    ip,
                    expires_at: Some(Instant::now() + self.ttl),
                },
            );
            Ok::<IpAddr, EcError>(ip)
        }
        .await;

        let sender = self.in_flight.lock().remove(norm);
        if let Some(tx) = sender {
            let _ = tx.send(query_res.as_ref().copied().map_err(|e| e.to_string()));
        }
        query_res
    }

    async fn query_tunnel_udp_or_tcp(&self, dns_ip: Ipv4Addr, query: &[u8]) -> Result<Vec<u8>> {
        let should_prefer_tcp = {
            if self.prefer_tcp.load(Ordering::Relaxed) {
                let until = *self.prefer_tcp_until.lock();
                if until.map(|t| Instant::now() < t).unwrap_or(false) {
                    true
                } else {
                    self.prefer_tcp.store(false, Ordering::Relaxed);
                    false
                }
            } else {
                false
            }
        };

        if should_prefer_tcp {
            return self.query_tunnel_tcp(dns_ip, query).await;
        }

        // Race UDP first; if no answer within 300ms (or UDP errors), also fire TCP fallback.
        let udp_fut = self.query_tunnel_udp(dns_ip, query);
        tokio::pin!(udp_fut);

        tokio::select! {
            udp_res = &mut udp_fut => {
                match udp_res {
                    Ok(resp) => Ok(resp),
                    Err(udp_err) => {
                        debug!(error = %udp_err, "tunnel UDP DNS failed, falling back to TCP");
                        let tcp_res = self.query_tunnel_tcp(dns_ip, query).await?;
                        self.mark_prefer_tcp();
                        Ok(tcp_res)
                    }
                }
            }
            _ = tokio::time::sleep(TCP_FALLBACK_DELAY) => {
                let tcp_fut = self.query_tunnel_tcp(dns_ip, query);
                tokio::pin!(tcp_fut);
                tokio::select! {
                    udp_res = &mut udp_fut => match udp_res {
                        Ok(r) => Ok(r),
                        Err(_) => {
                            let r = tcp_fut.await?;
                            self.mark_prefer_tcp();
                            Ok(r)
                        }
                    },
                    tcp_res = &mut tcp_fut => match tcp_res {
                        Ok(r) => {
                            self.mark_prefer_tcp();
                            Ok(r)
                        }
                        Err(_) => udp_fut.await,
                    }
                }
            }
        }
    }

    fn mark_prefer_tcp(&self) {
        self.prefer_tcp.store(true, Ordering::Relaxed);
        *self.prefer_tcp_until.lock() = Some(Instant::now() + PREFER_TCP_WINDOW);
    }

    async fn query_tunnel_udp(&self, dns_ip: Ipv4Addr, query: &[u8]) -> Result<Vec<u8>> {
        tokio::time::timeout(DNS_TIMEOUT, async {
            let mut sock = self.stack.dial_udp(SocketAddrV4::new(dns_ip, 53)).await?;
            sock.send(query).await?;
            let resp = sock.recv().await?;
            Ok::<Vec<u8>, EcError>(resp)
        })
        .await
        .map_err(|_| EcError::Dns(format!("tunnel UDP DNS query to {dns_ip} timed out")))?
    }

    async fn query_tunnel_tcp(&self, dns_ip: Ipv4Addr, query: &[u8]) -> Result<Vec<u8>> {
        tokio::time::timeout(DNS_TIMEOUT, async {
            let mut stream = self.stack.dial_tcp(SocketAddrV4::new(dns_ip, 53)).await?;
            let len_prefix = (query.len() as u16).to_be_bytes();
            stream.write_all(&len_prefix).await?;
            stream.write_all(query).await?;
            stream.flush().await?;

            let mut resp_len_buf = [0u8; 2];
            stream.read_exact(&mut resp_len_buf).await?;
            let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            Ok::<Vec<u8>, EcError>(resp)
        })
        .await
        .map_err(|_| EcError::Dns(format!("tunnel TCP DNS query to {dns_ip} timed out")))?
    }

    async fn resolve_secondary(&self, norm: &str) -> Result<IpAddr> {
        if let Some(sec_ip) = self.secondary_dns {
            let query = build_a_query(norm)?;
            let target = SocketAddr::new(IpAddr::V4(sec_ip), 53);
            if let Ok(Ok(ip)) = tokio::time::timeout(DNS_TIMEOUT, async {
                let udp = UdpSocket::bind("0.0.0.0:0").await?;
                udp.send_to(&query, target).await?;
                let mut buf = [0u8; 1500];
                let (n, _) = udp.recv_from(&mut buf).await?;
                extract_first_a(&buf[..n])
                    .map(IpAddr::V4)
                    .ok_or_else(|| EcError::Dns("no A record from secondary DNS".into()))
            })
            .await
            {
                return Ok(ip);
            }
        }

        let mut addrs = tokio::net::lookup_host((norm, 0))
            .await
            .map_err(|e| EcError::Dns(format!("system DNS lookup {norm}: {e}")))?;
        addrs
            .next()
            .map(|sa| sa.ip())
            .ok_or_else(|| EcError::Dns(format!("no DNS address for {norm}")))
    }

    /// Optional local UDP DNS forwarder (if user configured `dns_server_bind`).
    pub async fn serve_local_dns(
        self: Arc<Self>,
        bind_addr: String,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let socket = Arc::new(UdpSocket::bind(&bind_addr).await?);
        info!(%bind_addr, "local DNS server listening");
        let mut buf = [0u8; 1500];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = socket.recv_from(&mut buf) => {
                    let (n, peer) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            warn!(error = %e, "local DNS recv error");
                            continue;
                        }
                    };
                    let req = buf[..n].to_vec();
                    let resolver = self.clone();
                    let sock = socket.clone();
                    tokio::spawn(async move {
                        if let Ok(resp) = resolver.handle_raw_dns_packet(&req).await {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_raw_dns_packet(&self, req_bytes: &[u8]) -> Result<Vec<u8>> {
        let req = Message::from_vec(req_bytes)
            .map_err(|e| EcError::Dns(format!("decode local DNS request: {e}")))?;
        let Some(query) = req.queries().first() else {
            return Err(EcError::Dns("empty DNS query".into()));
        };
        let host = query.name().to_utf8();
        if let Some(remote_dns) = self.remote_dns {
            if self.domain_index.find_rules(&host).is_some()
                || self.dns_resources.contains_key(&normalize_hostname(&host))
            {
                if let Ok(raw) = self.query_tunnel_udp_or_tcp(remote_dns, req_bytes).await {
                    return Ok(raw);
                }
            }
        }
        // Fallback: synthesize response via secondary DNS / resolver
        if let Some(sec) = self.secondary_dns {
            let udp = UdpSocket::bind("0.0.0.0:0").await?;
            udp.send_to(req_bytes, SocketAddr::new(IpAddr::V4(sec), 53))
                .await?;
            let mut buf = [0u8; 1500];
            let (n, _) = tokio::time::timeout(DNS_TIMEOUT, udp.recv_from(&mut buf))
                .await
                .map_err(|_| EcError::Dns("secondary DNS timeout".into()))??;
            return Ok(buf[..n].to_vec());
        }
        Err(EcError::Dns("no upstream DNS available".into()))
    }
}

fn build_a_query(host: &str) -> Result<Vec<u8>> {
    let name = Name::from_utf8(host)
        .map_err(|e| EcError::Dns(format!("invalid DNS name '{host}': {e}")))?;
    let mut msg = Message::new();
    msg.set_id(rand::random());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, RecordType::A));
    msg.to_vec()
        .map_err(|e| EcError::Dns(format!("encode DNS query: {e}")))
}

fn extract_first_a(packet: &[u8]) -> Option<Ipv4Addr> {
    let msg = Message::from_vec(packet).ok()?;
    for ans in msg.answers() {
        if let Some(RData::A(a)) = ans.data() {
            return Some(a.0);
        }
    }
    None
}
