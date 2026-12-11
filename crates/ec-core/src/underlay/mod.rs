pub mod bind;

use crate::error::{Result, EcError};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, info, warn};

const FALLBACK_DIRECT_DNS: &[Ipv4Addr] = &[
    Ipv4Addr::new(223, 5, 5, 5),     // AliDNS
    Ipv4Addr::new(119, 29, 29, 29),  // DNSPod
    Ipv4Addr::new(114, 114, 114, 114),
];

/// Detailed info about a host network interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub is_virtual: bool,
    pub is_clash_tun: bool,
    pub is_loopback: bool,
    pub is_recommended_physical: bool,
}

/// Live network environment diagnostic snapshot (displayed in Desktop UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiagnostics {
    pub clash_tun_detected: bool,
    pub clash_tun_interface: Option<String>,
    pub clash_tun_ip: Option<String>,
    pub selected_physical_interface: Option<String>,
    pub selected_physical_ip: Option<String>,
    pub bypass_fake_ip_enabled: bool,
    pub interfaces: Vec<NetworkInterfaceInfo>,
}

/// Underlay dialer specifically hardened to coexist with Clash Verge TUN mode:
/// 1. Explicitly skips virtual/TUN interfaces (`utun*`, `Meta`, `Clash`, `Wintun`, etc.).
/// 2. Binds underlay sockets (`IP_BOUND_IF` / `SO_BINDTODEVICE` / `IP_UNICAST_IF`)
///    directly to the physical NIC so `vpn.example.edu.cn:443` traffic never enters Clash TUN.
/// 3. Detects Clash Fake-IP (`198.18.0.0/15`) and performs direct DNS lookup over the
///    bound physical NIC so the Sangfor gateway always resolves to its real IP.
#[derive(Debug)]
pub struct UnderlayDialer {
    configured_interface: Option<String>,
    auto_detect: bool,
    bypass_clash_fake_ip: bool,
    local_dns_server: Option<SocketAddr>,
    active_interface: RwLock<Option<String>>,
    excluded_ips: RwLock<Vec<IpAddr>>,
    dns_cache: RwLock<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl UnderlayDialer {
    pub fn new(
        bind_interface: Option<String>,
        auto_detect: bool,
        bypass_clash_fake_ip: bool,
        local_dns_server: Option<String>,
    ) -> Result<Self> {
        let configured_interface = bind_interface
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let parsed_dns = match local_dns_server.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(parse_dns_addr(s)?),
            _ => None,
        };

        let initial_iface = if configured_interface.is_some() {
            configured_interface.clone()
        } else if auto_detect {
            detect_best_physical_interface(&[])
        } else {
            None
        };

        if let Some(ref iface) = initial_iface {
            info!(interface = %iface, "underlay physical NIC selected (bypasses Clash TUN)");
        }

        Ok(Self {
            configured_interface,
            auto_detect,
            bypass_clash_fake_ip,
            local_dns_server: parsed_dns,
            active_interface: RwLock::new(initial_iface),
            excluded_ips: RwLock::new(Vec::new()),
            dns_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn active_interface(&self) -> Option<String> {
        self.active_interface.read().clone()
    }

    pub fn exclude_ip(&self, ip: IpAddr) {
        let mut guard = self.excluded_ips.write();
        if !guard.contains(&ip) {
            guard.push(ip);
        }
    }

    pub fn diagnostics(&self) -> NetworkDiagnostics {
        let mut diag = inspect_network_environment(self.bypass_clash_fake_ip);
        if let Some(active) = self.active_interface() {
            diag.selected_physical_ip = diag
                .interfaces
                .iter()
                .find(|i| i.name == active)
                .and_then(|i| i.ipv4.first().cloned());
            diag.selected_physical_interface = Some(active);
        }
        diag
    }

    /// Resolve a hostname to real IPv4 addresses, bypassing Clash Fake-IP (`198.18.0.0/15`).
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = IpAddr::from_str(host) {
            return Ok(vec![ip]);
        }

        let cache_key = host.trim().to_ascii_lowercase();
        if let Some((ips, expires_at)) = self.dns_cache.read().get(&cache_key) {
            if Instant::now() < *expires_at && !ips.is_empty() {
                return Ok(ips.clone());
            }
        }

        let iface = self.ensure_interface();

        // If user explicitly set local_dns_server OR Clash TUN is active & bypass_fake_ip is on,
        // query DNS directly over the bound physical interface first to avoid Fake-IP hijacking.
        let diag = inspect_network_environment(self.bypass_clash_fake_ip);
        let should_use_direct_dns = self.local_dns_server.is_some()
            || (self.bypass_clash_fake_ip && diag.clash_tun_detected);

        if should_use_direct_dns {
            match self.resolve_via_direct_dns(host, iface.as_deref()).await {
                Ok(ips) if !ips.is_empty() => {
                    info!(host = %host, ?ips, iface = ?iface, "resolved VPN host via physical NIC direct DNS (bypassed Clash Fake-IP)");
                    self.dns_cache
                        .write()
                        .insert(cache_key, (ips.clone(), Instant::now() + Duration::from_secs(300)));
                    return Ok(ips);
                }
                Err(e) => {
                    warn!(host = %host, error = %e, "direct physical DNS lookup failed, trying system resolver");
                }
                _ => {}
            }
        }

        // System resolver fallback, filtering out Clash Fake-IPs
        if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
            let mut real_ips: Vec<IpAddr> = Vec::new();
            let mut saw_fake_ip = false;
            for addr in addrs {
                let ip = addr.ip();
                if is_clash_fake_ip(ip) {
                    saw_fake_ip = true;
                    continue;
                }
                if !real_ips.contains(&ip) {
                    real_ips.push(ip);
                }
            }
            if !real_ips.is_empty() {
                self.dns_cache.write().insert(
                    cache_key,
                    (real_ips.clone(), Instant::now() + Duration::from_secs(300)),
                );
                return Ok(real_ips);
            }
            if saw_fake_ip && self.bypass_clash_fake_ip {
                info!(host = %host, "system DNS returned Clash Fake-IP (198.18.0.0/15), switching to direct physical DNS");
                let direct = self.resolve_via_direct_dns(host, iface.as_deref()).await?;
                if !direct.is_empty() {
                    self.dns_cache.write().insert(
                        cache_key,
                        (direct.clone(), Instant::now() + Duration::from_secs(300)),
                    );
                    return Ok(direct);
                }
            }
        }

        // Final attempt via direct DNS even if Clash TUN was not explicitly recognized
        let direct = self.resolve_via_direct_dns(host, iface.as_deref()).await?;
        if !direct.is_empty() {
            self.dns_cache.write().insert(
                cache_key,
                (direct.clone(), Instant::now() + Duration::from_secs(300)),
            );
            return Ok(direct);
        }

        Err(EcError::Underlay(format!(
            "failed to resolve host '{host}' to any non-Fake-IP address"
        )))
    }

    /// Connect a TCP stream to `host:port`, bound directly to the physical interface
    /// whenever available (with graceful retry on refreshed physical interface).
    pub async fn connect_tcp(&self, host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
        let ips = self.resolve_host(host).await?;
        let iface = self.ensure_interface();

        let mut last_err = None;
        for ip in &ips {
            let target = SocketAddr::new(*ip, port);
            match connect_tcp_bound(target, iface.as_deref(), timeout).await {
                Ok(stream) => {
                    debug!(%target, iface = ?iface, "underlay TCP connected");
                    return Ok(stream);
                }
                Err(e) => {
                    debug!(%target, iface = ?iface, error = %e, "underlay TCP attempt failed");
                    last_err = Some(e);
                }
            }
        }

        // Refresh physical interface in case user switched Wi-Fi / Ethernet
        if self.configured_interface.is_none() && self.auto_detect {
            let excluded = self.excluded_ips.read().clone();
            if let Some(refreshed) = detect_best_physical_interface(&excluded) {
                if Some(&refreshed) != iface.as_ref() {
                    info!(old = ?iface, new = %refreshed, "switching underlay physical interface");
                    *self.active_interface.write() = Some(refreshed.clone());
                    for ip in &ips {
                        let target = SocketAddr::new(*ip, port);
                        if let Ok(stream) =
                            connect_tcp_bound(target, Some(refreshed.as_str()), timeout).await
                        {
                            return Ok(stream);
                        }
                    }
                }
            }
        }

        // If interface-bound dial failed (e.g. unprivileged Linux SO_BINDTODEVICE),
        // retry unbound only as last resort so user isn't completely locked out.
        if iface.is_some() && self.configured_interface.is_none() {
            warn!("physical-NIC-bound dial failed; retrying default route as fallback");
            for ip in &ips {
                let target = SocketAddr::new(*ip, port);
                if let Ok(stream) = connect_tcp_bound(target, None, timeout).await {
                    return Ok(stream);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            EcError::Underlay(format!("failed to connect to {host}:{port}"))
        }))
    }

    fn ensure_interface(&self) -> Option<String> {
        if let Some(ref fixed) = self.configured_interface {
            return Some(fixed.clone());
        }
        if !self.auto_detect {
            return None;
        }
        if let Some(existing) = self.active_interface.read().clone() {
            let excluded = self.excluded_ips.read();
            if is_interface_currently_usable(&existing, &excluded) {
                return Some(existing);
            }
        }
        let excluded = self.excluded_ips.read().clone();
        let detected = detect_best_physical_interface(&excluded);
        *self.active_interface.write() = detected.clone();
        detected
    }

    async fn resolve_via_direct_dns(
        &self,
        host: &str,
        iface: Option<&str>,
    ) -> Result<Vec<IpAddr>> {
        // Race up to 3 DNS servers concurrently (custom / AliDNS / DNSPod / system DNS)
        // so a dead /etc/resolv.conf server never stalls login for 3 seconds!
        let mut servers: Vec<SocketAddr> = Vec::new();
        if let Some(custom) = self.local_dns_server {
            servers.push(custom);
        }
        for ip in FALLBACK_DIRECT_DNS {
            let sa = SocketAddr::new(IpAddr::V4(*ip), 53);
            if !servers.contains(&sa) {
                servers.push(sa);
            }
        }
        for ip in system_non_fake_dns_servers() {
            let sa = SocketAddr::new(IpAddr::V4(ip), 53);
            if !servers.contains(&sa) {
                servers.push(sa);
            }
        }

        let name = Name::from_utf8(host)
            .map_err(|e| EcError::Dns(format!("invalid domain '{host}': {e}")))?;
        let mut msg = Message::new();
        msg.set_id(rand::random());
        msg.set_message_type(MessageType::Query);
        msg.set_op_code(OpCode::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(name, RecordType::A));
        let query_bytes = msg
            .to_vec()
            .map_err(|e| EcError::Dns(format!("encode DNS query: {e}")))?;

        let mut join_set = tokio::task::JoinSet::new();
        for dns_server in servers.into_iter().take(4) {
            let q = query_bytes.clone();
            let iface_owned = iface.map(ToString::to_string);
            join_set.spawn(async move {
                udp_dns_query_bound(dns_server, &q, iface_owned.as_deref(), Duration::from_secs(3))
                    .await
            });
        }

        let mut last_err = None;
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(ips)) if !ips.is_empty() => {
                    join_set.abort_all();
                    return Ok(ips);
                }
                Ok(Err(e)) => last_err = Some(e),
                _ => {}
            }
        }

        Err(last_err.unwrap_or_else(|| EcError::Dns(format!("no A record for {host}"))))
    }
}

async fn udp_dns_query_bound(
    dns_server: SocketAddr,
    query: &[u8],
    iface: Option<&str>,
    timeout: Duration,
) -> Result<Vec<IpAddr>> {
    let domain = if dns_server.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if let Some(ifname) = iface {
        if !dns_server.ip().is_loopback() {
            // Best-effort bind; if it fails (e.g. unprivileged Linux), continue unbound
            if let Err(e) = bind::bind_socket_to_interface(&sock, ifname, dns_server.is_ipv6()) {
                debug!(error = %e, "UDP DNS socket bind failed, using default");
            }
        }
    }
    let bind_addr: SocketAddr = if dns_server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let udp = UdpSocket::from_std(std_udp)?;

    tokio::time::timeout(timeout, async {
        udp.send_to(query, dns_server).await?;
        let mut buf = [0u8; 1500];
        let (n, _) = udp.recv_from(&mut buf).await?;
        let resp = Message::from_vec(&buf[..n])
            .map_err(|e| EcError::Dns(format!("decode DNS response: {e}")))?;
        let mut ips = Vec::new();
        for ans in resp.answers() {
            if let Some(RData::A(a)) = ans.data() {
                let ip = IpAddr::V4(a.0);
                if !is_clash_fake_ip(ip) {
                    ips.push(ip);
                }
            }
        }
        Ok::<_, EcError>(ips)
    })
    .await
    .map_err(|_| EcError::Dns(format!("DNS query to {dns_server} timed out")))?
}

async fn connect_tcp_bound(
    target: SocketAddr,
    iface: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream> {
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    let _ = socket.set_nodelay(true);
    let _ = socket.set_keepalive(true);

    if let Some(ifname) = iface {
        if !target.ip().is_loopback() {
            bind::bind_socket_to_interface(&socket, ifname, target.is_ipv6())?;
        }
    }

    match socket.connect(&target.into()) {
        Ok(()) => {}
        Err(e) if is_in_progress(&e) => {}
        Err(e) => return Err(EcError::Underlay(format!("connect {target}: {e}"))),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;
    tokio::time::timeout(timeout, stream.writable())
        .await
        .map_err(|_| EcError::Underlay(format!("connect {target} timed out")))?
        .map_err(|e| EcError::Underlay(format!("connect {target}: {e}")))?;

    if let Some(err) = stream.take_error()? {
        return Err(EcError::Underlay(format!("connect {target}: {err}")));
    }
    Ok(stream)
}

fn is_in_progress(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EINPROGRESS) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(10035) {
        // WSAEWOULDBLOCK
        return true;
    }
    false
}

/// Checks whether an IP lies in Clash/Mihomo's Fake-IP range (`198.18.0.0/15`, RFC 2544).
pub fn is_clash_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

/// Returns true if an interface name indicates a virtual / TUN / VPN / container interface.
pub fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let prefixes = [
        "utun",
        "tun",
        "tap",
        "ipsec",
        "ppp",
        "lo",
        "awdl",
        "llw",
        "anpi",
        "bridge",
        "gif",
        "stf",
        "feth",
        "vmenet",
        "ap",
        "wg",
        "tailscale",
        "zt",
        "docker",
        "br-",
        "veth",
        "virbr",
        "clash",
        "mihomo",
        "meta",
        "wintun",
        "sangfor",
        "easyconnect",
        "vmnet",
        "vboxnet",
    ];
    if prefixes.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let substrings = [
        "clash",
        "mihomo",
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "virtual",
        "hyper-v",
        "vethernet",
        "loopback",
        "sangfor",
        "easyconnect",
    ];
    substrings.iter().any(|s| lower.contains(s))
}

fn is_clash_tun_interface(name: &str, ipv4s: &[Ipv4Addr]) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("clash") || lower.contains("mihomo") || lower == "meta" {
        return true;
    }
    // On macOS, Clash Verge / Mihomo TUN creates a `utunX` interface assigned `198.18.0.1`
    // (or another IP in `198.18.0.0/15` or `172.19.0.1`).
    if (lower.starts_with("utun") || lower.starts_with("tun"))
        && ipv4s.iter().any(|ip| {
            is_clash_fake_ip(IpAddr::V4(*ip)) || *ip == Ipv4Addr::new(172, 19, 0, 1)
        })
    {
        return true;
    }
    false
}

/// Inspect all host interfaces, detect Clash Verge TUN, and pick the best physical NIC.
pub fn inspect_network_environment(bypass_fake_ip_enabled: bool) -> NetworkDiagnostics {
    let mut grouped: BTreeMap<String, (Vec<Ipv4Addr>, Vec<String>, bool)> = BTreeMap::new();

    if let Ok(addrs) = if_addrs::get_if_addrs() {
        for iface in addrs {
            let entry = grouped
                .entry(iface.name.clone())
                .or_insert_with(|| (Vec::new(), Vec::new(), iface.is_loopback()));
            entry.2 |= iface.is_loopback();
            match iface.ip() {
                IpAddr::V4(v4) => {
                    if !entry.0.contains(&v4) {
                        entry.0.push(v4);
                    }
                }
                IpAddr::V6(v6) => {
                    let s = v6.to_string();
                    if !entry.1.contains(&s) {
                        entry.1.push(s);
                    }
                }
            }
        }
    }

    let preferred = detect_best_physical_interface(&[]);
    let mut clash_tun_interface = None;
    let mut clash_tun_ip = None;
    let mut interfaces = Vec::new();

    for (name, (ipv4s, ipv6s, is_loopback)) in grouped {
        let is_clash = is_clash_tun_interface(&name, &ipv4s);
        let is_virtual = is_loopback || is_clash || is_virtual_interface_name(&name);
        if is_clash && clash_tun_interface.is_none() {
            clash_tun_interface = Some(name.clone());
            clash_tun_ip = ipv4s.first().map(|ip| ip.to_string());
        }
        let is_recommended_physical = preferred.as_deref() == Some(name.as_str());
        interfaces.push(NetworkInterfaceInfo {
            name,
            ipv4: ipv4s.iter().map(|ip| ip.to_string()).collect(),
            ipv6: ipv6s,
            is_virtual,
            is_clash_tun: is_clash,
            is_loopback,
            is_recommended_physical,
        });
    }

    let selected_physical_ip = preferred.as_ref().and_then(|sel| {
        interfaces
            .iter()
            .find(|i| &i.name == sel)
            .and_then(|i| i.ipv4.first().cloned())
    });

    NetworkDiagnostics {
        clash_tun_detected: clash_tun_interface.is_some(),
        clash_tun_interface,
        clash_tun_ip,
        selected_physical_interface: preferred,
        selected_physical_ip,
        bypass_fake_ip_enabled,
        interfaces,
    }
}

fn is_usable_ipv4(ip: Ipv4Addr, excluded: &[IpAddr]) -> bool {
    if ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_clash_fake_ip(IpAddr::V4(ip))
    {
        return false;
    }
    !excluded.contains(&IpAddr::V4(ip))
}

fn is_interface_currently_usable(name: &str, excluded: &[IpAddr]) -> bool {
    if is_virtual_interface_name(name) {
        return false;
    }
    if let Ok(addrs) = if_addrs::get_if_addrs() {
        return addrs.into_iter().any(|a| {
            a.name == name
                && !a.is_loopback()
                && matches!(a.ip(), IpAddr::V4(v4) if is_usable_ipv4(v4, excluded))
        });
    }
    false
}

/// Detect the best active physical NIC, EVEN WHEN Clash Verge TUN has hijacked the default route!
pub fn detect_best_physical_interface(excluded: &[IpAddr]) -> Option<String> {
    // 1. On macOS, inspect `netstat -rn -f inet` for a non-virtual default route (which persists
    //    as an interface-scoped route `UGScIg en0` even when Clash TUN owns `0/1` & `128/1`!).
    #[cfg(target_os = "macos")]
    {
        if let Some(iface) = detect_macos_physical_default_route(excluded) {
            return Some(iface);
        }
    }

    // 2. Cross-platform heuristic over all non-virtual interfaces with usable IPv4 addresses.
    let addrs = if_addrs::get_if_addrs().ok()?;
    let mut candidates: Vec<(i32, String)> = Vec::new();

    for a in addrs {
        if a.is_loopback() || is_virtual_interface_name(&a.name) {
            continue;
        }
        let IpAddr::V4(v4) = a.ip() else {
            continue;
        };
        if !is_usable_ipv4(v4, excluded) {
            continue;
        }
        // Score common physical interface names highest
        let lower = a.name.to_ascii_lowercase();
        let score = if lower == "en0" {
            100
        } else if lower.starts_with("en") || lower.starts_with("eth") {
            90
        } else if lower.starts_with("wlan") || lower.starts_with("wl") || lower.contains("wi-fi") {
            85
        } else if lower.contains("ethernet") {
            88
        } else {
            50
        };
        if !candidates.iter().any(|(_, n)| n == &a.name) {
            candidates.push((score, a.name));
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next().map(|(_, name)| name)
}

#[cfg(target_os = "macos")]
fn detect_macos_physical_default_route(excluded: &[IpAddr]) -> Option<String> {
    let out = std::process::Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            let iface = cols[3];
            if !is_virtual_interface_name(iface) && is_interface_currently_usable(iface, excluded) {
                return Some(iface.to_string());
            }
        }
    }
    None
}

fn system_non_fake_dns_servers() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    #[cfg(unix)]
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                    if !ip.is_loopback()
                        && !is_clash_fake_ip(IpAddr::V4(ip))
                        && !ip.is_unspecified()
                        && !out.contains(&ip)
                    {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

fn parse_dns_addr(raw: &str) -> Result<SocketAddr> {
    if let Ok(ip) = IpAddr::from_str(raw) {
        return Ok(SocketAddr::new(ip, 53));
    }
    SocketAddr::from_str(raw)
        .map_err(|_| EcError::Config(format!("invalid local_dns_server '{raw}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_clash_fake_ip_range() {
        assert!(is_clash_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_clash_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254))));
        assert!(!is_clash_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));
        assert!(!is_clash_fake_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    }

    #[test]
    fn classifies_virtual_and_physical_interfaces() {
        assert!(is_virtual_interface_name("utun4"));
        assert!(is_virtual_interface_name("Meta"));
        assert!(is_virtual_interface_name("Clash"));
        assert!(is_virtual_interface_name("Wintun Userspace Tunnel"));
        assert!(is_virtual_interface_name("lo0"));
        assert!(is_virtual_interface_name("awdl0"));
        assert!(!is_virtual_interface_name("en0"));
        assert!(!is_virtual_interface_name("eth0"));
        assert!(!is_virtual_interface_name("wlan0"));
    }

    #[test]
    fn detects_clash_tun_by_fake_ip() {
        assert!(is_clash_tun_interface(
            "utun4",
            &[Ipv4Addr::new(198, 18, 0, 1)]
        ));
        assert!(!is_clash_tun_interface(
            "en0",
            &[Ipv4Addr::new(192, 168, 1, 20)]
        ));
    }
}
