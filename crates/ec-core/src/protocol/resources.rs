use crate::error::{EcError, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use tracing::{debug, info};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceProto {
    All,
    Tcp,
    Udp,
    Icmp,
}

impl ResourceProto {
    pub fn matches(self, network: &str) -> bool {
        match self {
            ResourceProto::All => true,
            ResourceProto::Tcp => network.eq_ignore_ascii_case("tcp"),
            ResourceProto::Udp => network.eq_ignore_ascii_case("udp"),
            ResourceProto::Icmp => network.eq_ignore_ascii_case("icmp"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpResource {
    pub ip_min: Ipv4Addr,
    pub ip_max: Ipv4Addr,
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: ResourceProto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainResource {
    pub port_min: u16,
    pub port_max: u16,
    pub protocol: ResourceProto,
}

#[derive(Debug, Clone, Default)]
pub struct ServerResources {
    pub ip_resources: Vec<IpResource>,
    pub domain_resources: HashMap<String, Vec<DomainResource>>,
    pub dns_resources: HashMap<String, Vec<Ipv4Addr>>,
    pub dns_servers: Vec<Ipv4Addr>,
}

impl ServerResources {
    pub fn primary_dns(&self) -> Option<Ipv4Addr> {
        self.dns_servers.first().copied()
    }

    pub fn secondary_dns(&self) -> Option<Ipv4Addr> {
        self.dns_servers.get(1).copied()
    }

    /// Prepend standard private intranet ranges (`10.0.0.0/8` and `172.16.0.0/12`).
    /// Server-side ACL still governs what is actually reachable through the gateway.
    pub fn apply_default_private_subnets(&mut self) {
        let defaults = vec![
            IpResource {
                ip_min: Ipv4Addr::new(10, 0, 0, 0),
                ip_max: Ipv4Addr::new(10, 255, 255, 255),
                port_min: 1,
                port_max: 65535,
                protocol: ResourceProto::All,
            },
            IpResource {
                ip_min: Ipv4Addr::new(172, 16, 0, 0),
                ip_max: Ipv4Addr::new(172, 31, 255, 255),
                port_min: 1,
                port_max: 65535,
                protocol: ResourceProto::All,
            },
        ];
        let existing = std::mem::take(&mut self.ip_resources);
        self.ip_resources = defaults;
        self.ip_resources.extend(existing);
    }

    pub fn add_custom_proxy_domains(&mut self, domains: &[String]) {
        for domain in domains {
            let norm = normalize_hostname(domain);
            if !norm.is_empty() {
                self.domain_resources
                    .entry(norm)
                    .or_default()
                    .push(DomainResource {
                        port_min: 1,
                        port_max: 65535,
                        protocol: ResourceProto::All,
                    });
            }
        }
    }
}

/// Parse `/por/conf.csp` XML for `<Conf><Mline enable="1" list="..."/></Conf>`.
pub fn parse_line_list_from_config(xml: &str) -> Result<Vec<String>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) if e.name().as_ref() == b"Mline" => {
                let mut enable = String::new();
                let mut list = String::new();
                for attr in e.attributes().flatten() {
                    let key = attr.key.as_ref();
                    let val = attr.unescape_value().unwrap_or_default().into_owned();
                    if key == b"enable" {
                        enable = val;
                    } else if key == b"list" {
                        list = val;
                    }
                }
                if enable != "1" {
                    return Err(EcError::Protocol("server disabled Mline".into()));
                }
                let lines: Vec<String> = list
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if lines.is_empty() {
                    return Err(EcError::Protocol("empty Mline list".into()));
                }
                return Ok(lines);
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(EcError::Protocol(format!("parse conf.csp XML: {e}"))),
            _ => {}
        }
        buf.clear();
    }
    Err(EcError::Protocol("no Mline element found in conf.csp".into()))
}

/// Parse `/por/rclist.csp` XML into IP resources, domain resources, static DNS records, and DNS servers.
pub fn parse_server_resources(xml: &str, include_domains: bool) -> Result<ServerResources> {
    info!("parsing server resources (/por/rclist.csp)...");
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut res = ServerResources::default();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) => {
                let tag = e.name();
                if tag.as_ref() == b"Rc" {
                    parse_rc_element(&e, include_domains, &mut res);
                } else if tag.as_ref() == b"Dns" {
                    parse_dns_element(&e, &mut res);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(EcError::Protocol(format!("parse rclist.csp XML: {e}"))),
            _ => {}
        }
        buf.clear();
    }

    info!(
        ip_rules = res.ip_resources.len(),
        domain_rules = res.domain_resources.len(),
        dns_records = res.dns_resources.len(),
        dns_servers = ?res.dns_servers,
        "parsed server resources"
    );
    Ok(res)
}

fn parse_rc_element(
    e: &quick_xml::events::BytesStart<'_>,
    include_domains: bool,
    res: &mut ServerResources,
) {
    let mut rc_type = String::new();
    let mut proto_str = String::new();
    let mut hosts_str = String::new();
    let mut ports_str = String::new();

    for attr in e.attributes().flatten() {
        let val = attr.unescape_value().unwrap_or_default().into_owned();
        match attr.key.as_ref() {
            b"type" => rc_type = val,
            b"proto" => proto_str = val,
            b"host" => hosts_str = val,
            b"port" => ports_str = val,
            _ => {}
        }
    }

    if rc_type != "1" && rc_type != "2" {
        return;
    }
    let protocol = match proto_str.as_str() {
        "-1" => ResourceProto::All,
        "0" => ResourceProto::Tcp,
        "1" => ResourceProto::Udp,
        "2" => ResourceProto::Icmp,
        other => {
            debug!(proto = other, "unknown Rc proto");
            ResourceProto::All
        }
    };

    let hosts: Vec<&str> = hosts_str.split(';').collect();
    let ports: Vec<&str> = ports_str.split(';').collect();
    if hosts.len() != ports.len() {
        debug!("host/port count mismatch in Rc, skipping");
        return;
    }

    for (raw_host, port_range_str) in hosts.into_iter().zip(ports) {
        let Some((pmin_s, pmax_s)) = port_range_str.split_once('~') else {
            continue;
        };
        let (Ok(mut port_min), Ok(mut port_max)) =
            (pmin_s.trim().parse::<u16>(), pmax_s.trim().parse::<u16>())
        else {
            continue;
        };

        if let Some((ip_min_s, ip_max_s)) = raw_host.split_once('~') {
            if let (Ok(ip_min), Ok(ip_max)) = (
                ip_min_s.trim().parse::<Ipv4Addr>(),
                ip_max_s.trim().parse::<Ipv4Addr>(),
            ) {
                res.ip_resources.push(IpResource {
                    ip_min,
                    ip_max,
                    port_min,
                    port_max,
                    protocol,
                });
            }
            continue;
        }

        let mut host = raw_host.trim().to_string();
        if let Some((_, after)) = host.split_once("//") {
            host = after.to_string();
        }
        if let Some((before_slash, _)) = host.split_once('/') {
            host = before_slash.to_string();
        }
        host = host.replace('*', "");

        let mut explicit_port: Option<u16> = None;
        if let Some((h, p)) = host.rsplit_once(':') {
            if let Ok(parsed_p) = p.parse::<u16>() {
                explicit_port = Some(parsed_p);
                host = h.to_string();
            }
        }

        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if let Some(p) = explicit_port {
                port_min = p;
                port_max = p;
            }
            res.ip_resources.push(IpResource {
                ip_min: ip,
                ip_max: ip,
                port_min,
                port_max,
                protocol,
            });
        } else if include_domains {
            let norm = normalize_hostname(&host);
            if !norm.is_empty() {
                res.domain_resources
                    .entry(norm)
                    .or_default()
                    .push(DomainResource {
                        port_min,
                        port_max,
                        protocol,
                    });
            }
        }
    }
}

fn parse_dns_element(e: &quick_xml::events::BytesStart<'_>, res: &mut ServerResources) {
    for attr in e.attributes().flatten() {
        let val = attr.unescape_value().unwrap_or_default().into_owned();
        match attr.key.as_ref() {
            b"data" => {
                for entry in val.split(';').filter(|s| !s.is_empty()) {
                    let parts: Vec<&str> = entry.split(':').collect();
                    if parts.len() == 3 {
                        if let Ok(ip) = parts[2].trim().parse::<Ipv4Addr>() {
                            let host = normalize_hostname(parts[1]);
                            res.dns_resources.entry(host).or_default().push(ip);
                        }
                    }
                }
            }
            b"dnsserver" => {
                for srv in val.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Ok(ip) = srv.parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !res.dns_servers.contains(&ip) {
                            res.dns_servers.push(ip);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn normalize_hostname(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

/// Fast IPv4 range resource matcher.
#[derive(Debug, Clone, Default)]
pub struct IpResourceIndex {
    entries: Vec<(u32, u32, IpResource)>,
}

impl IpResourceIndex {
    pub fn new(resources: Vec<IpResource>) -> Self {
        let mut entries: Vec<(u32, u32, IpResource)> = resources
            .into_iter()
            .filter_map(|r| {
                let start = u32::from(r.ip_min);
                let end = u32::from(r.ip_max);
                if start <= end {
                    Some((start, end, r))
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by_key(|(start, _, _)| *start);
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn matches(&self, ip: Ipv4Addr, network: &str, port: u16) -> bool {
        let target = u32::from(ip);
        for (start, end, res) in &self.entries {
            if *start > target {
                break;
            }
            if target <= *end
                && res.protocol.matches(network)
                && (network == "icmp" || (res.port_min <= port && port <= res.port_max))
            {
                return true;
            }
        }
        false
    }
}

/// Domain suffix matcher (supports both exact match and subdomain suffix match).
#[derive(Debug, Clone, Default)]
pub struct DomainResourceIndex {
    rules: HashMap<String, Vec<DomainResource>>,
}

impl DomainResourceIndex {
    pub fn new(raw: HashMap<String, Vec<DomainResource>>) -> Self {
        let mut rules: HashMap<String, Vec<DomainResource>> = HashMap::new();
        for (domain, list) in raw {
            let norm = normalize_hostname(&domain);
            if !norm.is_empty() {
                rules.entry(norm).or_default().extend(list);
            }
        }
        Self { rules }
    }

    pub fn find_rules(&self, host: &str) -> Option<Vec<DomainResource>> {
        let norm = normalize_hostname(host);
        if norm.is_empty() {
            return None;
        }
        let mut collected = Vec::new();
        let mut current: &str = &norm;
        loop {
            if let Some(list) = self.rules.get(current) {
                collected.extend(list.iter().cloned());
            }
            match current.find('.') {
                Some(idx) => current = &current[idx + 1..],
                None => break,
            }
        }
        if collected.is_empty() {
            None
        } else {
            Some(collected)
        }
    }

    pub fn matches_domain(&self, host: &str, network: &str, port: u16) -> bool {
        let Some(rules) = self.find_rules(host) else {
            return false;
        };
        rules
            .iter()
            .any(|r| r.protocol.matches(network) && r.port_min <= port && port <= r.port_max)
    }

    pub fn all_domains(&self) -> Vec<String> {
        let mut out: Vec<String> = self.rules.keys().cloned().collect();
        out.sort();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_rules_and_dns_from_rclist() {
        let xml = r#"<Resource>
            <Rcs>
                <Rc type="1" proto="0" host="www.cnki.net" port="443~443" />
                <Rc type="1" proto="0" host="www.cnki.net" port="80~80" />
                <Rc type="1" proto="-1" host="10.0.0.1~10.0.0.255;172.16.1.5" port="1~65535;22~22" />
            </Rcs>
            <Dns data="1:intranet.example.edu.cn:10.1.2.3;" dnsserver="10.0.0.1;10.0.0.2" />
        </Resource>"#;

        let res = parse_server_resources(xml, true).unwrap();
        assert_eq!(res.dns_servers, vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        assert_eq!(
            res.dns_resources.get("intranet.example.edu.cn"),
            Some(&vec![Ipv4Addr::new(10, 1, 2, 3)])
        );

        let d_idx = DomainResourceIndex::new(res.domain_resources);
        assert!(d_idx.matches_domain("www.cnki.net", "tcp", 443));
        assert!(d_idx.matches_domain("www.cnki.net", "tcp", 80));
        assert!(!d_idx.matches_domain("www.cnki.net", "tcp", 22));

        let ip_idx = IpResourceIndex::new(res.ip_resources);
        assert!(ip_idx.matches(Ipv4Addr::new(10, 0, 0, 42), "tcp", 8080));
        assert!(ip_idx.matches(Ipv4Addr::new(172, 16, 1, 5), "tcp", 22));
        assert!(!ip_idx.matches(Ipv4Addr::new(172, 16, 1, 5), "tcp", 80));
    }

    #[test]
    fn domain_suffix_boundary_matching() {
        let mut map = HashMap::new();
        map.insert(
            "example.edu.cn".to_string(),
            vec![DomainResource {
                port_min: 1,
                port_max: 65535,
                protocol: ResourceProto::All,
            }],
        );
        let idx = DomainResourceIndex::new(map);
        assert!(idx.matches_domain("example.edu.cn", "tcp", 443));
        assert!(idx.matches_domain("lib.example.edu.cn", "tcp", 443));
        assert!(idx.matches_domain("a.b.example.edu.cn", "tcp", 80));
        assert!(!idx.matches_domain("notexample.edu.cn", "tcp", 443));
    }

    #[test]
    fn parses_mline_config() {
        let xml = r#"<Conf><Mline enable="1" list="vpn1.example.edu.cn:443;vpn2.example.edu.cn:443;" /></Conf>"#;
        let lines = parse_line_list_from_config(xml).unwrap();
        assert_eq!(lines, vec!["vpn1.example.edu.cn:443", "vpn2.example.edu.cn:443"]);
    }
}
