use crate::error::{EcError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortForwardingRule {
    /// "tcp" or "udp"
    pub network_type: String,
    pub bind_address: String,
    pub remote_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomDnsEntry {
    pub host_name: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub protocol: String,
    pub server_address: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub totp_secret: String,
    pub twf_id: String,

    // Local proxies (zero virtual NIC, zero routing table edits)
    pub socks_bind: String,
    pub socks_user: String,
    pub socks_passwd: String,
    pub http_bind: String,
    pub dial_direct_proxy: String,

    // Routing & resource behavior
    pub disable_server_config: bool,
    /// When false, automatically routes common private subnets (10.0.0.0/8, 172.16.0.0/12)
    /// into the VPN tunnel in addition to server-pushed resources.
    pub disable_private_subnets: bool,
    pub skip_domain_resource: bool,
    pub disable_multi_line: bool,
    pub proxy_all: bool,
    pub custom_proxy_domain: Vec<String>,

    // Tunnel DNS
    pub disable_remote_dns: bool,
    pub remote_dns_server: String,
    pub secondary_dns_server: String,
    pub dns_ttl: u64,
    pub dns_server_bind: String,
    pub local_dns_server: String,
    pub custom_dns: Vec<CustomDnsEntry>,

    // Keep-alive & reconnect
    pub disable_keep_alive: bool,
    pub keep_alive_url: String,
    pub auto_reconnect: bool,

    // Underlay anti-conflict (Clash Verge TUN protection)
    pub bind_interface: String,
    pub auto_detect_interface: bool,
    pub bypass_clash_fake_ip: bool,

    // Coexistence & Desktop preferences
    pub enable_system_pac: bool,
    pub enable_ssh_config: bool,
    pub auto_connect: bool,
    pub auto_check_updates: bool,

    // Port forwarding
    pub port_forwarding: Vec<PortForwardingRule>,

    // Diagnostics
    pub debug_dump: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            protocol: "easyconnect".to_string(),
            server_address: String::new(),
            server_port: 443,
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            twf_id: String::new(),

            socks_bind: "127.0.0.1:1080".to_string(),
            socks_user: String::new(),
            socks_passwd: String::new(),
            http_bind: "127.0.0.1:1081".to_string(),
            dial_direct_proxy: String::new(),

            disable_server_config: false,
            disable_private_subnets: false,
            skip_domain_resource: false,
            disable_multi_line: false,
            proxy_all: false,
            custom_proxy_domain: Vec::new(),

            disable_remote_dns: false,
            remote_dns_server: "auto".to_string(),
            secondary_dns_server: "auto".to_string(),
            dns_ttl: 3600,
            dns_server_bind: String::new(),
            local_dns_server: String::new(),
            custom_dns: Vec::new(),

            disable_keep_alive: false,
            keep_alive_url: String::new(),
            auto_reconnect: true,

            bind_interface: String::new(),
            auto_detect_interface: true,
            bypass_clash_fake_ip: true,

            enable_system_pac: true,
            enable_ssh_config: cfg!(target_os = "macos"),
            auto_connect: false,
            auto_check_updates: true,

            port_forwarding: Vec::new(),
            debug_dump: false,
        }
    }
}

impl Config {
    /// Default config directory: `~/.config/easyconnect-desk`.
    pub fn default_dir() -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(".config").join("easyconnect-desk"))
    }

    /// Default config file path: `~/.config/easyconnect-desk/config.toml`.
    pub fn default_path() -> Option<PathBuf> {
        Self::default_dir().map(|d| d.join("config.toml"))
    }

    pub fn exists_default() -> bool {
        Self::default_path().map(|p| p.exists()).unwrap_or(false)
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|e| {
            EcError::Config(format!("failed to read config {}: {}", path.display(), e))
        })?;
        let cfg: Config = toml::from_str(&content).map_err(|e| {
            EcError::Config(format!("failed to parse config {}: {}", path.display(), e))
        })?;
        cfg.validate_basic()?;
        Ok(cfg)
    }

    pub fn load_default_or_new() -> Self {
        if let Some(path) = Self::default_path() {
            if path.exists() {
                if let Ok(cfg) = Self::load_from_path(&path) {
                    return cfg;
                }
            }
        }
        Self::default()
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| EcError::Config(format!("serialize config: {e}")))?;

        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, serialized)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn save_default(&self) -> Result<PathBuf> {
        let path = Self::default_path()
            .ok_or_else(|| EcError::Config("cannot determine home directory".into()))?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    pub fn validate_basic(&self) -> Result<()> {
        if self.protocol != "easyconnect" {
            return Err(EcError::Config(format!(
                "unsupported protocol '{}' (only 'easyconnect' is supported)",
                self.protocol
            )));
        }
        if self.server_port == 0 {
            return Err(EcError::Config("server_port must be 1..=65535".into()));
        }
        for pf in &self.port_forwarding {
            if pf.network_type != "tcp" && pf.network_type != "udp" {
                return Err(EcError::Config(format!(
                    "port forwarding network_type must be 'tcp' or 'udp', got '{}'",
                    pf.network_type
                )));
            }
            if pf.bind_address.is_empty() || pf.remote_address.is_empty() {
                return Err(EcError::Config(
                    "port forwarding bind_address and remote_address must be non-empty".into(),
                ));
            }
        }
        for dns in &self.custom_dns {
            if dns.host_name.is_empty() || dns.ip.parse::<std::net::IpAddr>().is_err() {
                return Err(EcError::Config(format!(
                    "invalid custom_dns entry: {} -> {}",
                    dns.host_name, dns.ip
                )));
            }
        }
        Ok(())
    }

    pub fn validate_credentials(&self) -> Result<()> {
        self.validate_basic()?;
        if self.server_address.trim().is_empty() {
            return Err(EcError::Config(
                "请先配置 EasyConnect VPN 网关地址（例如 vpn.example.edu.cn）".into(),
            ));
        }
        let has_user_pass = !self.username.trim().is_empty() && !self.password.is_empty();
        let has_twf = !self.twf_id.trim().is_empty();
        if !has_user_pass && !has_twf {
            return Err(EcError::Config(
                "请先配置登录账号和密码（或提供 TWFID）".into(),
            ));
        }
        Ok(())
    }

    pub fn has_credentials(&self) -> bool {
        !self.server_address.trim().is_empty()
            && ((!self.username.trim().is_empty() && !self.password.is_empty())
                || !self.twf_id.trim().is_empty())
    }

    pub fn server_host_port(&self) -> String {
        let host = self.server_address.trim();
        if host.is_empty() {
            String::new()
        } else {
            format!("{host}:{}", self.server_port)
        }
    }

    pub fn effective_socks_addr(&self) -> Option<String> {
        normalize_local_addr(&self.socks_bind)
    }

    pub fn effective_http_addr(&self) -> Option<String> {
        normalize_local_addr(&self.http_bind)
    }
}

pub fn normalize_local_addr(bind: &str) -> Option<String> {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(port) = trimmed.strip_prefix(':') {
        return Some(format!("127.0.0.1:{port}"));
    }
    if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
        return Some(format!("127.0.0.1:{port}"));
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_minimal_toml_with_safe_defaults() {
        let sample = r#"
protocol = "easyconnect"
server_address = "vpn.example.edu.cn"
server_port = 443
username = "20240001"
password = "secret"
socks_bind = ":1080"
http_bind = ":1081"
"#;
        let cfg: Config = toml::from_str(sample).expect("parse toml");
        assert_eq!(cfg.server_address, "vpn.example.edu.cn");
        assert_eq!(cfg.username, "20240001");
        assert_eq!(cfg.effective_socks_addr().as_deref(), Some("127.0.0.1:1080"));
        assert!(cfg.auto_detect_interface);
        assert!(cfg.bypass_clash_fake_ip);
        assert!(cfg.auto_check_updates);
    }

    #[test]
    fn roundtrip_save_and_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = Config::default();
        cfg.server_address = "vpn.example.edu.cn".into();
        cfg.username = "20241234".into();
        cfg.password = "p@ss\"word".into();
        cfg.port_forwarding.push(PortForwardingRule {
            network_type: "tcp".into(),
            bind_address: "127.0.0.1:2222".into(),
            remote_address: "172.16.1.10:22".into(),
        });
        cfg.save_to_path(&path).unwrap();

        let loaded = Config::load_from_path(&path).unwrap();
        assert_eq!(loaded.server_address, "vpn.example.edu.cn");
        assert_eq!(loaded.username, "20241234");
        assert_eq!(loaded.password, "p@ss\"word");
        assert_eq!(loaded.port_forwarding.len(), 1);
    }
}
