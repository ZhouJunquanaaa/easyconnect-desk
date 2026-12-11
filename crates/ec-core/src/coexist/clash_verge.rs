use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashVergeIntegration {
    pub clash_verge_detected: bool,
    pub clash_verge_config_dir: Option<String>,
    pub socks_addr: String,
    pub extend_script_js: String,
    pub merge_yaml: String,
}

/// Detect local Clash Verge Rev installation and generate ready-to-use Global Extend Script
/// (JS) and Merge YAML snippets that route authorized intranet traffic through EasyConnect Desk's
/// local SOCKS5 proxy while keeping the VPN gateway DIRECT and excluded from Clash Fake-IP.
pub fn build_clash_verge_integration(
    cfg: &Config,
    extra_domains: &[String],
) -> ClashVergeIntegration {
    let config_dir = detect_clash_verge_dir();
    let socks_addr = cfg
        .effective_socks_addr()
        .unwrap_or_else(|| "127.0.0.1:1080".to_string());
    let (socks_host, socks_port) = split_host_port(&socks_addr);

    let vpn_host = if cfg.server_address.trim().is_empty() {
        "vpn.example.edu.cn"
    } else {
        cfg.server_address.trim()
    };

    // Collect deduplicated custom + server-pushed intranet domains (excluding the VPN gateway itself)
    let mut domains: Vec<String> = Vec::new();
    for d in cfg.custom_proxy_domain.iter().chain(extra_domains.iter()) {
        let norm = d.trim().trim_start_matches("*.").to_ascii_lowercase();
        if !norm.is_empty()
            && norm != vpn_host.to_ascii_lowercase()
            && !domains.contains(&norm)
        {
            domains.push(norm);
        }
    }
    // Keep snippet readable if server pushes hundreds of domains
    domains.truncate(80);

    // 1. Clash Verge Rev Global Extend Script (JavaScript)
    let mut js_rules = Vec::new();
    js_rules.push(format!("    \"DOMAIN,{vpn_host},DIRECT\","));
    for d in &domains {
        js_rules.push(format!("    \"DOMAIN-SUFFIX,{d},EasyConnect-Desk\","));
    }
    js_rules.push("    \"IP-CIDR,10.0.0.0/8,EasyConnect-Desk,no-resolve\",".to_string());
    js_rules.push("    \"IP-CIDR,172.16.0.0/12,EasyConnect-Desk,no-resolve\",".to_string());

    let mut fake_ip_hosts = vec![format!("\"{vpn_host}\"")];
    for d in cfg.custom_proxy_domain.iter().take(10) {
        let norm = d.trim().trim_start_matches("*.").to_ascii_lowercase();
        if !norm.is_empty() {
            fake_ip_hosts.push(format!("\"*.{norm}\""));
        }
    }

    let extend_script_js = format!(
        r#"// EasyConnect Desk × Clash Verge Rev 全局扩展脚本
// 使用方法：Clash Verge Rev → 订阅 → 右键当前订阅（或「全局扩展脚本」）→ 粘贴保存即可
// 效果：全机所有应用（浏览器/终端/SSH/IDE/Python/Docker）访问内网自动走 EasyConnect Desk，
//      其余流量照常走 Clash Verge TUN，且 VPN 网关永远直连不被 Fake-IP 劫持。

function main(config) {{
  // 1. 注入本地 EasyConnect Desk SOCKS5 节点
  config.proxies = config.proxies || [];
  if (!config.proxies.some((p) => p.name === "EasyConnect-Desk")) {{
    config.proxies.push({{
      name: "EasyConnect-Desk",
      type: "socks5",
      server: "{socks_host}",
      port: {socks_port},
      udp: true,
    }});
  }}

  // 2. 将 VPN 网关加入 fake-ip-filter，避免 Clash Fake-IP 拦截底层隧道
  config.dns = config.dns || {{}};
  config.dns["fake-ip-filter"] = config.dns["fake-ip-filter"] || [];
  for (const host of [{fake_ip_filter}]) {{
    if (!config.dns["fake-ip-filter"].includes(host)) {{
      config.dns["fake-ip-filter"].push(host);
    }}
  }}

  // 3. 在最前面插入内网分流规则（网关直连，内网域名与私网网段走 EasyConnect-Desk）
  const vpnRules = [
{rules}
  ];
  config.rules = [...vpnRules, ...(config.rules || [])];

  return config;
}}
"#,
        socks_host = socks_host,
        socks_port = socks_port,
        fake_ip_filter = fake_ip_hosts.join(", "),
        rules = js_rules.join("\n")
    );

    // 2. Clash / Mihomo Merge YAML
    let mut yaml_rules = Vec::new();
    yaml_rules.push(format!("  - DOMAIN,{vpn_host},DIRECT"));
    for d in &domains {
        yaml_rules.push(format!("  - DOMAIN-SUFFIX,{d},EasyConnect-Desk"));
    }
    yaml_rules.push("  - IP-CIDR,10.0.0.0/8,EasyConnect-Desk,no-resolve".to_string());
    yaml_rules.push("  - IP-CIDR,172.16.0.0/12,EasyConnect-Desk,no-resolve".to_string());

    let merge_yaml = format!(
        r#"# EasyConnect Desk × Clash Verge Rev / Mihomo 扩展覆写配置 (Merge YAML)
prepend-proxies:
  - name: "EasyConnect-Desk"
    type: socks5
    server: {socks_host}
    port: {socks_port}
    udp: true

prepend-rules:
{rules}

dns:
  fake-ip-filter:
    - "{vpn_host}"
"#,
        socks_host = socks_host,
        socks_port = socks_port,
        vpn_host = vpn_host,
        rules = yaml_rules.join("\n")
    );

    ClashVergeIntegration {
        clash_verge_detected: config_dir.is_some(),
        clash_verge_config_dir: config_dir.map(|p| p.display().to_string()),
        socks_addr,
        extend_script_js,
        merge_yaml,
    }
}

fn split_host_port(addr: &str) -> (&str, u16) {
    if let Some((h, p)) = addr.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h, port);
        }
    }
    ("127.0.0.1", 1080)
}

fn detect_clash_verge_dir() -> Option<PathBuf> {
    let candidates: Vec<PathBuf> = {
        #[cfg(target_os = "macos")]
        {
            let mut v = Vec::new();
            if let Some(home) = dirs::home_dir() {
                let app_sup = home.join("Library").join("Application Support");
                v.push(app_sup.join("io.github.clash-verge-rev.clash-verge-rev"));
                v.push(app_sup.join("io.github.zzzgydi.clash-verge"));
            }
            v
        }
        #[cfg(target_os = "windows")]
        {
            let mut v = Vec::new();
            if let Some(roaming) = dirs::config_dir() {
                v.push(roaming.join("io.github.clash-verge-rev.clash-verge-rev"));
                v.push(roaming.join("io.github.zzzgydi.clash-verge"));
            }
            v
        }
        #[cfg(target_os = "linux")]
        {
            let mut v = Vec::new();
            if let Some(data) = dirs::data_local_dir() {
                v.push(data.join("io.github.clash-verge-rev.clash-verge-rev"));
                v.push(data.join("io.github.zzzgydi.clash-verge"));
            }
            v
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            Vec::new()
        }
    };

    candidates.into_iter().find(|p| p.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_clash_verge_script_and_yaml() {
        let mut cfg = Config::default();
        cfg.server_address = "vpn.example.edu.cn".into();
        cfg.socks_bind = "127.0.0.1:1088".into();
        cfg.custom_proxy_domain = vec!["cnki.net".into()];

        let info = build_clash_verge_integration(&cfg, &[]);
        assert!(info.extend_script_js.contains("port: 1088"));
        assert!(info.extend_script_js.contains("DOMAIN,vpn.example.edu.cn,DIRECT"));
        assert!(info.extend_script_js.contains("DOMAIN-SUFFIX,cnki.net,EasyConnect-Desk"));
        assert!(info.extend_script_js.contains("fake-ip-filter"));
        assert!(info.merge_yaml.contains("port: 1088"));
    }
}
