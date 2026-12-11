use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SysProxySnapshot {
    /// "on" | "off" | "conflict" | "unsupported"
    pub state: String,
    pub pac_url: Option<String>,
    pub chain_proxy: Option<String>,
    pub conflict_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct ChainProxy {
    kind: String, // "http" or "socks"
    addr: String,
}

impl ChainProxy {
    fn pac_return(&self) -> String {
        if self.kind == "socks" {
            format!("SOCKS5 {}", self.addr)
        } else {
            format!("PROXY {}", self.addr)
        }
    }
}

struct PacInner {
    pac_url: Option<String>,
    script: String,
    chain: Option<ChainProxy>,
    state: String,
    conflict_reason: Option<String>,
    applied_macos_services: Vec<String>,
    #[cfg(target_os = "windows")]
    applied_win: bool,
    #[cfg(target_os = "windows")]
    win_backup_url: Option<String>,
}

/// Manages local PAC HTTP server + OS automatic proxy (PAC) configuration.
///
/// Coexists cleanly with BOTH Clash Verge modes:
/// - **Clash Verge TUN mode**: System proxy is unused by Clash -> PAC returns `DIRECT` for
///   non-intranet traffic, which Clash Verge TUN transparently intercepts!
/// - **Clash System Proxy mode**: Detects Clash's manual proxy (e.g. `127.0.0.1:7897`) and
///   chains it into the PAC fallback so intranet traffic goes to EasyConnect Desk and external
///   traffic continues through Clash without clobbering Clash's settings!
pub struct SysProxyManager {
    inner: Arc<Mutex<PacInner>>,
    server_shutdown: Mutex<Option<watch::Sender<bool>>>,
}

impl Default for SysProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SysProxyManager {
    pub fn new() -> Self {
        let supported = cfg!(any(target_os = "macos", target_os = "windows"));
        let initial_state = if supported { "off" } else { "unsupported" }.to_string();
        let script = build_pac_script("127.0.0.1:1081", "127.0.0.1:1080", &[], None);
        Self {
            inner: Arc::new(Mutex::new(PacInner {
                pac_url: None,
                script,
                chain: None,
                state: initial_state,
                conflict_reason: None,
                applied_macos_services: Vec::new(),
                #[cfg(target_os = "windows")]
                applied_win: false,
                #[cfg(target_os = "windows")]
                win_backup_url: None,
            })),
            server_shutdown: Mutex::new(None),
        }
    }

    pub fn snapshot(&self) -> SysProxySnapshot {
        let g = self.inner.lock();
        SysProxySnapshot {
            state: g.state.clone(),
            pac_url: g.pac_url.clone(),
            chain_proxy: g.chain.as_ref().map(|c| c.addr.clone()),
            conflict_reason: g.conflict_reason.clone(),
        }
    }

    /// Start the tiny local PAC server on `127.0.0.1:58081..=58090` (idempotent).
    pub async fn ensure_pac_server(&self) -> Option<String> {
        if let Some(url) = self.inner.lock().pac_url.clone() {
            return Some(url);
        }
        let mut listener = None;
        let mut bound_port = 0u16;
        for port in 58081..=58090 {
            if let Ok(l) = TcpListener::bind(("127.0.0.1", port)).await {
                listener = Some(l);
                bound_port = port;
                break;
            }
        }
        let listener = listener?;
        let pac_url = format!("http://127.0.0.1:{bound_port}/proxy.pac");
        self.inner.lock().pac_url = Some(pac_url.clone());

        self.cleanup_stale(&pac_url);

        let (tx, mut rx) = watch::channel(false);
        *self.server_shutdown.lock() = Some(tx);
        let inner = self.inner.clone();
        let pac_url_log = pac_url.clone();

        tokio::spawn(async move {
            info!(pac_url = %pac_url_log, "local PAC server listening");
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { continue };
                        let script = inner.lock().script.clone();
                        tokio::spawn(async move {
                            let mut req = [0u8; 1024];
                            let _ = sock.read(&mut req).await;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\n\
                                 Cache-Control: no-cache\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n{}",
                                script.len(),
                                script
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        });
                    }
                }
            }
        });

        Some(pac_url)
    }

    pub fn apply(&self, http_addr: &str, socks_addr: &str, proxy_domains: &[String]) {
        let pac_url = match self.inner.lock().pac_url.clone() {
            Some(u) => u,
            None => return,
        };

        #[cfg(target_os = "macos")]
        {
            self.apply_macos(&pac_url, http_addr, socks_addr, proxy_domains);
        }
        #[cfg(target_os = "windows")]
        {
            self.apply_windows(&pac_url, http_addr, socks_addr, proxy_domains);
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = (pac_url, http_addr, socks_addr, proxy_domains);
        }
    }

    pub fn restore(&self) {
        #[cfg(target_os = "macos")]
        {
            let services = {
                let mut g = self.inner.lock();
                std::mem::take(&mut g.applied_macos_services)
            };
            if services.is_empty() {
                return;
            }
            for svc in services {
                let _ = std::process::Command::new("networksetup")
                    .args(["-setautoproxystate", &svc, "off"])
                    .output();
            }
            let mut g = self.inner.lock();
            g.chain = None;
            g.state = "off".to_string();
            g.conflict_reason = None;
            info!("macOS system PAC proxy restored");
        }
        #[cfg(target_os = "windows")]
        {
            let (was_applied, backup) = {
                let mut g = self.inner.lock();
                let a = g.applied_win;
                g.applied_win = false;
                (a, g.win_backup_url.take())
            };
            if !was_applied {
                return;
            }
            restore_windows_autoconfig(backup.as_deref());
            let mut g = self.inner.lock();
            g.chain = None;
            g.state = "off".to_string();
            g.conflict_reason = None;
            info!("Windows system PAC proxy restored");
        }
    }

    pub fn shutdown(&self) {
        self.restore();
        if let Some(tx) = self.server_shutdown.lock().take() {
            let _ = tx.send(true);
        }
    }

    fn cleanup_stale(&self, pac_url: &str) {
        #[cfg(target_os = "macos")]
        {
            for svc in macos_enabled_services() {
                if let Some((url, true)) = macos_auto_proxy(&svc) {
                    if url == pac_url
                        || (url.starts_with("http://127.0.0.1:5808") && url.ends_with("/proxy.pac"))
                    {
                        debug!(service = %svc, %url, "cleaning up stale PAC");
                        let _ = std::process::Command::new("networksetup")
                            .args(["-setautoproxystate", &svc, "off"])
                            .output();
                    }
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = pac_url;
        }
    }

    #[cfg(target_os = "macos")]
    fn apply_macos(
        &self,
        pac_url: &str,
        http_addr: &str,
        socks_addr: &str,
        proxy_domains: &[String],
    ) {
        if !self.inner.lock().applied_macos_services.is_empty() {
            return;
        }
        let services = macos_enabled_services();
        if services.is_empty() {
            let mut g = self.inner.lock();
            g.state = "conflict".into();
            g.conflict_reason = Some("未找到可用的 macOS 网络服务".into());
            return;
        }

        let mut targets = Vec::new();
        let mut mine = Vec::new();
        let mut chain: Option<ChainProxy> = None;

        for svc in services {
            if let Some((url, true)) = macos_auto_proxy(&svc) {
                if url == pac_url {
                    mine.push(svc);
                    continue;
                }
                let mut g = self.inner.lock();
                g.state = "conflict".into();
                g.conflict_reason = Some(format!(
                    "系统自动代理已被其他程序设置为 {url}（PAC 无法嵌套，请使用 Clash Verge 扩展脚本或切为手动代理）"
                ));
                return;
            }
            if chain.is_none() {
                chain = macos_manual_proxy(&svc);
            }
            targets.push(svc);
        }

        let script = build_pac_script(http_addr, socks_addr, proxy_domains, chain.as_ref());
        {
            let mut g = self.inner.lock();
            g.script = script;
            g.chain = chain.clone();
        }

        for svc in targets {
            let res = std::process::Command::new("networksetup")
                .args(["-setautoproxyurl", &svc, pac_url])
                .output();
            match res {
                Ok(out) if out.status.success() => mine.push(svc),
                Ok(out) => {
                    let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    warn!(service = %svc, error = %err_msg, "networksetup -setautoproxyurl failed");
                    let mut g = self.inner.lock();
                    g.applied_macos_services = mine;
                    g.state = "conflict".into();
                    g.conflict_reason = Some(format!("设置系统代理失败: {err_msg}"));
                    return;
                }
                Err(e) => {
                    let mut g = self.inner.lock();
                    g.applied_macos_services = mine;
                    g.state = "conflict".into();
                    g.conflict_reason = Some(format!("执行 networksetup 失败: {e}"));
                    return;
                }
            }
        }

        let mut g = self.inner.lock();
        g.applied_macos_services = mine;
        g.state = "on".into();
        g.conflict_reason = None;
        info!(%pac_url, chain = ?chain.map(|c| c.addr), "macOS system PAC applied");
    }

    #[cfg(target_os = "windows")]
    fn apply_windows(
        &self,
        pac_url: &str,
        http_addr: &str,
        socks_addr: &str,
        proxy_domains: &[String],
    ) {
        if self.inner.lock().applied_win {
            return;
        }
        let existing = read_windows_autoconfig();
        if let Some(ref url) = existing {
            if !url.is_empty() && url != pac_url {
                let mut g = self.inner.lock();
                g.state = "conflict".into();
                g.conflict_reason = Some(format!("系统自动代理已被占用: {url}"));
                return;
            }
        }
        let chain = read_windows_manual_proxy();
        let script = build_pac_script(http_addr, socks_addr, proxy_domains, chain.as_ref());
        {
            let mut g = self.inner.lock();
            g.script = script;
            g.chain = chain;
        }
        if let Err(e) = write_windows_autoconfig(pac_url) {
            let mut g = self.inner.lock();
            g.state = "conflict".into();
            g.conflict_reason = Some(format!("写入 Windows 注册表代理失败: {e}"));
            return;
        }
        let mut g = self.inner.lock();
        g.applied_win = true;
        g.win_backup_url = existing;
        g.state = "on".into();
        g.conflict_reason = None;
    }
}

fn build_pac_script(
    http_addr: &str,
    socks_addr: &str,
    proxy_domains: &[String],
    chain: Option<&ChainProxy>,
) -> String {
    let vpn = format!("PROXY {http_addr}; SOCKS5 {socks_addr}");
    let fallback = match chain {
        Some(c) if !c.addr.is_empty() => format!("{}; DIRECT", c.pac_return()),
        _ => "DIRECT".to_string(),
    };

    let mut unique_domains: Vec<String> = Vec::new();
    for d in proxy_domains {
        let norm = d.trim().trim_start_matches("*.").to_ascii_lowercase();
        if !norm.is_empty() && !unique_domains.contains(&norm) {
            unique_domains.push(norm);
        }
    }

    let domains_js = unique_domains
        .iter()
        .map(|d| format!("\"{}\"", d.replace('"', "")))
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "// EasyConnect Desk automatic proxy routing\n\
         var DOMAINS = [{domains_js}];\n\
         function FindProxyForURL(url, host) {{\n\
         \thost = host.toLowerCase();\n\
         \tfor (var i = 0; i < DOMAINS.length; i++) {{\n\
         \t\tvar d = DOMAINS[i];\n\
         \t\tif (host === d || shExpMatch(host, \"*.\" + d)) return \"{vpn}\";\n\
         \t}}\n\
         \tif (isPlainHostName(host)) return \"DIRECT\";\n\
         \tif (isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n\
         \t\tisInNet(host, \"172.16.0.0\", \"255.240.0.0\"))\n\
         \t\treturn \"{vpn}\";\n\
         \treturn \"{fallback}\";\n\
         }}\n",
        domains_js = domains_js,
        vpn = vpn,
        fallback = fallback
    )
}

#[cfg(target_os = "macos")]
fn macos_enabled_services() -> Vec<String> {
    let Ok(out) = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(ToString::to_string)
        .collect()
}

#[cfg(target_os = "macos")]
fn macos_auto_proxy(svc: &str) -> Option<(String, bool)> {
    let out = std::process::Command::new("networksetup")
        .args(["-getautoproxyurl", svc])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut url = String::new();
    let mut enabled = false;
    for line in text.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("URL:") {
            url = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("Enabled:") {
            enabled = v.contains("Yes");
        }
    }
    Some((url, enabled))
}

#[cfg(target_os = "macos")]
fn macos_manual_proxy(svc: &str) -> Option<ChainProxy> {
    for (cmd, kind) in [
        ("-getwebproxy", "http"),
        ("-getsecurewebproxy", "http"),
        ("-getsocksfirewallproxy", "socks"),
    ] {
        let Ok(out) = std::process::Command::new("networksetup")
            .args([cmd, svc])
            .output()
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        if !text.contains("Enabled: Yes") {
            continue;
        }
        let mut server = "";
        let mut port = "";
        for line in text.lines() {
            let l = line.trim();
            if let Some(v) = l.strip_prefix("Server:") {
                server = v.trim();
            } else if let Some(v) = l.strip_prefix("Port:") {
                port = v.trim();
            }
        }
        if !server.is_empty() && !port.is_empty() && port != "0" {
            return Some(ChainProxy {
                kind: kind.to_string(),
                addr: format!("{server}:{port}"),
            });
        }
    }
    None
}

#[cfg(target_os = "windows")]
const WIN_INET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(target_os = "windows")]
fn read_windows_autoconfig() -> Option<String> {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey(WIN_INET_KEY).ok()?;
    key.get_value::<String, _>("AutoConfigURL").ok()
}

#[cfg(target_os = "windows")]
fn read_windows_manual_proxy() -> Option<ChainProxy> {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey(WIN_INET_KEY).ok()?;
    let enabled: u32 = key.get_value("ProxyEnable").ok()?;
    if enabled == 0 {
        return None;
    }
    let server: String = key.get_value("ProxyServer").ok()?;
    let s = server.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    if !s.contains('=') {
        return Some(ChainProxy {
            kind: "http".into(),
            addr: s.to_string(),
        });
    }
    for part in s.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if !vl.is_empty() && (kl == "http" || kl == "https") {
                return Some(ChainProxy {
                    kind: "http".into(),
                    addr: vl.to_string(),
                });
            }
            if !vl.is_empty() && kl == "socks" {
                return Some(ChainProxy {
                    kind: "socks".into(),
                    addr: vl.to_string(),
                });
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn write_windows_autoconfig(url: &str) -> std::io::Result<()> {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(WIN_INET_KEY)?;
    key.set_value("AutoConfigURL", &url)?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn restore_windows_autoconfig(backup: Option<&str>) {
    use winreg::enums::*;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(WIN_INET_KEY, KEY_SET_VALUE) {
        if let Some(prev) = backup.filter(|s| !s.is_empty()) {
            let _ = key.set_value("AutoConfigURL", &prev);
        } else {
            let _ = key.delete_value("AutoConfigURL");
        }
    }
}
