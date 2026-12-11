use parking_lot::Mutex;
use std::fs;
use std::path::PathBuf;
use tracing::{debug, info, warn};

const SSH_MANAGED_BEGIN: &str =
    "# >>> EasyConnect-Desk managed (auto-added while VPN connected, do not edit) >>>";
const SSH_MANAGED_END: &str = "# <<< EasyConnect-Desk managed <<<";

/// Manages a clearly-delimited block inside `~/.ssh/config` so `ssh` and VS Code Remote-SSH
/// seamlessly route RFC1918 intranet hosts through EasyConnect Desk's local SOCKS5 proxy while
/// Clash Verge TUN handles all other hosts.
pub struct SshConfigManager {
    inner: Mutex<SshState>,
}

struct SshState {
    path: Option<PathBuf>,
    applied: bool,
}

impl Default for SshConfigManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SshConfigManager {
    pub fn new() -> Self {
        let path = if cfg!(target_os = "macos") {
            dirs::home_dir().map(|h| h.join(".ssh").join("config"))
        } else {
            None
        };
        let mgr = Self {
            inner: Mutex::new(SshState {
                path,
                applied: false,
            }),
        };
        mgr.remove();
        mgr
    }

    pub fn state(&self) -> &'static str {
        let g = self.inner.lock();
        if g.path.is_none() {
            "unsupported"
        } else if g.applied {
            "on"
        } else {
            "off"
        }
    }

    pub fn apply(&self, socks_addr: &str) {
        let mut g = self.inner.lock();
        let Some(ref path) = g.path else {
            return;
        };
        let content = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                warn!(error = %e, "failed to read ~/.ssh/config");
                return;
            }
        };
        let updated = ensure_managed_block(&content, socks_addr);
        if updated != content {
            if let Err(e) = atomic_write(path, &updated) {
                warn!(error = %e, "failed to write ~/.ssh/config");
                return;
            }
            info!(path = %path.display(), %socks_addr, "SSH managed block applied");
        }
        g.applied = true;
    }

    pub fn remove(&self) {
        let mut g = self.inner.lock();
        let Some(ref path) = g.path else {
            return;
        };
        let Ok(content) = fs::read_to_string(path) else {
            g.applied = false;
            return;
        };
        let updated = remove_managed_block(&content);
        if updated != content {
            if let Err(e) = atomic_write(path, &updated) {
                warn!(error = %e, "failed to clean ~/.ssh/config");
                return;
            }
            debug!(path = %path.display(), "SSH managed block removed");
        }
        g.applied = false;
    }
}

fn build_managed_body(socks_addr: &str) -> String {
    format!(
        "# 内网 SSH 走本地 SOCKS5 代理；VPN 断开后本块自动移除\n\
         Match host \"172.16.*,172.24.*,172.25.*,10.*\"\n\
         \x20   ProxyCommand nc -X 5 -x {socks_addr} %h %p"
    )
}

pub fn ensure_managed_block(content: &str, socks_addr: &str) -> String {
    let body = build_managed_body(socks_addr);
    let block = format!("{SSH_MANAGED_BEGIN}\n{body}\n{SSH_MANAGED_END}");
    if let Some(begin) = content.find(SSH_MANAGED_BEGIN) {
        if let Some(rel_end) = content[begin..].find(SSH_MANAGED_END) {
            let mut abs_end = begin + rel_end + SSH_MANAGED_END.len();
            if content.as_bytes().get(abs_end) == Some(&b'\n') {
                abs_end += 1;
            }
            return format!("{}{}\n{}", &content[..begin], block, &content[abs_end..]);
        }
        let prefix = content[..begin].trim_end_matches('\n');
        return if prefix.is_empty() {
            format!("{block}\n")
        } else {
            format!("{prefix}\n\n{block}\n")
        };
    }

    let trimmed = content.trim_end_matches('\n');
    if trimmed.is_empty() {
        format!("{block}\n")
    } else {
        format!("{trimmed}\n\n{block}\n")
    }
}

pub fn remove_managed_block(content: &str) -> String {
    let Some(mut begin) = content.find(SSH_MANAGED_BEGIN) else {
        return content.to_string();
    };
    let end = if let Some(rel_end) = content[begin..].find(SSH_MANAGED_END) {
        let mut e = begin + rel_end + SSH_MANAGED_END.len();
        if content.as_bytes().get(e) == Some(&b'\n') {
            e += 1;
        }
        e
    } else {
        content.len()
    };
    if content[..begin].ends_with("\n\n") {
        begin -= 1;
    }
    let merged = format!("{}{}", &content[..begin], &content[end..]);
    let trimmed = merged.trim_end_matches('\n');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

fn atomic_write(path: &PathBuf, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_file_name(".ssh-config-ec.tmp");
    fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_managed_block_roundtrip_preserves_user_entries() {
        let orig = "Host github.com\n    User git\n";
        let applied = ensure_managed_block(orig, "127.0.0.1:1080");
        assert!(applied.contains("Host github.com"));
        assert!(applied.contains("nc -X 5 -x 127.0.0.1:1080 %h %p"));

        let updated = ensure_managed_block(&applied, "127.0.0.1:1089");
        assert_eq!(updated.matches(SSH_MANAGED_BEGIN).count(), 1);
        assert!(updated.contains("127.0.0.1:1089"));

        let removed = remove_managed_block(&updated);
        assert_eq!(removed, orig);
    }
}
