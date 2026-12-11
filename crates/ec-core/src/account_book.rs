use crate::config::Config;
use crate::error::{Result, EcError};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const ACCOUNT_FILE_NAME: &str = "accounts.json";
const SECRET_KEY_FILE_NAME: &str = ".secret.key";
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountEntry {
    username: String,
    /// base64(12-byte nonce || AES-256-GCM ciphertext + 16-byte tag)
    /// Wire-compatible with Go easyconnect-desk's accounts.json!
    password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountFile {
    version: u32,
    accounts: Vec<AccountEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Multi-account encrypted credential store using AES-256-GCM.
/// Compatible with Go easyconnect-desk's `~/.config/easyconnect-desk/accounts.json` + `.secret.key`.
pub struct AccountBook {
    dir: PathBuf,
    key: [u8; 32],
    accounts: Mutex<Vec<AccountEntry>>,
}

impl AccountBook {
    pub fn open_default() -> Result<Self> {
        let dir = Config::default_dir()
            .ok_or_else(|| EcError::AccountBook("cannot determine home directory".into()))?;
        Self::open_at(dir)
    }

    pub fn open_at(dir: PathBuf) -> Result<Self> {
        let key = load_or_create_key(&dir)?;
        let file_path = dir.join(ACCOUNT_FILE_NAME);
        let accounts = if let Ok(data) = fs::read_to_string(&file_path) {
            match serde_json::from_str::<AccountFile>(&data) {
                Ok(af) if af.version == 1 => af.accounts,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        Ok(Self {
            dir,
            key,
            accounts: Mutex::new(accounts),
        })
    }

    pub fn list(&self) -> Vec<AccountSummary> {
        self.accounts
            .lock()
            .iter()
            .map(|a| AccountSummary {
                username: a.username.clone(),
                note: a.note.clone(),
            })
            .collect()
    }

    pub fn usernames(&self) -> Vec<String> {
        self.accounts
            .lock()
            .iter()
            .map(|a| a.username.clone())
            .collect()
    }

    pub fn add_or_update(&self, username: &str, password: &str, note: Option<String>) -> Result<()> {
        let username = username.trim();
        if username.is_empty() || password.is_empty() {
            return Err(EcError::AccountBook("学号和密码不能为空".into()));
        }
        let enc = encrypt_password(&self.key, password)?;
        let mut guard = self.accounts.lock();
        if let Some(entry) = guard.iter_mut().find(|a| a.username == username) {
            entry.password = enc;
            if note.is_some() {
                entry.note = note;
            }
        } else {
            guard.push(AccountEntry {
                username: username.to_string(),
                password: enc,
                note,
            });
        }
        save_locked(&self.dir, &guard)
    }

    pub fn remove(&self, username: &str) -> Result<()> {
        let mut guard = self.accounts.lock();
        let before = guard.len();
        guard.retain(|a| a.username != username);
        if guard.len() == before {
            return Err(EcError::AccountBook(format!("账号 '{username}' 不存在")));
        }
        save_locked(&self.dir, &guard)
    }

    pub fn password(&self, username: &str) -> Result<String> {
        let guard = self.accounts.lock();
        let entry = guard
            .iter()
            .find(|a| a.username == username)
            .ok_or_else(|| EcError::AccountBook(format!("账号 '{username}' 不存在")))?;
        decrypt_password(&self.key, &entry.password)
    }
}

fn load_or_create_key(dir: &Path) -> Result<[u8; 32]> {
    let key_path = dir.join(SECRET_KEY_FILE_NAME);
    if let Ok(raw) = fs::read_to_string(&key_path) {
        if let Ok(decoded) = BASE64.decode(raw.trim()) {
            if decoded.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
        }
    }

    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    let encoded = BASE64.encode(key);
    fs::write(&key_path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

fn save_locked(dir: &Path, accounts: &[AccountEntry]) -> Result<()> {
    fs::create_dir_all(dir)?;
    let af = AccountFile {
        version: 1,
        accounts: accounts.to_vec(),
    };
    let data = serde_json::to_string_pretty(&af)
        .map_err(|e| EcError::AccountBook(format!("serialize accounts: {e}")))?;
    let target = dir.join(ACCOUNT_FILE_NAME);
    let tmp = dir.join(".accounts-ec.tmp");
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &target)?;
    Ok(())
}

fn encrypt_password(key: &[u8; 32], password: &str) -> Result<String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| EcError::AccountBook(format!("init cipher: {e}")))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, password.as_bytes())
        .map_err(|e| EcError::AccountBook(format!("encrypt password: {e}")))?;

    let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    sealed.extend_from_slice(&nonce_bytes);
    sealed.extend_from_slice(&ciphertext);
    Ok(BASE64.encode(sealed))
}

fn decrypt_password(key: &[u8; 32], encoded: &str) -> Result<String> {
    let data = BASE64
        .decode(encoded.trim())
        .map_err(|e| EcError::AccountBook(format!("密码数据损坏: {e}")))?;
    if data.len() <= NONCE_LEN {
        return Err(EcError::AccountBook("密码数据损坏".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| EcError::AccountBook(format!("init cipher: {e}")))?;
    let nonce = Nonce::from_slice(&data[..NONCE_LEN]);
    let plaintext = cipher
        .decrypt(nonce, &data[NONCE_LEN..])
        .map_err(|_| EcError::AccountBook("密码解密失败（加密密钥已更换，请重新保存）".into()))?;
    String::from_utf8(plaintext)
        .map_err(|e| EcError::AccountBook(format!("UTF-8 decode error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn add_read_update_remove_accounts() {
        let dir = tempdir().unwrap();
        let book = AccountBook::open_at(dir.path().to_path_buf()).unwrap();
        assert!(book.list().is_empty());

        book.add_or_update("20230001", "pass1", Some("主账号".into()))
            .unwrap();
        book.add_or_update("20230002", "pass2", None).unwrap();
        assert_eq!(book.usernames(), vec!["20230001", "20230002"]);
        assert_eq!(book.password("20230001").unwrap(), "pass1");

        // Reopen from disk to verify persistence and decryption
        let reopened = AccountBook::open_at(dir.path().to_path_buf()).unwrap();
        assert_eq!(reopened.password("20230002").unwrap(), "pass2");

        reopened
            .add_or_update("20230001", "new_pass", None)
            .unwrap();
        assert_eq!(reopened.password("20230001").unwrap(), "new_pass");

        reopened.remove("20230002").unwrap();
        assert_eq!(reopened.usernames(), vec!["20230001"]);
    }
}
