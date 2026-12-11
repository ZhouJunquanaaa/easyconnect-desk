use thiserror::Error;

pub type Result<T> = std::result::Result<T, EcError>;

#[derive(Debug, Error)]
pub enum EcError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("additional authentication required: {kind}")]
    ChallengeRequired { kind: ChallengeKind, message: String },

    #[error("sangfor protocol error: {0}")]
    Protocol(String),

    /// Server returned cmd 0x08 (SHUTDOWN): session terminated permanently by server.
    #[error("sangfor: SHUTDOWN (cmd 0x08) — 会话已被服务端终止，需重新登录")]
    SangforShutdown,

    /// Server returned cmd 0x05/0x06/0x07/0x09 (RECONNECT_LATER).
    #[error("sangfor: RECONNECT_LATER (cmd 0x{0:02x}) — 服务端繁忙或会话冲突，请稍后重连")]
    SangforReconnectLater(u8),

    /// Client-side ACL enforcement: prevents sending unauthorized destinations into
    /// the L3 tunnel, which would cause Sangfor to terminate the session with SHUTDOWN.
    #[error("ACL denied: destination {0} is not in authorized campus resources")]
    AclDenied(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("underlay network error: {0}")]
    Underlay(String),

    #[error("userspace TCP/IP stack error: {0}")]
    Stack(String),

    #[error("DNS resolution error: {0}")]
    Dns(String),

    #[error("proxy server error: {0}")]
    Proxy(String),

    #[error("account book error: {0}")]
    AccountBook(String),

    #[error("system coexistence error: {0}")]
    Coexist(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    Sms,
    Totp,
    Captcha,
    Cert,
}

impl std::fmt::Display for ChallengeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChallengeKind::Sms => write!(f, "sms"),
            ChallengeKind::Totp => write!(f, "totp"),
            ChallengeKind::Captcha => write!(f, "captcha"),
            ChallengeKind::Cert => write!(f, "cert"),
        }
    }
}
