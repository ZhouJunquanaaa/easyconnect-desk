use crate::error::{ChallengeKind, Result, EcError};
use crate::protocol::sangfor_tls::{connect_portal_tls12, PortalTlsStream, SangforTlsStream};
use crate::underlay::UnderlayDialer;
use async_trait::async_trait;
use regex::Regex;
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

const PORTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Interactive authentication challenge callback (implemented by CLI stdin prompt or Desktop UI modal).
#[async_trait]
pub trait ChallengeHandler: Send + Sync {
    async fn handle_challenge(
        &self,
        kind: ChallengeKind,
        message: &str,
        captcha_image: Option<&[u8]>,
    ) -> Result<String>;
}

/// Default non-interactive handler that surfaces `ChallengeRequired` to the caller.
pub struct FailingChallengeHandler;

#[async_trait]
impl ChallengeHandler for FailingChallengeHandler {
    async fn handle_challenge(
        &self,
        kind: ChallengeKind,
        message: &str,
        _captcha_image: Option<&[u8]>,
    ) -> Result<String> {
        Err(EcError::ChallengeRequired {
            kind,
            message: message.to_string(),
        })
    }
}

/// Minimal HTTP/1.1 client over our physical-NIC-bound `UnderlayDialer` + `PortalTlsStream`.
/// Guarantees that NO portal request ever leaks into Clash Verge TUN or system proxy env vars!
pub struct PortalHttpClient {
    underlay: Arc<UnderlayDialer>,
    host: String,
    port: u16,
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl PortalHttpClient {
    pub fn new(underlay: Arc<UnderlayDialer>, host: String, port: u16) -> Self {
        Self {
            underlay,
            host,
            port,
        }
    }

    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    async fn connect_tls(&self) -> Result<PortalTlsStream> {
        let tcp = self
            .underlay
            .connect_tcp(&self.host, self.port, PORTAL_TIMEOUT)
            .await?;
        match tokio::time::timeout(PORTAL_TIMEOUT, connect_portal_tls12(tcp, &self.host)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(tls12_err)) => {
                debug!(error = %tls12_err, "TLS 1.2 portal handshake failed, trying legacy TLS 1.1 fallback");
                let tcp2 = self
                    .underlay
                    .connect_tcp(&self.host, self.port, PORTAL_TIMEOUT)
                    .await?;
                let legacy = tokio::time::timeout(
                    PORTAL_TIMEOUT,
                    SangforTlsStream::connect_standard_tls11(tcp2),
                )
                .await
                .map_err(|_| EcError::Tls("legacy TLS 1.1 handshake timed out".into()))??;
                Ok(PortalTlsStream::LegacyTls11(legacy))
            }
            Err(_) => Err(EcError::Tls("TLS 1.2 handshake timed out".into())),
        }
    }

    pub async fn get(&self, path: &str, twf_id: Option<&str>, user_agent: Option<&str>) -> Result<HttpResponse> {
        self.request("GET", path, twf_id, user_agent, None).await
    }

    pub async fn post_form(
        &self,
        path: &str,
        twf_id: Option<&str>,
        user_agent: Option<&str>,
        form: &[(&str, &str)],
    ) -> Result<HttpResponse> {
        let encoded = encode_form(form);
        self.request("POST", path, twf_id, user_agent, Some(encoded.as_bytes()))
            .await
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        twf_id: Option<&str>,
        user_agent: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let mut stream = self.connect_tls().await?;
        let host_header = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        );
        if let Some(ua) = user_agent {
            req.push_str(&format!("User-Agent: {ua}\r\n"));
        }
        if let Some(cookie) = twf_id {
            if !cookie.is_empty() {
                req.push_str(&format!("Cookie: TWFID={cookie}\r\n"));
            }
        }
        if let Some(b) = body {
            req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");

        let mut raw = req.into_bytes();
        if let Some(b) = body {
            raw.extend_from_slice(b);
        }

        tokio::time::timeout(PORTAL_TIMEOUT, async {
            stream.write_all(&raw).await?;
            let resp_bytes = stream.read_to_end().await?;
            parse_http_response(&resp_bytes)
        })
        .await
        .map_err(|_| EcError::Protocol(format!("HTTPS request {method} {path} timed out")))?
    }

    /// Sangfor ECAgent token exchange: establishes a TLS connection, sends pipelined
    /// `/por/conf.csp` + `/por/rclist.csp` requests with `Cookie: TWFID=...`, and
    /// derives the 48-byte binary tunnel token from `hex(ServerHello.session_id)[..31] + "\0" + twfID`.
    pub async fn request_ec_agent_token(&self, twf_id: &str) -> Result<[u8; 48]> {
        if twf_id.len() != 16 {
            warn!(len = twf_id.len(), "TWFID length is not 16 bytes");
        }
        let mut stream = self.connect_tls().await?;
        let host_port = self.host_port();
        info!("ECAgent request: /por/conf.csp & /por/rclist.csp");

        let payload = format!(
            "GET /por/conf.csp HTTP/1.1\r\nHost: {host_port}\r\nCookie: TWFID={twf_id}\r\n\r\n\
             GET /por/rclist.csp HTTP/1.1\r\nHost: {host_port}\r\nCookie: TWFID={twf_id}\r\n\r\n"
        );

        let sid_bytes = stream.server_session_id().to_vec();
        let session_hex = hex::encode(&sid_bytes);
        debug!(session_id = %session_hex, "TLS ServerHello SessionID captured");

        if session_hex.len() < 31 {
            return Err(EcError::Protocol(format!(
                "TLS ServerHello SessionID too short ({} hex chars); server may have negotiated sessionless TLS",
                session_hex.len()
            )));
        }

        tokio::time::timeout(PORTAL_TIMEOUT, async {
            stream.write_all(payload.as_bytes()).await?;
            let mut probe = [0u8; 8];
            let n = stream.read_some(&mut probe).await?;
            if n == 0 {
                return Err(EcError::Protocol(
                    "ECAgent token request returned empty response".into(),
                ));
            }
            Ok::<_, EcError>(())
        })
        .await
        .map_err(|_| EcError::Protocol("ECAgent token request timed out".into()))??;

        let mut token_bytes = Vec::with_capacity(48);
        token_bytes.extend_from_slice(&session_hex.as_bytes()[..31]);
        token_bytes.push(0x00);
        token_bytes.extend_from_slice(twf_id.as_bytes());
        if token_bytes.len() != 48 {
            return Err(EcError::Protocol(format!(
                "unexpected token length {} (expected 48; TWFID len={})",
                token_bytes.len(),
                twf_id.len()
            )));
        }
        let mut token = [0u8; 48];
        token.copy_from_slice(&token_bytes);
        debug!(token = %hex::encode(token), "ECAgent 48-byte token acquired");
        Ok(token)
    }
}

pub struct AuthCredentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub totp_secret: &'a str,
}

/// Complete EasyConnect web authentication (password + optional captcha + optional SMS/TOTP)
/// and return the authorized `TWFID`.
pub async fn authenticate(
    http: &PortalHttpClient,
    creds: &AuthCredentials<'_>,
    challenge_handler: &dyn ChallengeHandler,
) -> Result<String> {
    info!(server = %http.host_port(), "Request: /por/login_auth.csp?apiversion=1");
    let resp = http
        .get("/por/login_auth.csp?apiversion=1", None, Some("EasyConnect_windows"))
        .await?;
    let body = String::from_utf8_lossy(&resp.body);
    debug!(response = %body, "login_auth.csp response");

    if let Some(ver) = extract_xml_tag(&body, "VPNVERSION") {
        info!(version = %ver, "VPN server version");
    }

    let mut twf_id = extract_xml_tag(&body, "TwfID")
        .ok_or_else(|| EcError::Auth(format!("missing <TwfID> in login_auth response: {body}")))?;
    info!(twf_id = %twf_id, "obtained initial TWFID");

    let rsa_key_hex = extract_xml_tag(&body, "RSA_ENCRYPT_KEY")
        .ok_or_else(|| EcError::Auth("missing <RSA_ENCRYPT_KEY> in login_auth response".into()))?;
    let rsa_exp_str = extract_xml_tag(&body, "RSA_ENCRYPT_EXP").unwrap_or_else(|| "65537".into());
    let csrf_code = extract_xml_tag(&body, "CSRF_RAND_CODE").unwrap_or_default();

    let plain_password = if !csrf_code.is_empty() {
        format!("{}_{}", creds.password, csrf_code)
    } else {
        creds.password.to_string()
    };

    let encrypted_password_hex = encrypt_sangfor_password(&rsa_key_hex, &rsa_exp_str, &plain_password)?;

    // Optional graphic captcha
    let mut rand_code = String::new();
    if extract_xml_tag(&body, "RndImg").as_deref() == Some("1") {
        info!("server requested graphic captcha (/por/rand_code.csp)");
        let cap_resp = http
            .get(
                "/por/rand_code.csp?apiversion=1",
                Some(&twf_id),
                Some("EasyConnect_windows"),
            )
            .await?;
        rand_code = challenge_handler
            .handle_challenge(
                ChallengeKind::Captcha,
                "请输入图形验证码",
                Some(&cap_resp.body),
            )
            .await?;
    }

    info!("Request: /por/login_psw.csp?anti_replay=1&encrypt=1&type=cs");
    let psw_resp = http
        .post_form(
            "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs",
            Some(&twf_id),
            Some("EasyConnect_windows"),
            &[
                ("svpn_rand_code", &rand_code),
                ("mitm", ""),
                ("svpn_req_randcode", &csrf_code),
                ("svpn_name", creds.username),
                ("svpn_password", &encrypted_password_hex),
            ],
        )
        .await?;
    let psw_body = String::from_utf8_lossy(&psw_resp.body);
    debug!(response = %psw_body, "login_psw.csp response");

    // Check secondary auth challenges
    if psw_body.contains("<NextService>auth/sms</NextService>")
        || psw_body.contains("<NextAuth>2</NextAuth>")
    {
        info!("SMS verification required");
        twf_id = complete_sms_auth(http, &twf_id, challenge_handler).await?;
        return Ok(twf_id);
    }

    if psw_body.contains("<NextService>auth/token</NextService>")
        || psw_body.contains("<NextAuth>7</NextAuth>")
        || psw_body.contains("<NextServiceSubType>totp</NextServiceSubType>")
    {
        info!("TOTP verification required");
        twf_id = complete_totp_auth(http, &twf_id, creds.totp_secret, challenge_handler).await?;
        return Ok(twf_id);
    }

    if psw_body.contains("<NextAuth>0</NextAuth>") {
        return Err(EcError::ChallengeRequired {
            kind: ChallengeKind::Cert,
            message: "服务端要求客户端证书认证".into(),
        });
    }

    if psw_body.contains("<NextAuth>") && !psw_body.contains("<NextAuth>-1</NextAuth>") {
        return Err(EcError::Auth(format!(
            "unsupported secondary auth required: {psw_body}"
        )));
    }

    if !psw_body.contains("<Result>1</Result>") {
        let msg = extract_xml_tag(&psw_body, "Message").unwrap_or_else(|| psw_body.to_string());
        return Err(EcError::Auth(format!(
            "Login failed: {msg}（请检查学号和密码，或确认是否被其他设备挤下线）"
        )));
    }

    if let Some(updated) = extract_xml_tag(&psw_body, "TwfID") {
        if !updated.is_empty() {
            twf_id = updated;
        }
    }

    info!("TWFID authorized successfully");
    Ok(twf_id)
}

async fn complete_sms_auth(
    http: &PortalHttpClient,
    twf_id: &str,
    challenge_handler: &dyn ChallengeHandler,
) -> Result<String> {
    let trigger = http
        .post_form(
            "/por/login_sms.csp?apiversion=1",
            Some(twf_id),
            Some("EasyConnect_windows"),
            &[],
        )
        .await?;
    let t_body = String::from_utf8_lossy(&trigger.body);
    if !t_body.contains("验证码已发送到您的手机")
        && !t_body.contains("请输入验证码")
        && !t_body.contains("<USER_PHONE>")
    {
        return Err(EcError::Auth(format!("unexpected SMS response: {t_body}")));
    }

    let code = challenge_handler
        .handle_challenge(ChallengeKind::Sms, "请输入手机短信验证码", None)
        .await?;

    let verify = http
        .post_form(
            "/por/login_sms1.csp?apiversion=1",
            Some(twf_id),
            Some("EasyConnect_windows"),
            &[("svpn_inputsms", code.trim())],
        )
        .await?;
    let v_body = String::from_utf8_lossy(&verify.body);
    if !v_body.contains("Auth sms suc") && !v_body.contains("欢迎访问") {
        return Err(EcError::Auth(format!("SMS verification failed: {v_body}")));
    }
    Ok(extract_xml_tag(&v_body, "TwfID").unwrap_or_else(|| twf_id.to_string()))
}

async fn complete_totp_auth(
    http: &PortalHttpClient,
    twf_id: &str,
    totp_secret: &str,
    challenge_handler: &dyn ChallengeHandler,
) -> Result<String> {
    let code = if !totp_secret.trim().is_empty() {
        generate_totp_code(totp_secret.trim())?
    } else {
        challenge_handler
            .handle_challenge(ChallengeKind::Totp, "请输入动态令牌（TOTP）验证码", None)
            .await?
    };

    let verify = http
        .post_form(
            "/por/login_token.csp",
            Some(twf_id),
            Some("EasyConnect_windows"),
            &[("svpn_inputtoken", code.trim())],
        )
        .await?;
    let v_body = String::from_utf8_lossy(&verify.body);
    if !v_body.contains("Totp auth succ") && !v_body.contains("suc") {
        return Err(EcError::Auth(format!("TOTP verification failed: {v_body}")));
    }
    Ok(extract_xml_tag(&v_body, "TwfID").unwrap_or_else(|| twf_id.to_string()))
}

fn generate_totp_code(secret_base32: &str) -> Result<String> {
    let secret = totp_rs::Secret::Encoded(secret_base32.to_string())
        .to_bytes()
        .map_err(|e| EcError::Auth(format!("invalid TOTP secret: {e}")))?;
    let totp = totp_rs::TOTP::new_unchecked(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        secret,
    );
    totp.generate_current()
        .map_err(|e| EcError::Auth(format!("generate TOTP: {e}")))
}

/// Ping `/por/update_session.csp` to prevent Sangfor idle session timeout.
/// Returns `Ok(false)` if server returned 404 (endpoint unsupported).
pub async fn update_session(http: &PortalHttpClient, twf_id: &str) -> Result<bool> {
    let path = format!("/por/update_session.csp?twfid={twf_id}&apiversion=1");
    let resp = http
        .get(&path, Some(twf_id), Some("EasyConnect_Linux_Ubuntu"))
        .await?;
    if resp.status == 404 {
        return Ok(false);
    }
    if resp.status != 200 {
        return Err(EcError::Protocol(format!(
            "update_session unexpected HTTP status {}",
            resp.status
        )));
    }
    let body = String::from_utf8_lossy(&resp.body);
    let msg = extract_xml_tag(&body, "Message").unwrap_or_default();
    let code = extract_xml_tag(&body, "ErrorCode").unwrap_or_default();
    if msg != "success" || code != "1" {
        return Err(EcError::Protocol(format!(
            "update_session failed: message={msg:?}, error_code={code:?}"
        )));
    }
    Ok(true)
}

pub fn encrypt_sangfor_password(modulus_hex: &str, exp_dec: &str, plaintext: &str) -> Result<String> {
    let n = BigUint::parse_bytes(modulus_hex.trim().as_bytes(), 16)
        .ok_or_else(|| EcError::Auth("invalid RSA modulus hex".into()))?;
    let e = BigUint::parse_bytes(exp_dec.trim().as_bytes(), 10)
        .ok_or_else(|| EcError::Auth("invalid RSA exponent".into()))?;
    let pub_key = RsaPublicKey::new(n, e)
        .map_err(|err| EcError::Auth(format!("invalid server RSA public key: {err}")))?;
    let encrypted = pub_key
        .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, plaintext.as_bytes())
        .map_err(|err| EcError::Auth(format!("RSA encrypt password: {err}")))?;
    Ok(hex::encode(encrypted))
}

pub fn extract_xml_tag(text: &str, tag: &str) -> Option<String> {
    let pattern = format!(r"<{tag}>([^<]*)</{tag}>");
    let re = Regex::new(&pattern).ok()?;
    re.captures(text)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        serializer.append_pair(k, v);
    }
    serializer.finish()
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| EcError::Protocol("malformed HTTP response (missing header separator)".into()))?;
    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| EcError::Protocol("empty HTTP status line".into()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| EcError::Protocol(format!("invalid HTTP status line: {status_line}")))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw[sep + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResponse { status, body })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[..crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| EcError::Protocol(format!("invalid HTTP chunk size: {size_str}")))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            out.extend_from_slice(input);
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }

    #[test]
    fn extracts_xml_tags_cleanly() {
        let xml = "<Auth><TwfID>0123456789abcdef</TwfID><Result>1</Result></Auth>";
        assert_eq!(extract_xml_tag(xml, "TwfID").as_deref(), Some("0123456789abcdef"));
        assert_eq!(extract_xml_tag(xml, "Result").as_deref(), Some("1"));
    }
}
