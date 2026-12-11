use crate::error::{Result, EcError};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::Pkcs1v15Encrypt;
use rsa::RsaPublicKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha1::Sha1;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::debug;
use x509_parser::prelude::FromDer;

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;

const TLS_VER_1_1: [u8; 2] = [0x03, 0x02];
const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APP_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_CERTIFICATE: u8 = 11;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

const CIPHER_TLS_RSA_WITH_RC4_128_SHA: u16 = 0x0005;
const CIPHER_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;

const MAX_PLAINTEXT_LEN: usize = 16384;
const MAC_LEN: usize = 20;

/// Minimal RFC-compliant RC4 stream cipher (used exclusively for Sangfor's legacy
/// TLS 1.1 `TLS_RSA_WITH_RC4_128_SHA` L3IP tunnel, which Sangfor M7.6.8 mandates).
#[derive(Clone)]
struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, val) in s.iter_mut().enumerate() {
            *val = idx as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply_keystream(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[self.s[self.i as usize].wrapping_add(self.s[self.j as usize]) as usize];
            *byte ^= k;
        }
    }
}

/// Pure-Rust TLS 1.1 `TLS_RSA_WITH_RC4_128_SHA` stream tailored for Sangfor EasyConnect.
///
/// Sangfor EasyConnect multiplexes its L3 IP tunnel and HTTPS portal on port 443
/// by inspecting a custom TLS 1.1 ClientHello whose 32-byte `SessionId` begins with
/// `b"L3IP"` and includes the RFC 6520 Heartbeat extension (`0x000f`).
pub struct SangforTlsStream<S> {
    io: S,
    client_mac_key: [u8; 20],
    server_mac_key: [u8; 20],
    client_rc4: Rc4,
    server_rc4: Rc4,
    client_seq: u64,
    server_seq: u64,
    server_session_id: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SangforTlsStream<S> {
    /// Connect using Sangfor's special L3IP ClientHello (`SessionId = "L3IP\0..."`).
    pub async fn connect_l3ip(io: S) -> Result<Self> {
        let mut session_id = [0u8; 32];
        session_id[0..4].copy_from_slice(b"L3IP");
        Self::handshake(io, &session_id, true).await
    }

    /// Connect using standard TLS 1.1 RC4-128-SHA (fallback for legacy HTTPS servers).
    pub async fn connect_standard_tls11(io: S) -> Result<Self> {
        Self::handshake(io, &[], false).await
    }

    pub fn server_session_id(&self) -> &[u8] {
        &self.server_session_id
    }

    async fn handshake(mut io: S, session_id: &[u8], include_heartbeat_ext: bool) -> Result<Self> {
        let mut transcript = Vec::with_capacity(4096);

        // 1. Send ClientHello
        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let client_hello = build_client_hello(&client_random, session_id, include_heartbeat_ext);
        transcript.extend_from_slice(&client_hello);
        write_raw_record(&mut io, RECORD_HANDSHAKE, TLS_VER_1_1, &client_hello).await?;
        io.flush().await?;

        // 2. Read ServerHello, Certificate, ..., ServerHelloDone
        let mut hs_reader = HandshakeReader::new();
        let mut server_random = [0u8; 32];
        let mut server_session_id = Vec::new();
        let mut server_rsa_pub: Option<RsaPublicKey> = None;
        let mut got_server_hello = false;

        loop {
            let (hs_type, raw_msg) = hs_reader.next_message(&mut io).await?;
            transcript.extend_from_slice(&raw_msg);
            let body = &raw_msg[4..];

            match hs_type {
                HS_SERVER_HELLO => {
                    let parsed = parse_server_hello(body)?;
                    if parsed.cipher_suite != CIPHER_TLS_RSA_WITH_RC4_128_SHA {
                        return Err(EcError::Tls(format!(
                            "server chose unsupported cipher suite 0x{:04x}",
                            parsed.cipher_suite
                        )));
                    }
                    server_random = parsed.server_random;
                    server_session_id = parsed.session_id;
                    got_server_hello = true;
                    debug!(
                        session_id_len = server_session_id.len(),
                        "Sangfor TLS 1.1 ServerHello received"
                    );
                }
                HS_CERTIFICATE => {
                    server_rsa_pub = Some(parse_first_rsa_pubkey_from_cert_msg(body)?);
                }
                HS_SERVER_HELLO_DONE => {
                    break;
                }
                other => {
                    debug!(hs_type = other, "ignoring optional server handshake message");
                }
            }
        }

        if !got_server_hello {
            return Err(EcError::Tls("missing ServerHello".into()));
        }
        let rsa_pub = server_rsa_pub
            .ok_or_else(|| EcError::Tls("missing server RSA Certificate".into()))?;

        // 3. Generate PreMasterSecret (TLS 1.1 version prefix 0x0302 + 46 random bytes)
        let mut premaster = [0u8; 48];
        premaster[0..2].copy_from_slice(&TLS_VER_1_1);
        rand::thread_rng().fill_bytes(&mut premaster[2..]);

        let encrypted_pms = rsa_pub
            .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &premaster)
            .map_err(|e| EcError::Tls(format!("RSA encrypt premaster secret: {e}")))?;

        let mut cke_body = Vec::with_capacity(2 + encrypted_pms.len());
        cke_body.extend_from_slice(&(encrypted_pms.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(&encrypted_pms);
        let cke_msg = wrap_handshake_msg(HS_CLIENT_KEY_EXCHANGE, &cke_body);
        transcript.extend_from_slice(&cke_msg);

        // 4. Derive master_secret & key_block using TLS 1.1 PRF
        let mut ms_seed = [0u8; 64];
        ms_seed[..32].copy_from_slice(&client_random);
        ms_seed[32..].copy_from_slice(&server_random);
        let master_secret = tls11_prf(&premaster, b"master secret", &ms_seed, 48);

        let mut kb_seed = [0u8; 64];
        kb_seed[..32].copy_from_slice(&server_random);
        kb_seed[32..].copy_from_slice(&client_random);
        // Key block for RC4-128-SHA: 20 + 20 + 16 + 16 = 72 bytes (no IV needed)
        let key_block = tls11_prf(&master_secret, b"key expansion", &kb_seed, 72);

        let mut client_mac_key = [0u8; 20];
        let mut server_mac_key = [0u8; 20];
        client_mac_key.copy_from_slice(&key_block[0..20]);
        server_mac_key.copy_from_slice(&key_block[20..40]);
        let client_rc4 = Rc4::new(&key_block[40..56]);
        let server_rc4 = Rc4::new(&key_block[56..72]);

        let mut stream = Self {
            io,
            client_mac_key,
            server_mac_key,
            client_rc4,
            server_rc4,
            client_seq: 0,
            server_seq: 0,
            server_session_id,
            read_buf: Vec::new(),
            read_pos: 0,
        };

        // 5. Send ClientKeyExchange (plaintext), ChangeCipherSpec (plaintext), Finished (encrypted)
        // Coalesce the entire flight into a single TCP write to avoid fragmented handshake packets.
        let client_verify_digest = md5_sha1_digest(&transcript);
        let client_verify_data = tls11_prf(
            &master_secret,
            b"client finished",
            &client_verify_digest,
            12,
        );
        let finished_msg = wrap_handshake_msg(HS_FINISHED, &client_verify_data);
        transcript.extend_from_slice(&finished_msg);

        let mut flight = Vec::with_capacity(cke_msg.len() + finished_msg.len() + 64);
        append_raw_record(&mut flight, RECORD_HANDSHAKE, TLS_VER_1_1, &cke_msg);
        append_raw_record(&mut flight, RECORD_CHANGE_CIPHER_SPEC, TLS_VER_1_1, &[1u8]);
        let enc_fin = stream.encrypt_record_payload(RECORD_HANDSHAKE, &finished_msg)?;
        append_raw_record(&mut flight, RECORD_HANDSHAKE, TLS_VER_1_1, &enc_fin);
        stream.io.write_all(&flight).await?;
        stream.io.flush().await?;

        // 6. Read Server ChangeCipherSpec
        loop {
            let (rec_type, _ver, payload) = read_raw_record(&mut stream.io).await?;
            match rec_type {
                RECORD_CHANGE_CIPHER_SPEC => {
                    if payload != [1u8] {
                        return Err(EcError::Tls("invalid server ChangeCipherSpec".into()));
                    }
                    break;
                }
                RECORD_ALERT => {
                    return Err(decode_alert_at("after ClientKeyExchange/Finished", &payload));
                }
                other => {
                    return Err(EcError::Tls(format!(
                        "expected ChangeCipherSpec, got record type {other}"
                    )));
                }
            }
        }

        // 7. Read encrypted Server Finished and verify
        let (rec_type, server_fin_plain) = stream.read_encrypted_record().await?;
        if rec_type == RECORD_ALERT {
            return Err(decode_alert_at("during Server Finished", &server_fin_plain));
        }
        if rec_type != RECORD_HANDSHAKE
            || server_fin_plain.len() < 16
            || server_fin_plain[0] != HS_FINISHED
        {
            return Err(EcError::Tls("invalid server Finished message".into()));
        }
        let expected_server_digest = md5_sha1_digest(&transcript);
        let expected_server_verify = tls11_prf(
            &master_secret,
            b"server finished",
            &expected_server_digest,
            12,
        );
        if server_fin_plain[4..16].ct_eq(&expected_server_verify).unwrap_u8() != 1 {
            return Err(EcError::Tls("server Finished verify_data mismatch".into()));
        }

        debug!("Sangfor TLS 1.1 handshake completed");
        Ok(stream)
    }

    /// Write an entire application-data slice (chunked at TLS record boundary).
    pub async fn write_app_data(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_PLAINTEXT_LEN) {
            self.write_encrypted_record(RECORD_APP_DATA, chunk).await?;
        }
        self.io.flush().await?;
        Ok(())
    }

    /// Read one complete TLS ApplicationData record (ideal for Sangfor L3IP packets
    /// where each record holds a single IPv4 packet or control reply).
    /// Returns `Ok(None)` on clean EOF / `close_notify`.
    pub async fn read_app_record(&mut self) -> Result<Option<Vec<u8>>> {
        if self.read_pos < self.read_buf.len() {
            let rem = self.read_buf.split_off(self.read_pos);
            self.read_buf.clear();
            self.read_pos = 0;
            return Ok(Some(rem));
        }
        loop {
            match self.read_encrypted_record().await {
                Ok((RECORD_APP_DATA, data)) => {
                    if !data.is_empty() {
                        return Ok(Some(data));
                    }
                }
                Ok((RECORD_ALERT, data)) => {
                    if data.len() >= 2 && data[1] == 0 {
                        // close_notify
                        return Ok(None);
                    }
                    return Err(decode_alert(&data));
                }
                Ok((other, _)) => {
                    debug!(record_type = other, "ignoring non-app TLS record");
                }
                Err(EcError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Read up to `buf.len()` bytes of decrypted application data.
    pub async fn read_some(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.read_pos >= self.read_buf.len() {
            match self.read_app_record().await? {
                Some(rec) => {
                    self.read_buf = rec;
                    self.read_pos = 0;
                }
                None => return Ok(0),
            }
        }
        let avail = self.read_buf.len() - self.read_pos;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + to_copy]);
        self.read_pos += to_copy;
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        }
        Ok(to_copy)
    }

    fn encrypt_record_payload(&mut self, rec_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mac = compute_record_mac(
            &self.client_mac_key,
            self.client_seq,
            rec_type,
            TLS_VER_1_1,
            plaintext,
        );
        self.client_seq = self
            .client_seq
            .checked_add(1)
            .ok_or_else(|| EcError::Tls("TLS write sequence number overflow".into()))?;

        let mut payload = Vec::with_capacity(plaintext.len() + MAC_LEN);
        payload.extend_from_slice(plaintext);
        payload.extend_from_slice(&mac);
        self.client_rc4.apply_keystream(&mut payload);
        Ok(payload)
    }

    async fn write_encrypted_record(&mut self, rec_type: u8, plaintext: &[u8]) -> Result<()> {
        let payload = self.encrypt_record_payload(rec_type, plaintext)?;
        write_raw_record(&mut self.io, rec_type, TLS_VER_1_1, &payload).await
    }

    async fn read_encrypted_record(&mut self) -> Result<(u8, Vec<u8>)> {
        let (rec_type, ver, mut payload) = read_raw_record(&mut self.io).await?;
        self.server_rc4.apply_keystream(&mut payload);
        if payload.len() < MAC_LEN {
            return Err(EcError::Tls("TLS record shorter than HMAC-SHA1 tag".into()));
        }
        let plain_len = payload.len() - MAC_LEN;
        let received_mac = &payload[plain_len..];
        let plaintext = &payload[..plain_len];

        let expected_mac = compute_record_mac(
            &self.server_mac_key,
            self.server_seq,
            rec_type,
            ver,
            plaintext,
        );
        self.server_seq = self
            .server_seq
            .checked_add(1)
            .ok_or_else(|| EcError::Tls("TLS read sequence number overflow".into()))?;

        if received_mac.ct_eq(&expected_mac).unwrap_u8() != 1 {
            return Err(EcError::Tls("TLS record MAC verification failed".into()));
        }

        payload.truncate(plain_len);
        Ok((rec_type, payload))
    }
}

fn compute_record_mac(
    mac_key: &[u8; 20],
    seq_num: u64,
    rec_type: u8,
    version: [u8; 2],
    plaintext: &[u8],
) -> [u8; 20] {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(mac_key).expect("HMAC accepts any key size");
    mac.update(&seq_num.to_be_bytes());
    mac.update(&[rec_type]);
    mac.update(&version);
    mac.update(&(plaintext.len() as u16).to_be_bytes());
    mac.update(plaintext);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&result);
    out
}

fn build_client_hello(
    client_random: &[u8; 32],
    session_id: &[u8],
    include_heartbeat_ext: bool,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&TLS_VER_1_1);
    body.extend_from_slice(client_random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);

    // Cipher suites: TLS_RSA_WITH_RC4_128_SHA (0x0005) + EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff)
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&CIPHER_TLS_RSA_WITH_RC4_128_SHA.to_be_bytes());
    body.extend_from_slice(&CIPHER_EMPTY_RENEGOTIATION_INFO_SCSV.to_be_bytes());

    // Compression methods: null (0x00)
    body.push(1u8);
    body.push(0u8);

    if include_heartbeat_ext {
        // Heartbeat extension: type=0x000f, len=0x0001, mode=0x01 (5 bytes total)
        body.extend_from_slice(&5u16.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x0f, 0x00, 0x01, 0x01]);
    }

    wrap_handshake_msg(HS_CLIENT_HELLO, &body)
}

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn append_raw_record(out: &mut Vec<u8>, rec_type: u8, version: [u8; 2], payload: &[u8]) {
    out.push(rec_type);
    out.push(version[0]);
    out.push(version[1]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Write a complete TLS record (5-byte header + payload) in ONE single `write_all` call.
///
/// CRITICAL for Sangfor EasyConnect: Sangfor's port-443 demultiplexer peeks the first
/// received TCP packet for `"L3IP"` in the ClientHello SessionID. Splitting the 5-byte
/// TLS record header and the ClientHello body into two TCP segments (especially with
/// `TCP_NODELAY`) causes Sangfor to misroute the connection to its HTTPS portal, which
/// rejects TLS 1.1 RC4-128-SHA with fatal alert `handshake_failure (40)`.
async fn write_raw_record<S: AsyncWrite + Unpin>(
    io: &mut S,
    rec_type: u8,
    version: [u8; 2],
    payload: &[u8],
) -> Result<()> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    append_raw_record(&mut frame, rec_type, version, payload);
    io.write_all(&frame).await?;
    Ok(())
}

async fn read_raw_record<S: AsyncRead + Unpin>(io: &mut S) -> Result<(u8, [u8; 2], Vec<u8>)> {
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    let rec_type = header[0];
    let version = [header[1], header[2]];
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_PLAINTEXT_LEN + 2048 {
        return Err(EcError::Tls(format!("TLS record length too large: {len}")));
    }
    let mut payload = vec![0u8; len];
    io.read_exact(&mut payload).await?;
    Ok((rec_type, version, payload))
}

struct HandshakeReader {
    buf: Vec<u8>,
}

impl HandshakeReader {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    async fn next_message<S: AsyncRead + Unpin>(&mut self, io: &mut S) -> Result<(u8, Vec<u8>)> {
        loop {
            if self.buf.len() >= 4 {
                let hs_type = self.buf[0];
                let body_len = ((self.buf[1] as usize) << 16)
                    | ((self.buf[2] as usize) << 8)
                    | (self.buf[3] as usize);
                let total_len = 4 + body_len;
                if self.buf.len() >= total_len {
                    let rest = self.buf.split_off(total_len);
                    let msg = std::mem::replace(&mut self.buf, rest);
                    return Ok((hs_type, msg));
                }
            }
            let (rec_type, _ver, payload) = read_raw_record(io).await?;
            match rec_type {
                RECORD_HANDSHAKE => self.buf.extend_from_slice(&payload),
                RECORD_ALERT => return Err(decode_alert_at("during ServerHello/Certificate", &payload)),
                other => {
                    return Err(EcError::Tls(format!(
                        "unexpected TLS record type {other} during handshake"
                    )));
                }
            }
        }
    }
}

struct ParsedServerHello {
    server_random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suite: u16,
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello> {
    if body.len() < 38 {
        return Err(EcError::Tls("ServerHello too short".into()));
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    let sid_end = 35 + sid_len;
    if body.len() < sid_end + 3 {
        return Err(EcError::Tls("ServerHello truncated after session_id".into()));
    }
    let session_id = body[35..sid_end].to_vec();
    let cipher_suite = u16::from_be_bytes([body[sid_end], body[sid_end + 1]]);
    Ok(ParsedServerHello {
        server_random,
        session_id,
        cipher_suite,
    })
}

fn parse_first_rsa_pubkey_from_cert_msg(body: &[u8]) -> Result<RsaPublicKey> {
    if body.len() < 6 {
        return Err(EcError::Tls("Certificate message too short".into()));
    }
    let cert_len = ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | (body[5] as usize);
    if body.len() < 6 + cert_len {
        return Err(EcError::Tls("Certificate DER truncated".into()));
    }
    let cert_der = &body[6..6 + cert_len];
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| EcError::Tls(format!("parse server X.509 certificate: {e}")))?;
    let spki = cert.public_key();
    RsaPublicKey::from_pkcs1_der(&spki.subject_public_key.data)
        .map_err(|e| EcError::Tls(format!("extract RSA public key from server cert: {e}")))
}

fn decode_alert(payload: &[u8]) -> EcError {
    decode_alert_at("record", payload)
}

fn decode_alert_at(stage: &str, payload: &[u8]) -> EcError {
    if payload.len() >= 2 {
        EcError::Tls(format!(
            "TLS alert received ({stage}): level={}, desc={}",
            payload[0], payload[1]
        ))
    } else {
        EcError::Tls(format!("TLS alert received ({stage})"))
    }
}

fn md5_sha1_digest(data: &[u8]) -> [u8; 36] {
    let mut out = [0u8; 36];
    let md5 = Md5::digest(data);
    let sha1 = Sha1::digest(data);
    out[..16].copy_from_slice(&md5);
    out[16..].copy_from_slice(&sha1);
    out
}

/// TLS 1.0 / 1.1 PRF (RFC 4346 §5): `P_MD5(S1, label || seed) XOR P_SHA1(S2, label || seed)`.
fn tls11_prf(secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];

    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let p_md5 = p_hash::<HmacMd5>(s1, &label_seed, out_len);
    let p_sha1 = p_hash::<HmacSha1>(s2, &label_seed, out_len);

    p_md5
        .into_iter()
        .zip(p_sha1)
        .map(|(a, b)| a ^ b)
        .collect()
}

fn p_hash<M: Mac + hmac::digest::KeyInit>(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = seed.to_vec();
    while out.len() < out_len {
        let mut mac_a = <M as Mac>::new_from_slice(secret).expect("HMAC key");
        mac_a.update(&a);
        a = mac_a.finalize().into_bytes().to_vec();

        let mut mac_out = <M as Mac>::new_from_slice(secret).expect("HMAC key");
        mac_out.update(&a);
        mac_out.update(seed);
        out.extend_from_slice(&mac_out.finalize().into_bytes());
    }
    out.truncate(out_len);
    out
}

// ---------------------------------------------------------------------------
// Standard HTTPS / TLS 1.2 helper + ServerHello SessionId Sniffer
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

/// Transparent AsyncRead/AsyncWrite wrapper that passively sniffs the TLS ServerHello
/// SessionID from plaintext handshake records during a rustls TLS 1.2 handshake.
pub struct SessionIdSniffStream<S> {
    inner: S,
    sniffed: Arc<Mutex<Option<Vec<u8>>>>,
    buf: Vec<u8>,
    done: bool,
}

impl<S> SessionIdSniffStream<S> {
    pub fn new(inner: S) -> (Self, Arc<Mutex<Option<Vec<u8>>>>) {
        let sniffed = Arc::new(Mutex::new(None));
        (
            Self {
                inner,
                sniffed: sniffed.clone(),
                buf: Vec::with_capacity(512),
                done: false,
            },
            sniffed,
        )
    }

    fn try_extract_session_id(&mut self) {
        if self.done || self.buf.len() < 44 {
            return;
        }
        // Scan plaintext TLS handshake record(s) at the start of server output.
        let mut offset = 0usize;
        let mut hs_bytes = Vec::new();
        while offset + 5 <= self.buf.len() {
            let rec_type = self.buf[offset];
            let rec_len = u16::from_be_bytes([self.buf[offset + 3], self.buf[offset + 4]]) as usize;
            if rec_type != RECORD_HANDSHAKE {
                self.done = true;
                return;
            }
            if offset + 5 + rec_len > self.buf.len() {
                break;
            }
            hs_bytes.extend_from_slice(&self.buf[offset + 5..offset + 5 + rec_len]);
            offset += 5 + rec_len;
            if hs_bytes.len() >= 40 {
                break;
            }
        }
        if hs_bytes.len() < 39 {
            return;
        }
        if hs_bytes[0] != HS_SERVER_HELLO {
            self.done = true;
            return;
        }
        let body = &hs_bytes[4..];
        if body.len() < 35 {
            return;
        }
        let sid_len = body[34] as usize;
        if body.len() < 35 + sid_len {
            return;
        }
        let sid = body[35..35 + sid_len].to_vec();
        *self.sniffed.lock() = Some(sid);
        self.done = true;
        self.buf.clear();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SessionIdSniffStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            if !self.done {
                let newly_read = &buf.filled()[before..];
                if !newly_read.is_empty() && self.buf.len() < 8192 {
                    self.buf.extend_from_slice(newly_read);
                    self.try_extract_session_id();
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SessionIdSniffStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Unified TLS stream for EasyConnect HTTPS portal calls & token extraction:
/// prefers modern TLS 1.2 (rustls) and automatically falls back to pure-Rust TLS 1.1
/// RC4-128-SHA for older Sangfor gateways that reject modern ECDHE-GCM cipher suites.
pub enum PortalTlsStream {
    Rustls {
        stream: tokio_rustls::client::TlsStream<SessionIdSniffStream<TcpStream>>,
        session_id: Vec<u8>,
    },
    LegacyTls11(SangforTlsStream<TcpStream>),
}

impl PortalTlsStream {
    pub fn server_session_id(&self) -> &[u8] {
        match self {
            PortalTlsStream::Rustls { session_id, .. } => session_id,
            PortalTlsStream::LegacyTls11(s) => s.server_session_id(),
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        match self {
            PortalTlsStream::Rustls { stream, .. } => {
                stream.write_all(data).await?;
                stream.flush().await?;
                Ok(())
            }
            PortalTlsStream::LegacyTls11(s) => s.write_app_data(data).await,
        }
    }

    pub async fn read_some(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            PortalTlsStream::Rustls { stream, .. } => Ok(stream.read(buf).await?),
            PortalTlsStream::LegacyTls11(s) => s.read_some(buf).await,
        }
    }

    pub async fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = self.read_some(&mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }
}

pub fn build_insecure_tls12_config() -> Arc<ClientConfig> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

pub async fn connect_portal_tls12(
    tcp: TcpStream,
    server_host: &str,
) -> Result<PortalTlsStream> {
    let (sniff_stream, sniffed_sid) = SessionIdSniffStream::new(tcp);
    let connector = TlsConnector::from(build_insecure_tls12_config());
    let server_name = ServerName::try_from(server_host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("vpn.example.edu.cn").unwrap());
    let stream = connector
        .connect(server_name, sniff_stream)
        .await
        .map_err(|e| EcError::Tls(format!("rustls TLS 1.2 handshake failed: {e}")))?;
    let session_id = sniffed_sid.lock().clone().unwrap_or_default();
    Ok(PortalTlsStream::Rustls { stream, session_id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::RsaPrivateKey;

    #[test]
    fn rc4_matches_rfc6229_vector() {
        // Key: "Key", Plaintext: "Plaintext" -> BBF316E8D940AF0AD3
        let mut rc4 = Rc4::new(b"Key");
        let mut data = b"Plaintext".to_vec();
        rc4.apply_keystream(&mut data);
        assert_eq!(hex::encode_upper(&data), "BBF316E8D940AF0AD3");
    }

    #[tokio::test]
    async fn sangfor_tls11_full_handshake_and_app_data_roundtrip() {
        // Generate an ephemeral RSA keypair and self-signed X.509 cert via rcgen
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let pub_der = pub_key.to_pkcs1_der().unwrap();
        // Wrap PKCS#1 RSA key into a minimal valid self-signed DER X.509 using rcgen?
        // Actually rcgen generates RSA/ECDSA keys; let's build a minimal DER X.509 with rcgen or
        // test using rcgen's RSA key! Wait: rcgen 0.13 supports KeyPair::from_der for PKCS#8!
        use rsa::pkcs8::EncodePrivateKey;
        let pkcs8_der = priv_key.to_pkcs8_der().unwrap();
        let rcgen_key = rcgen::KeyPair::from_der_and_sign_algo(
            &rustls_pki_types::PrivateKeyDer::Pkcs8(pkcs8_der.as_bytes().to_vec().into()),
            &rcgen::PKCS_RSA_SHA256,
        )
        .unwrap();
        let params = rcgen::CertificateParams::new(vec!["vpn.example.edu.cn".to_string()]).unwrap();
        let cert = params.self_signed(&rcgen_key).unwrap();
        let cert_der = cert.der().to_vec();
        let _ = pub_der;

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        // Spawn mock Sangfor TLS 1.1 server
        let server_task = tokio::spawn(async move {
            let mut transcript = Vec::new();
            let mut hs_reader = HandshakeReader::new();

            // 1. Read ClientHello
            let (hs_type, ch_raw) = hs_reader.next_message(&mut server_io).await.unwrap();
            assert_eq!(hs_type, HS_CLIENT_HELLO);
            transcript.extend_from_slice(&ch_raw);
            let ch_body = &ch_raw[4..];
            assert_eq!(&ch_body[0..2], &TLS_VER_1_1);
            let mut client_random = [0u8; 32];
            client_random.copy_from_slice(&ch_body[2..34]);
            let sid_len = ch_body[34] as usize;
            assert_eq!(sid_len, 32);
            assert_eq!(&ch_body[35..39], b"L3IP");

            // 2. Send ServerHello + Certificate + ServerHelloDone
            let mut server_random = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut server_random);
            let server_sid = vec![0xAA; 32];

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&TLS_VER_1_1);
            sh_body.extend_from_slice(&server_random);
            sh_body.push(server_sid.len() as u8);
            sh_body.extend_from_slice(&server_sid);
            sh_body.extend_from_slice(&CIPHER_TLS_RSA_WITH_RC4_128_SHA.to_be_bytes());
            sh_body.push(0u8);
            let sh_msg = wrap_handshake_msg(HS_SERVER_HELLO, &sh_body);
            transcript.extend_from_slice(&sh_msg);

            let mut cert_body = Vec::new();
            let list_len = 3 + cert_der.len();
            cert_body.extend_from_slice(&[
                ((list_len >> 16) & 0xff) as u8,
                ((list_len >> 8) & 0xff) as u8,
                (list_len & 0xff) as u8,
            ]);
            cert_body.extend_from_slice(&[
                ((cert_der.len() >> 16) & 0xff) as u8,
                ((cert_der.len() >> 8) & 0xff) as u8,
                (cert_der.len() & 0xff) as u8,
            ]);
            cert_body.extend_from_slice(&cert_der);
            let cert_msg = wrap_handshake_msg(HS_CERTIFICATE, &cert_body);
            transcript.extend_from_slice(&cert_msg);

            let shd_msg = wrap_handshake_msg(HS_SERVER_HELLO_DONE, &[]);
            transcript.extend_from_slice(&shd_msg);

            // Coalesce all 3 handshake messages into one TLS record to test framing!
            let mut combined = Vec::new();
            combined.extend_from_slice(&sh_msg);
            combined.extend_from_slice(&cert_msg);
            combined.extend_from_slice(&shd_msg);
            write_raw_record(&mut server_io, RECORD_HANDSHAKE, TLS_VER_1_1, &combined)
                .await
                .unwrap();
            server_io.flush().await.unwrap();

            // 3. Read ClientKeyExchange
            let (hs_type, cke_raw) = hs_reader.next_message(&mut server_io).await.unwrap();
            assert_eq!(hs_type, HS_CLIENT_KEY_EXCHANGE);
            transcript.extend_from_slice(&cke_raw);
            let enc_len = u16::from_be_bytes([cke_raw[4], cke_raw[5]]) as usize;
            let premaster = priv_key
                .decrypt(Pkcs1v15Encrypt, &cke_raw[6..6 + enc_len])
                .unwrap();
            assert_eq!(premaster.len(), 48);
            assert_eq!(&premaster[0..2], &TLS_VER_1_1);

            // Derive keys
            let mut ms_seed = [0u8; 64];
            ms_seed[..32].copy_from_slice(&client_random);
            ms_seed[32..].copy_from_slice(&server_random);
            let master_secret = tls11_prf(&premaster, b"master secret", &ms_seed, 48);

            let mut kb_seed = [0u8; 64];
            kb_seed[..32].copy_from_slice(&server_random);
            kb_seed[32..].copy_from_slice(&client_random);
            let key_block = tls11_prf(&master_secret, b"key expansion", &kb_seed, 72);
            let mut c_mac = [0u8; 20];
            let mut s_mac = [0u8; 20];
            c_mac.copy_from_slice(&key_block[0..20]);
            s_mac.copy_from_slice(&key_block[20..40]);
            let mut c_rc4 = Rc4::new(&key_block[40..56]);
            let mut s_rc4 = Rc4::new(&key_block[56..72]);

            // 4. Read Client ChangeCipherSpec & Finished
            let (rt, _, p) = read_raw_record(&mut server_io).await.unwrap();
            assert_eq!(rt, RECORD_CHANGE_CIPHER_SPEC);
            assert_eq!(p, vec![1u8]);

            let (rt, ver, mut fin_enc) = read_raw_record(&mut server_io).await.unwrap();
            assert_eq!(rt, RECORD_HANDSHAKE);
            c_rc4.apply_keystream(&mut fin_enc);
            let plain_len = fin_enc.len() - 20;
            let expected_mac = compute_record_mac(&c_mac, 0, rt, ver, &fin_enc[..plain_len]);
            assert_eq!(&fin_enc[plain_len..], &expected_mac);
            let fin_plain = &fin_enc[..plain_len];
            let expected_cfin =
                tls11_prf(&master_secret, b"client finished", &md5_sha1_digest(&transcript), 12);
            assert_eq!(&fin_plain[4..16], &expected_cfin);
            transcript.extend_from_slice(fin_plain);

            // 5. Send Server ChangeCipherSpec & Finished
            write_raw_record(&mut server_io, RECORD_CHANGE_CIPHER_SPEC, TLS_VER_1_1, &[1u8])
                .await
                .unwrap();
            let sfin_data =
                tls11_prf(&master_secret, b"server finished", &md5_sha1_digest(&transcript), 12);
            let sfin_msg = wrap_handshake_msg(HS_FINISHED, &sfin_data);
            let smac = compute_record_mac(&s_mac, 0, RECORD_HANDSHAKE, TLS_VER_1_1, &sfin_msg);
            let mut spayload = Vec::new();
            spayload.extend_from_slice(&sfin_msg);
            spayload.extend_from_slice(&smac);
            s_rc4.apply_keystream(&mut spayload);
            write_raw_record(&mut server_io, RECORD_HANDSHAKE, TLS_VER_1_1, &spayload)
                .await
                .unwrap();
            server_io.flush().await.unwrap();

            // 6. Echo one ApplicationData record back
            let (rt, ver, mut app_enc) = read_raw_record(&mut server_io).await.unwrap();
            assert_eq!(rt, RECORD_APP_DATA);
            c_rc4.apply_keystream(&mut app_enc);
            let plen = app_enc.len() - 20;
            let emac = compute_record_mac(&c_mac, 1, rt, ver, &app_enc[..plen]);
            assert_eq!(&app_enc[plen..], &emac);
            let received = app_enc[..plen].to_vec();
            assert_eq!(received, b"hello sangfor l3ip");

            let reply = b"ack from sangfor vpn";
            let rmac = compute_record_mac(&s_mac, 1, RECORD_APP_DATA, TLS_VER_1_1, reply);
            let mut rpay = Vec::new();
            rpay.extend_from_slice(reply);
            rpay.extend_from_slice(&rmac);
            s_rc4.apply_keystream(&mut rpay);
            write_raw_record(&mut server_io, RECORD_APP_DATA, TLS_VER_1_1, &rpay)
                .await
                .unwrap();
            server_io.flush().await.unwrap();
        });

        let mut client = SangforTlsStream::connect_l3ip(client_io).await.unwrap();
        assert_eq!(client.server_session_id(), &[0xAA; 32]);
        client.write_app_data(b"hello sangfor l3ip").await.unwrap();
        let reply = client.read_app_record().await.unwrap().unwrap();
        assert_eq!(reply, b"ack from sangfor vpn");
        server_task.await.unwrap();
    }

}
