//! ShadowTLS v3 protocol implementation (inbound + outbound) for `xrust`.
//!
//! Implements the ShadowTLS v3 wire protocol:
//! - TLS 1.3 handshake relay against a real `handshake_server` (SNI masquerade)
//! - SessionID HMAC-SHA1 authentication tag (`HMAC-SHA1(password, nonce)` + `ServerRandom` chaining)
//! - Strict mode (enforcing TLS 1.3 `supported_versions == 0x0304`) and wildcard SNI routing
//! - Active-probing resistant fallback / transparent passthrough to `handshake_server` on auth failure
//! - Post-handshake TLS ApplicationData (`0x17 0x03 0x03`) framing with 4-byte HMAC-SHA1 verification
//!   per record
//! - `ShadowTlsStream<S>` implementing `tokio::io::AsyncRead + AsyncWrite + Unpin + Send`
//! - `ShadowTlsInbound` and `ShadowTlsOutbound` entrypoints

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{Buf, BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// TLS record content types.
pub const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const TLS_CONTENT_ALERT: u8 = 0x15;
pub const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
pub const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;

/// TLS handshake message types.
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;

/// TLS extension types.
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;

/// TLS 1.2 record layer version bytes (`0x03 0x03`), used by TLS 1.3 ApplicationData.
pub const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x03];

/// TLS 1.3 version value inside `supported_versions` extension.
const TLS_VERSION_1_3: u16 = 0x0304;

/// Fixed TLS record header size: `content_type (1) + version (2) + length (2)`.
pub const TLS_RECORD_HEADER_LEN: usize = 5;

/// Truncated HMAC-SHA1 tag length prepended to each ShadowTLS v3 ApplicationData payload.
pub const HMAC_TAG_LEN: usize = 4;

/// ShadowTLS v3 SessionID length (28-byte nonce + 4-byte HMAC-SHA1 tag).
pub const SESSION_ID_LEN: usize = 32;

/// ShadowTLS v3 ServerRandom length.
pub const SERVER_RANDOM_LEN: usize = 32;

/// Maximum TLS record payload length (16 KiB).
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16 * 1024;

/// Maximum unframed user payload per ShadowTLS v3 ApplicationData record.
pub const MAX_APP_DATA_CHUNK: usize = MAX_TLS_RECORD_PAYLOAD - HMAC_TAG_LEN;

/// Maximum TLS record length accepted from the wire (16 KiB + 256 bytes AEAD/overhead slack).
const MAX_WIRE_RECORD_LEN: usize = MAX_TLS_RECORD_PAYLOAD + 256;

/// Default timeout for the initial ShadowTLS v3 handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Configuration structs
// ---------------------------------------------------------------------------

fn default_handshake_port() -> u16 {
    443
}

/// An authorized ShadowTLS v3 user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowTlsUser {
    #[serde(default)]
    pub name: String,
    pub password: String,
}

/// Target real TLS server used for handshake masquerading and fallback passthrough.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowTlsHandshakeServer {
    pub server: String,
    #[serde(default = "default_handshake_port")]
    pub port: u16,
}

impl ShadowTlsHandshakeServer {
    pub fn addr_string(&self) -> String {
        if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]:{}", self.server, self.port)
        } else {
            format!("{}:{}", self.server, self.port)
        }
    }
}

/// Wildcard SNI handling mode for ShadowTLS v3 inbound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum WildcardSni {
    /// Disabled: only configured `handshake_for_server_name` or default `handshake` are used.
    #[default]
    Off,
    /// Authenticated clients may use any SNI as the handshake server (port 443).
    Authed,
    /// Any client (even unauthenticated) may use its SNI as the handshake server (port 443).
    All,
}

/// Configuration for a ShadowTLS v3 inbound listener.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowTlsInboundConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<ShadowTlsUser>,
    pub handshake: ShadowTlsHandshakeServer,
    #[serde(default)]
    pub handshake_for_server_name: HashMap<String, ShadowTlsHandshakeServer>,
    #[serde(default)]
    pub strict_mode: bool,
    #[serde(default)]
    pub wildcard_sni: WildcardSni,
}

impl ShadowTlsInboundConfig {
    /// Resolves the handshake server for a given ClientHello SNI and authentication status.
    pub fn resolve_handshake_server(
        &self,
        sni: Option<&str>,
        authenticated: bool,
    ) -> ShadowTlsHandshakeServer {
        if let Some(name) = sni {
            if let Some(target) = self.handshake_for_server_name.get(name) {
                return target.clone();
            }
            let allow_wildcard = match self.wildcard_sni {
                WildcardSni::Off => false,
                WildcardSni::Authed => authenticated,
                WildcardSni::All => true,
            };
            if allow_wildcard && !name.is_empty() {
                return ShadowTlsHandshakeServer {
                    server: name.to_owned(),
                    port: default_handshake_port(),
                };
            }
        }
        self.handshake.clone()
    }
}

/// Configuration for a ShadowTLS v3 outbound client.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowTlsOutboundConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub strict_mode: bool,
}

impl ShadowTlsOutboundConfig {
    pub fn addr_string(&self) -> String {
        if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]:{}", self.server, self.port)
        } else {
            format!("{}:{}", self.server, self.port)
        }
    }

    pub fn effective_server_name(&self) -> &str {
        self.server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.server)
    }
}

// ---------------------------------------------------------------------------
// HMAC-SHA1 primitives (SessionID + per-record chaining)
// ---------------------------------------------------------------------------

/// Computes the 4-byte truncated `HMAC-SHA1(password, data)`.
pub fn hmac_sha1_tag4(password: &str, data: &[u8]) -> [u8; HMAC_TAG_LEN] {
    let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let tag = hmac::sign(&key, data);
    let mut out = [0u8; HMAC_TAG_LEN];
    out.copy_from_slice(&tag.as_ref()[..HMAC_TAG_LEN]);
    out
}

/// Builds a 32-byte ShadowTLS v3 ClientHello SessionID from a 28-byte nonce and password:
/// `session_id[0..28] = nonce`, `session_id[28..32] = HMAC-SHA1(password, nonce)[0..4]`.
pub fn build_session_id_with_nonce(password: &str, nonce: &[u8; 28]) -> [u8; SESSION_ID_LEN] {
    let tag = hmac_sha1_tag4(password, nonce);
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id[..28].copy_from_slice(nonce);
    session_id[28..32].copy_from_slice(&tag);
    session_id
}

/// Generates a fresh random 32-byte ShadowTLS v3 ClientHello SessionID.
pub fn generate_session_id(password: &str) -> Result<[u8; SESSION_ID_LEN]> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 28];
    rng.fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating ShadowTLS SessionID"))?;
    Ok(build_session_id_with_nonce(password, &nonce))
}

/// Verifies a 32-byte ShadowTLS v3 ClientHello SessionID against `password` in constant time.
pub fn verify_session_id(password: &str, session_id: &[u8]) -> bool {
    if session_id.len() != SESSION_ID_LEN {
        return false;
    }
    let expected = hmac_sha1_tag4(password, &session_id[..28]);
    bool::from(session_id[28..32].ct_eq(&expected))
}

/// Computes a 4-byte HMAC-SHA1 tag binding `password`, `server_random`, and `session_id`.
pub fn compute_server_random_session_tag(
    password: &str,
    server_random: &[u8; SERVER_RANDOM_LEN],
    session_id: &[u8],
) -> [u8; HMAC_TAG_LEN] {
    let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(server_random);
    ctx.update(session_id);
    let tag = ctx.sign();
    let mut out = [0u8; HMAC_TAG_LEN];
    out.copy_from_slice(&tag.as_ref()[..HMAC_TAG_LEN]);
    out
}

/// Rolling HMAC-SHA1 state used to authenticate ShadowTLS v3 ApplicationData records.
///
/// Initialized with `HMAC-SHA1(key = password)` fed with `server_random`.
/// For each record payload:
/// 1. `ctx.update(payload)`
/// 2. `tag = ctx.clone().sign()[0..4]`
/// 3. `ctx.update(&tag)`
#[derive(Clone)]
pub struct ShadowTlsHmac {
    ctx: hmac::Context,
}

impl ShadowTlsHmac {
    /// Creates a new rolling HMAC state seeded with `password` and `server_random`.
    pub fn new(password: &str, server_random: &[u8; SERVER_RANDOM_LEN]) -> Self {
        let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(server_random);
        Self { ctx }
    }

    /// Computes the 4-byte tag for `payload` and advances the rolling state.
    pub fn sign_and_advance(&mut self, payload: &[u8]) -> [u8; HMAC_TAG_LEN] {
        self.ctx.update(payload);
        let digest = self.ctx.clone().sign();
        let mut tag = [0u8; HMAC_TAG_LEN];
        tag.copy_from_slice(&digest.as_ref()[..HMAC_TAG_LEN]);
        self.ctx.update(&tag);
        tag
    }

    /// Verifies `expected_tag` against `payload` in constant time.
    /// Only advances the rolling state if verification succeeds.
    pub fn verify_and_advance(
        &mut self,
        expected_tag: &[u8; HMAC_TAG_LEN],
        payload: &[u8],
    ) -> bool {
        let mut candidate = self.ctx.clone();
        candidate.update(payload);
        let digest = candidate.clone().sign();
        let computed = &digest.as_ref()[..HMAC_TAG_LEN];
        if bool::from(computed.ct_eq(expected_tag)) {
            candidate.update(expected_tag);
            self.ctx = candidate;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// TLS record & handshake parsing / synthesis
// ---------------------------------------------------------------------------

/// Parsed fields from a TLS ClientHello record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub session_id: Vec<u8>,
    pub sni: Option<String>,
}

/// Parsed fields from a TLS ServerHello record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedServerHello {
    pub server_random: [u8; SERVER_RANDOM_LEN],
    pub is_tls13: bool,
}

/// Reads a single raw TLS record (`header[5] + body`) from `reader`.
pub async fn read_tls_record<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, [u8; 2], Vec<u8>)> {
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .await
        .context("read TLS record header")?;
    let content_type = header[0];
    let version = [header[1], header[2]];
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    ensure!(
        len <= MAX_WIRE_RECORD_LEN,
        "TLS record length {len} exceeds maximum {MAX_WIRE_RECORD_LEN}"
    );
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .context("read TLS record body")?;
    Ok((content_type, version, body))
}

/// Encodes a raw TLS record into `dst`.
pub fn encode_tls_record(content_type: u8, version: [u8; 2], payload: &[u8], dst: &mut BytesMut) {
    dst.put_u8(content_type);
    dst.put_slice(&version);
    dst.put_u16(payload.len() as u16);
    dst.put_slice(payload);
}

/// Parses a ClientHello handshake body (the payload inside a `0x16` TLS record).
pub fn parse_client_hello(record_body: &[u8]) -> Result<ParsedClientHello> {
    ensure!(record_body.len() >= 4, "ClientHello record too short");
    ensure!(
        record_body[0] == TLS_HANDSHAKE_CLIENT_HELLO,
        "expected ClientHello handshake type (0x01), got 0x{:02x}",
        record_body[0]
    );
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    ensure!(
        record_body.len() >= 4 + hs_len,
        "truncated ClientHello handshake message"
    );

    let body = &record_body[4..4 + hs_len];
    let mut pos = 0usize;

    // legacy_version (2) + random (32)
    ensure!(body.len() >= pos + 34, "ClientHello missing version/random");
    pos += 34;

    // legacy_session_id
    ensure!(
        body.len() >= pos + 1,
        "ClientHello missing session_id length"
    );
    let sid_len = body[pos] as usize;
    pos += 1;
    ensure!(
        body.len() >= pos + sid_len,
        "ClientHello truncated session_id"
    );
    let session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    // cipher_suites
    ensure!(
        body.len() >= pos + 2,
        "ClientHello missing cipher_suites length"
    );
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    ensure!(
        body.len() >= pos + cs_len,
        "ClientHello truncated cipher_suites"
    );
    pos += cs_len;

    // compression_methods
    ensure!(
        body.len() >= pos + 1,
        "ClientHello missing compression_methods"
    );
    let cm_len = body[pos] as usize;
    pos += 1;
    ensure!(
        body.len() >= pos + cm_len,
        "ClientHello truncated compression_methods"
    );
    pos += cm_len;

    // extensions (optional)
    let mut sni = None;
    if pos + 2 <= body.len() {
        let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total_len).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == TLS_EXT_SERVER_NAME {
                sni = parse_sni_extension(&body[pos..pos + ext_len]);
            }
            pos += ext_len;
        }
    }

    Ok(ParsedClientHello { session_id, sni })
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    let mut pos = 2;
    let end = (2 + list_len).min(ext.len());
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0x00 {
            if let Ok(name) = std::str::from_utf8(&ext[pos..pos + name_len]) {
                return Some(name.to_owned());
            }
        }
        pos += name_len;
    }
    None
}

/// Parses a ServerHello handshake body (the payload inside a `0x16` TLS record).
pub fn parse_server_hello(record_body: &[u8]) -> Result<ParsedServerHello> {
    ensure!(record_body.len() >= 4, "ServerHello record too short");
    ensure!(
        record_body[0] == TLS_HANDSHAKE_SERVER_HELLO,
        "expected ServerHello handshake type (0x02), got 0x{:02x}",
        record_body[0]
    );
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    ensure!(
        record_body.len() >= 4 + hs_len,
        "truncated ServerHello handshake message"
    );

    let body = &record_body[4..4 + hs_len];
    ensure!(body.len() >= 34, "ServerHello missing version/random");
    let mut server_random = [0u8; SERVER_RANDOM_LEN];
    server_random.copy_from_slice(&body[2..34]);

    let mut pos = 34;
    ensure!(
        body.len() >= pos + 1,
        "ServerHello missing session_id length"
    );
    let sid_len = body[pos] as usize;
    pos += 1;
    ensure!(
        body.len() >= pos + sid_len,
        "ServerHello truncated session_id"
    );
    pos += sid_len;

    // cipher_suite (2) + compression_method (1)
    ensure!(
        body.len() >= pos + 3,
        "ServerHello missing cipher_suite/compression"
    );
    pos += 3;

    let mut is_tls13 = false;
    if pos + 2 <= body.len() {
        let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total_len).min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == TLS_EXT_SUPPORTED_VERSIONS && ext_len == 2 {
                let ver = u16::from_be_bytes([body[pos], body[pos + 1]]);
                if ver == TLS_VERSION_1_3 {
                    is_tls13 = true;
                }
            }
            pos += ext_len;
        }
    }

    Ok(ParsedServerHello {
        server_random,
        is_tls13,
    })
}

/// Builds a minimal TLS 1.3 ClientHello record carrying `sni` and `session_id`.
pub fn build_tls13_client_hello_record(
    sni: &str,
    session_id: &[u8; SESSION_ID_LEN],
) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut client_random = [0u8; 32];
    rng.fill(&mut client_random)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating ClientRandom"))?;

    let mut extensions = BytesMut::new();

    // SNI extension (0x0000)
    if !sni.is_empty() {
        let name_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len();
        let ext_len = 2 + entry_len;
        extensions.put_u16(TLS_EXT_SERVER_NAME);
        extensions.put_u16(ext_len as u16);
        extensions.put_u16(entry_len as u16);
        extensions.put_u8(0x00); // host_name
        extensions.put_u16(name_bytes.len() as u16);
        extensions.put_slice(name_bytes);
    }

    // supported_versions extension (0x002b): TLS 1.3 (0x0304)
    extensions.put_u16(TLS_EXT_SUPPORTED_VERSIONS);
    extensions.put_u16(3);
    extensions.put_u8(2);
    extensions.put_u16(TLS_VERSION_1_3);

    let mut hs_body = BytesMut::new();
    hs_body.put_slice(&TLS_RECORD_VERSION); // legacy_version = 0x0303
    hs_body.put_slice(&client_random);
    hs_body.put_u8(SESSION_ID_LEN as u8);
    hs_body.put_slice(session_id);
    // Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    let cipher_suites: [u16; 3] = [0x1301, 0x1302, 0x1303];
    hs_body.put_u16((cipher_suites.len() * 2) as u16);
    for cs in cipher_suites {
        hs_body.put_u16(cs);
    }
    // Compression methods: null (0x00)
    hs_body.put_u8(1);
    hs_body.put_u8(0);
    // Extensions
    hs_body.put_u16(extensions.len() as u16);
    hs_body.put_slice(&extensions);

    let mut handshake = BytesMut::with_capacity(4 + hs_body.len());
    handshake.put_u8(TLS_HANDSHAKE_CLIENT_HELLO);
    let len = hs_body.len();
    handshake.put_u8(((len >> 16) & 0xff) as u8);
    handshake.put_u8(((len >> 8) & 0xff) as u8);
    handshake.put_u8((len & 0xff) as u8);
    handshake.put_slice(&hs_body);

    let mut record = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + handshake.len());
    encode_tls_record(TLS_CONTENT_HANDSHAKE, [0x03, 0x01], &handshake, &mut record);
    Ok(record.to_vec())
}

// ---------------------------------------------------------------------------
// ApplicationData record framing helpers
// ---------------------------------------------------------------------------

/// Encodes `payload` into a ShadowTLS v3 ApplicationData TLS record:
/// `[0x17, 0x03, 0x03, (payload.len() + 4) as u16 BE, hmac_tag[4], payload]`.
pub fn frame_app_data_record(
    hmac: &mut ShadowTlsHmac,
    payload: &[u8],
    dst: &mut BytesMut,
) -> Result<()> {
    ensure!(
        payload.len() <= MAX_APP_DATA_CHUNK,
        "ApplicationData payload {} exceeds max chunk {}",
        payload.len(),
        MAX_APP_DATA_CHUNK
    );
    let tag = hmac.sign_and_advance(payload);
    let record_len = (HMAC_TAG_LEN + payload.len()) as u16;
    dst.put_u8(TLS_CONTENT_APPLICATION_DATA);
    dst.put_slice(&TLS_RECORD_VERSION);
    dst.put_u16(record_len);
    dst.put_slice(&tag);
    dst.put_slice(payload);
    Ok(())
}

/// Verifies and unwraps a ShadowTLS v3 ApplicationData record body (`[hmac_tag[4], payload]`).
pub fn unframe_app_data_body<'a>(
    hmac: &mut ShadowTlsHmac,
    record_body: &'a [u8],
) -> Result<&'a [u8]> {
    ensure!(
        record_body.len() >= HMAC_TAG_LEN,
        "ShadowTLS ApplicationData record too short for HMAC tag"
    );
    let mut tag = [0u8; HMAC_TAG_LEN];
    tag.copy_from_slice(&record_body[..HMAC_TAG_LEN]);
    let payload = &record_body[HMAC_TAG_LEN..];
    ensure!(
        hmac.verify_and_advance(&tag, payload),
        "ShadowTLS ApplicationData HMAC-SHA1 verification failed"
    );
    Ok(payload)
}

// ---------------------------------------------------------------------------
// ShadowTlsStream
// ---------------------------------------------------------------------------

/// Read-side state machine for `ShadowTlsStream`.
enum ReadState {
    /// Reading the 5-byte TLS record header.
    Header {
        buf: [u8; TLS_RECORD_HEADER_LEN],
        pos: usize,
    },
    /// Reading the record body of length `len` into `ShadowTlsStream::read_buf`.
    Body {
        content_type: u8,
        len: usize,
        pos: usize,
    },
}

/// Authenticated ShadowTLS v3 stream wrapping an underlying async stream.
///
/// All writes are framed as TLS 1.3 ApplicationData (`0x17 0x03 0x03`) records
/// prefixed with a 4-byte rolling HMAC-SHA1 tag; all reads verify and strip the
/// record header and HMAC-SHA1 tag.
pub struct ShadowTlsStream<S> {
    inner: S,
    read_hmac: ShadowTlsHmac,
    write_hmac: ShadowTlsHmac,
    read_state: ReadState,
    read_buf: Vec<u8>,
    decoded_read_buf: BytesMut,
    encoded_write_buf: BytesMut,
    eof: bool,
}

impl<S> ShadowTlsStream<S> {
    /// Creates a new `ShadowTlsStream` from an inner stream and initialized read/write HMACs.
    pub fn new(
        inner: S,
        read_hmac: ShadowTlsHmac,
        write_hmac: ShadowTlsHmac,
        initial_read_data: Vec<u8>,
    ) -> Self {
        let mut decoded_read_buf = BytesMut::new();
        if !initial_read_data.is_empty() {
            decoded_read_buf.extend_from_slice(&initial_read_data);
        }
        Self {
            inner,
            read_hmac,
            write_hmac,
            read_state: ReadState::Header {
                buf: [0u8; TLS_RECORD_HEADER_LEN],
                pos: 0,
            },
            read_buf: Vec::new(),
            decoded_read_buf,
            encoded_write_buf: BytesMut::new(),
            eof: false,
        }
    }

    /// Consumes the wrapper and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Returns a shared reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: Unpin> Unpin for ShadowTlsStream<S> {}

impl<S: AsyncRead + Unpin + Send> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            // Serve any already-decoded plaintext first.
            if !this.decoded_read_buf.is_empty() {
                let to_copy = this.decoded_read_buf.len().min(buf.remaining());
                buf.put_slice(&this.decoded_read_buf.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                ReadState::Header { buf: hdr_buf, pos } => {
                    while *pos < TLS_RECORD_HEADER_LEN {
                        let mut rb = ReadBuf::new(&mut hdr_buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        this.eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF while reading ShadowTLS record header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }

                    let content_type = hdr_buf[0];
                    let record_len = u16::from_be_bytes([hdr_buf[3], hdr_buf[4]]) as usize;
                    if record_len > MAX_WIRE_RECORD_LEN {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("ShadowTLS record length {record_len} exceeds limit"),
                        )));
                    }
                    this.read_buf.resize(record_len, 0);
                    this.read_state = ReadState::Body {
                        content_type,
                        len: record_len,
                        pos: 0,
                    };
                }
                ReadState::Body {
                    content_type,
                    len,
                    pos,
                } => {
                    let target_len = *len;
                    while *pos < target_len {
                        let mut rb = ReadBuf::new(&mut this.read_buf[*pos..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF while reading ShadowTLS record body",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }

                    let ct = *content_type;
                    this.read_state = ReadState::Header {
                        buf: [0u8; TLS_RECORD_HEADER_LEN],
                        pos: 0,
                    };

                    match ct {
                        TLS_CONTENT_APPLICATION_DATA => {
                            let payload = match unframe_app_data_body(
                                &mut this.read_hmac,
                                &this.read_buf[..target_len],
                            ) {
                                Ok(p) => p,
                                Err(e) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )));
                                }
                            };
                            this.decoded_read_buf.extend_from_slice(payload);
                        }
                        TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                            // Ignore middlebox compatibility ChangeCipherSpec records.
                            continue;
                        }
                        TLS_CONTENT_ALERT => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unexpected TLS record type 0x{other:02x} in ShadowTLS stream"
                                ),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin + Send> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Flush any pending encoded bytes first to avoid unbounded buffering.
        while !this.encoded_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.encoded_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write ShadowTLS record to underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.encoded_write_buf.advance(n);
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_APP_DATA_CHUNK);
        let chunk = &buf[..chunk_len];
        frame_app_data_record(&mut this.write_hmac, chunk, &mut this.encoded_write_buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        // Best-effort immediate write of the newly framed record.
        while !this.encoded_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.encoded_write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write ShadowTLS record to underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.encoded_write_buf.advance(n);
                }
            }
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.encoded_write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.encoded_write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to flush ShadowTLS record",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.encoded_write_buf.advance(n);
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        match this.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Inbound
// ---------------------------------------------------------------------------

/// Outcome of accepting a connection on `ShadowTlsInbound`.
pub enum ShadowTlsAcceptResult<S> {
    /// Authenticated ShadowTLS v3 client; ready for inner proxy protocol traffic.
    Authenticated {
        user: ShadowTlsUser,
        stream: ShadowTlsStream<S>,
    },
    /// Unauthenticated or probe connection transparently proxied to `handshake_server`.
    FallbackCompleted,
}

/// ShadowTLS v3 inbound acceptor.
#[derive(Clone, Debug)]
pub struct ShadowTlsInbound {
    config: ShadowTlsInboundConfig,
}

impl ShadowTlsInbound {
    pub fn new(config: ShadowTlsInboundConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ShadowTlsInboundConfig {
        &self.config
    }

    /// Authenticates a ClientHello SessionID against configured users in constant time.
    pub fn authenticate_session_id(&self, session_id: &[u8]) -> Option<ShadowTlsUser> {
        let mut matched: Option<ShadowTlsUser> = None;
        for user in &self.config.users {
            if verify_session_id(&user.password, session_id) && matched.is_none() {
                matched = Some(user.clone());
            }
        }
        matched
    }

    /// Accepts an inbound connection, connecting to the resolved `handshake_server` over TCP.
    pub async fn accept<S>(&self, client: S) -> Result<ShadowTlsAcceptResult<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.accept_with_dialer(client, |target| async move {
            TcpStream::connect(target.addr_string())
                .await
                .with_context(|| {
                    format!(
                        "connect to ShadowTLS handshake server {}",
                        target.addr_string()
                    )
                })
        })
        .await
    }

    /// Accepts an inbound connection using a custom handshake server dialer (useful for testing
    /// and custom outbound routing).
    pub async fn accept_with_dialer<S, H, F, Fut>(
        &self,
        client: S,
        dial_handshake: F,
    ) -> Result<ShadowTlsAcceptResult<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        H: AsyncRead + AsyncWrite + Unpin + Send,
        F: FnOnce(ShadowTlsHandshakeServer) -> Fut,
        Fut: std::future::Future<Output = Result<H>>,
    {
        self.accept_with_dialer_timeout(client, dial_handshake, HANDSHAKE_TIMEOUT)
            .await
    }

    /// Accepts an inbound connection with an explicit handshake timeout.
    pub async fn accept_with_dialer_timeout<S, H, F, Fut>(
        &self,
        mut client: S,
        dial_handshake: F,
        handshake_timeout: Duration,
    ) -> Result<ShadowTlsAcceptResult<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
        H: AsyncRead + AsyncWrite + Unpin + Send,
        F: FnOnce(ShadowTlsHandshakeServer) -> Fut,
        Fut: std::future::Future<Output = Result<H>>,
    {
        let deadline = tokio::time::Instant::now() + handshake_timeout;

        // 1. Read initial TLS record (expected ClientHello).
        let (ct, ver, ch_body) = tokio::time::timeout_at(deadline, read_tls_record(&mut client))
            .await
            .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out reading ClientHello"))??;
        let mut raw_ch = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + ch_body.len());
        encode_tls_record(ct, ver, &ch_body, &mut raw_ch);

        let parsed_ch = if ct == TLS_CONTENT_HANDSHAKE {
            parse_client_hello(&ch_body).ok()
        } else {
            None
        };

        let matched_user = parsed_ch
            .as_ref()
            .and_then(|ch| self.authenticate_session_id(&ch.session_id));

        let sni = parsed_ch.as_ref().and_then(|ch| ch.sni.as_deref());
        let hs_target = self
            .config
            .resolve_handshake_server(sni, matched_user.is_some());

        // 2. Connect to the real handshake server and forward the ClientHello verbatim.
        let mut hs_stream = tokio::time::timeout_at(deadline, dial_handshake(hs_target))
            .await
            .map_err(|_| {
                anyhow::anyhow!("ShadowTLS handshake timed out connecting to handshake server")
            })??;
        tokio::time::timeout_at(deadline, hs_stream.write_all(&raw_ch))
            .await
            .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out forwarding ClientHello"))?
            .context("forward ClientHello to handshake server")?;
        hs_stream.flush().await.ok();

        // 3. If unauthenticated, transparently proxy everything to handshake_server.
        let Some(user) = matched_user else {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
            return Ok(ShadowTlsAcceptResult::FallbackCompleted);
        };

        // 4. Relay handshake from handshake_server -> client to capture ServerHello & ServerRandom.
        let mut server_random: Option<[u8; SERVER_RANDOM_LEN]> = None;
        loop {
            let (s_ct, s_ver, s_body) =
                tokio::time::timeout_at(deadline, read_tls_record(&mut hs_stream))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("ShadowTLS handshake timed out reading ServerHello")
                    })??;
            let mut raw_rec = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + s_body.len());
            encode_tls_record(s_ct, s_ver, &s_body, &mut raw_rec);
            tokio::time::timeout_at(deadline, client.write_all(&raw_rec))
                .await
                .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out relaying ServerHello"))?
                .context("relay handshake server record to client")?;
            client.flush().await.ok();

            if s_ct == TLS_CONTENT_HANDSHAKE && s_body.first() == Some(&TLS_HANDSHAKE_SERVER_HELLO)
            {
                let sh = parse_server_hello(&s_body)?;
                if self.config.strict_mode && !sh.is_tls13 {
                    // Strict mode requires TLS 1.3; fall back transparently.
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
                    return Ok(ShadowTlsAcceptResult::FallbackCompleted);
                }
                server_random = Some(sh.server_random);
                break;
            }
        }

        let server_random = server_random
            .ok_or_else(|| anyhow::anyhow!("handshake server did not send ServerHello"))?;

        // 5. Initialize rolling HMACs from password + ServerRandom.
        let mut read_hmac = ShadowTlsHmac::new(&user.password, &server_random);
        let write_hmac = ShadowTlsHmac::new(&user.password, &server_random);

        // 6. Wait for client's first ApplicationData record carrying a valid ShadowTLS HMAC tag.
        //    Any non-ApplicationData records (e.g. ChangeCipherSpec) are forwarded to hs_stream.
        loop {
            let (c_ct, c_ver, c_body) =
                tokio::time::timeout_at(deadline, read_tls_record(&mut client))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "ShadowTLS handshake timed out waiting for client ApplicationData"
                        )
                    })??;
            if c_ct == TLS_CONTENT_APPLICATION_DATA {
                if let Ok(payload) = unframe_app_data_body(&mut read_hmac, &c_body) {
                    let initial_data = payload.to_vec();
                    drop(hs_stream);
                    let stream = ShadowTlsStream::new(client, read_hmac, write_hmac, initial_data);
                    return Ok(ShadowTlsAcceptResult::Authenticated { user, stream });
                } else {
                    // HMAC mismatch -> active probe / replay; fall back transparently.
                    let mut raw_rec = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + c_body.len());
                    encode_tls_record(c_ct, c_ver, &c_body, &mut raw_rec);
                    let _ = hs_stream.write_all(&raw_rec).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
                    return Ok(ShadowTlsAcceptResult::FallbackCompleted);
                }
            } else {
                let mut raw_rec = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + c_body.len());
                encode_tls_record(c_ct, c_ver, &c_body, &mut raw_rec);
                hs_stream
                    .write_all(&raw_rec)
                    .await
                    .context("forward client handshake record to handshake server")?;
                hs_stream.flush().await.ok();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

/// ShadowTLS v3 outbound client.
#[derive(Clone, Debug)]
pub struct ShadowTlsOutbound {
    config: ShadowTlsOutboundConfig,
}

impl ShadowTlsOutbound {
    pub fn new(config: ShadowTlsOutboundConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &ShadowTlsOutboundConfig {
        &self.config
    }

    /// Connects to the configured ShadowTLS v3 server over TCP and performs the handshake.
    pub async fn connect(&self) -> Result<ShadowTlsStream<TcpStream>> {
        let addr = self.config.addr_string();
        let tcp = TcpStream::connect(&addr)
            .await
            .with_context(|| format!("connect to ShadowTLS server {addr}"))?;
        self.handshake(tcp).await
    }

    /// Performs the ShadowTLS v3 client handshake over an already-connected stream.
    pub async fn handshake<S>(&self, mut stream: S) -> Result<ShadowTlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let session_id = generate_session_id(&self.config.password)?;
        let sni = self.config.effective_server_name();
        let ch_record = build_tls13_client_hello_record(sni, &session_id)?;

        stream
            .write_all(&ch_record)
            .await
            .context("write ShadowTLS ClientHello")?;
        stream
            .flush()
            .await
            .context("flush ShadowTLS ClientHello")?;

        // Read ServerHello to obtain ServerRandom.
        let server_random = loop {
            let (ct, _ver, body) = read_tls_record(&mut stream).await?;
            if ct == TLS_CONTENT_HANDSHAKE && body.first() == Some(&TLS_HANDSHAKE_SERVER_HELLO) {
                let sh = parse_server_hello(&body)?;
                if self.config.strict_mode && !sh.is_tls13 {
                    bail!("ShadowTLS strict mode: server did not negotiate TLS 1.3");
                }
                break sh.server_random;
            }
            if ct == TLS_CONTENT_ALERT {
                bail!("ShadowTLS server sent TLS alert during handshake");
            }
        };

        let read_hmac = ShadowTlsHmac::new(&self.config.password, &server_random);
        let write_hmac = ShadowTlsHmac::new(&self.config.password, &server_random);

        Ok(ShadowTlsStream::new(
            stream,
            read_hmac,
            write_hmac,
            Vec::new(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_server_hello_record(server_random: [u8; 32], tls13: bool) -> Vec<u8> {
        let mut extensions = BytesMut::new();
        if tls13 {
            extensions.put_u16(TLS_EXT_SUPPORTED_VERSIONS);
            extensions.put_u16(2);
            extensions.put_u16(TLS_VERSION_1_3);
        }

        let mut hs_body = BytesMut::new();
        hs_body.put_slice(&TLS_RECORD_VERSION);
        hs_body.put_slice(&server_random);
        hs_body.put_u8(0); // session_id_len
        hs_body.put_u16(0x1301); // TLS_AES_128_GCM_SHA256
        hs_body.put_u8(0); // compression
        if !extensions.is_empty() {
            hs_body.put_u16(extensions.len() as u16);
            hs_body.put_slice(&extensions);
        }

        let mut handshake = BytesMut::with_capacity(4 + hs_body.len());
        handshake.put_u8(TLS_HANDSHAKE_SERVER_HELLO);
        let len = hs_body.len();
        handshake.put_u8(((len >> 16) & 0xff) as u8);
        handshake.put_u8(((len >> 8) & 0xff) as u8);
        handshake.put_u8((len & 0xff) as u8);
        handshake.put_slice(&hs_body);

        let mut record = BytesMut::with_capacity(TLS_RECORD_HEADER_LEN + handshake.len());
        encode_tls_record(
            TLS_CONTENT_HANDSHAKE,
            TLS_RECORD_VERSION,
            &handshake,
            &mut record,
        );
        record.to_vec()
    }

    #[test]
    fn session_id_hmac_generation_and_verification() {
        let password = "super-secret-password";
        let sid = generate_session_id(password).unwrap();
        assert_eq!(sid.len(), SESSION_ID_LEN);
        assert!(verify_session_id(password, &sid));
        assert!(!verify_session_id("wrong-password", &sid));

        // Tamper with a single bit in the tag.
        let mut tampered = sid;
        tampered[31] ^= 0x01;
        assert!(!verify_session_id(password, &tampered));

        // Wrong length is rejected.
        assert!(!verify_session_id(password, &sid[..31]));
    }

    #[test]
    fn client_hello_roundtrip_and_sni_parsing() {
        let sid = generate_session_id("pw").unwrap();
        let rec = build_tls13_client_hello_record("example.com", &sid).unwrap();
        assert_eq!(rec[0], TLS_CONTENT_HANDSHAKE);
        let parsed = parse_client_hello(&rec[TLS_RECORD_HEADER_LEN..]).unwrap();
        assert_eq!(parsed.session_id, sid);
        assert_eq!(parsed.sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn app_data_record_framing_unframing_and_invalid_hmac_rejection() {
        let sr = [0x42u8; SERVER_RANDOM_LEN];
        let mut writer_hmac = ShadowTlsHmac::new("pw123", &sr);
        let mut reader_hmac = ShadowTlsHmac::new("pw123", &sr);

        let mut wire = BytesMut::new();
        frame_app_data_record(&mut writer_hmac, b"hello shadowtls", &mut wire).unwrap();

        assert_eq!(wire[0], TLS_CONTENT_APPLICATION_DATA);
        assert_eq!(&wire[1..3], &TLS_RECORD_VERSION);
        let body_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert_eq!(body_len, HMAC_TAG_LEN + b"hello shadowtls".len());

        // Valid unframe succeeds.
        let payload =
            unframe_app_data_body(&mut reader_hmac, &wire[TLS_RECORD_HEADER_LEN..]).unwrap();
        assert_eq!(payload, b"hello shadowtls");

        // Tampered record is rejected and does not corrupt state.
        let mut bad_wire = BytesMut::new();
        frame_app_data_record(&mut writer_hmac, b"second message", &mut bad_wire).unwrap();
        let mut tampered = bad_wire.clone();
        tampered[TLS_RECORD_HEADER_LEN] ^= 0xff;
        assert!(
            unframe_app_data_body(&mut reader_hmac, &tampered[TLS_RECORD_HEADER_LEN..]).is_err()
        );

        // Original untampered second record still verifies because failed verification didn't advance state.
        let payload2 =
            unframe_app_data_body(&mut reader_hmac, &bad_wire[TLS_RECORD_HEADER_LEN..]).unwrap();
        assert_eq!(payload2, b"second message");
    }

    #[test]
    fn config_serde_camel_case_and_wildcard_sni() {
        let json = r#"{
            "users": [{"name": "alice", "password": "secret"}],
            "handshake": {"server": "www.cloudflare.com", "port": 443},
            "handshakeForServerName": {
                "custom.example": {"server": "1.1.1.1", "port": 8443}
            },
            "strictMode": true,
            "wildcardSni": "authed"
        }"#;
        let cfg: ShadowTlsInboundConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.strict_mode);
        assert_eq!(cfg.wildcard_sni, WildcardSni::Authed);
        assert_eq!(
            cfg.resolve_handshake_server(Some("custom.example"), false)
                .port,
            8443
        );
        assert_eq!(
            cfg.resolve_handshake_server(Some("any.host"), true).server,
            "any.host"
        );
        assert_eq!(
            cfg.resolve_handshake_server(Some("any.host"), false).server,
            "www.cloudflare.com"
        );
    }

    #[tokio::test]
    async fn end_to_end_stream_roundtrip_over_duplex() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let inbound = ShadowTlsInbound::new(ShadowTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![ShadowTlsUser {
                name: "alice".to_owned(),
                password: "secret-password".to_owned(),
            }],
            handshake: ShadowTlsHandshakeServer {
                server: "example.com".to_owned(),
                port: 443,
            },
            handshake_for_server_name: HashMap::new(),
            strict_mode: true,
            wildcard_sni: WildcardSni::Off,
        });

        let outbound = ShadowTlsOutbound::new(ShadowTlsOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 443,
            password: "secret-password".to_owned(),
            server_name: Some("example.com".to_owned()),
            strict_mode: true,
        });

        let server_task = tokio::spawn(async move {
            let res = inbound
                .accept_with_dialer(server_io, |_target| async move {
                    let (mut hs_server, hs_client) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        // Mock real TLS 1.3 handshake server: read ClientHello, reply ServerHello.
                        let _ = read_tls_record(&mut hs_server).await.unwrap();
                        let sh = build_mock_server_hello_record([0xABu8; 32], true);
                        hs_server.write_all(&sh).await.unwrap();
                        hs_server.flush().await.unwrap();
                    });
                    Ok(hs_client)
                })
                .await
                .unwrap();

            match res {
                ShadowTlsAcceptResult::Authenticated { user, mut stream } => {
                    assert_eq!(user.name, "alice");
                    let mut buf = vec![0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], b"ping from shadowtls client");
                    stream
                        .write_all(b"pong from shadowtls server")
                        .await
                        .unwrap();
                    stream.flush().await.unwrap();
                }
                ShadowTlsAcceptResult::FallbackCompleted => {
                    panic!("expected authenticated ShadowTLS session");
                }
            }
        });

        let mut client_stream = outbound.handshake(client_io).await.unwrap();
        client_stream
            .write_all(b"ping from shadowtls client")
            .await
            .unwrap();
        client_stream.flush().await.unwrap();

        let mut reply = vec![0u8; 1024];
        let n = client_stream.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"pong from shadowtls server");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn unauthenticated_client_falls_back_transparently() {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);

        let inbound = ShadowTlsInbound::new(ShadowTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![ShadowTlsUser {
                name: "alice".to_owned(),
                password: "secret-password".to_owned(),
            }],
            handshake: ShadowTlsHandshakeServer {
                server: "example.com".to_owned(),
                port: 443,
            },
            handshake_for_server_name: HashMap::new(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        });

        let server_task = tokio::spawn(async move {
            let res = inbound
                .accept_with_dialer(server_io, |_target| async move {
                    let (mut hs_server, hs_client) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        let _ = read_tls_record(&mut hs_server).await.unwrap();
                        hs_server.write_all(b"real-server-response").await.unwrap();
                        hs_server.shutdown().await.unwrap();
                    });
                    Ok(hs_client)
                })
                .await
                .unwrap();
            assert!(matches!(res, ShadowTlsAcceptResult::FallbackCompleted));
        });

        // Send a ClientHello with wrong password.
        let wrong_sid = generate_session_id("wrong-password").unwrap();
        let ch = build_tls13_client_hello_record("example.com", &wrong_sid).unwrap();
        client_io.write_all(&ch).await.unwrap();
        client_io.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"real-server-response");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn shadowtls_accept_times_out_on_silent_client() {
        let (_client_io, server_io) = tokio::io::duplex(16 * 1024);
        let inbound = ShadowTlsInbound::new(ShadowTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![ShadowTlsUser {
                name: "alice".to_owned(),
                password: "secret-password".to_owned(),
            }],
            handshake: ShadowTlsHandshakeServer {
                server: "example.com".to_owned(),
                port: 443,
            },
            handshake_for_server_name: HashMap::new(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        });

        let err = inbound
            .accept_with_dialer_timeout(
                server_io,
                |_target| async move {
                    let (_a, b) = tokio::io::duplex(1024);
                    Ok(b)
                },
                Duration::from_millis(40),
            )
            .await
            .err()
            .expect("silent client must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }
}
