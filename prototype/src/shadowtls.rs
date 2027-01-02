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
use bytes::{BufMut, BytesMut};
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

/// Read-ahead buffer capacity for `ShadowTlsStream` (holds multiple 16 KiB TLS records per read).
const READ_AHEAD_CAPACITY: usize = 64 * 1024;

/// Initial write buffer capacity for `ShadowTlsStream` (one max-sized TLS record).
const WRITE_BUF_CAPACITY: usize = TLS_RECORD_HEADER_LEN + MAX_TLS_RECORD_PAYLOAD;

/// Thread-local buffer pool bounds for `ShadowTlsStream` read/write buffers.
const BUF_POOL_LIMIT: usize = 32;
const MAX_POOLED_READ_CAP: usize = 128 * 1024;
const MAX_POOLED_WRITE_CAP: usize = 64 * 1024;

thread_local! {
    static READ_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static WRITE_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_read_buf(min_cap: usize) -> Vec<u8> {
    let target = min_cap.max(READ_AHEAD_CAPACITY);
    let reused = READ_BUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if let Some(idx) = pool.iter().position(|b| b.capacity() >= target) {
            Some(pool.swap_remove(idx))
        } else {
            pool.pop()
        }
    });
    if let Some(mut buf) = reused {
        buf.clear();
        if buf.capacity() < target {
            buf.reserve(target - buf.capacity());
        }
        return buf;
    }
    Vec::with_capacity(target)
}

fn release_read_buf(buf: &mut Vec<u8>) {
    if buf.capacity() == 0 {
        return;
    }
    let mut old = std::mem::take(buf);
    if old.capacity() >= READ_AHEAD_CAPACITY && old.capacity() <= MAX_POOLED_READ_CAP {
        old.clear();
        let _ = READ_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < BUF_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

fn take_write_buf(min_cap: usize) -> Vec<u8> {
    let target = min_cap.max(WRITE_BUF_CAPACITY);
    let reused = WRITE_BUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if let Some(idx) = pool.iter().position(|b| b.capacity() >= target) {
            Some(pool.swap_remove(idx))
        } else {
            pool.pop()
        }
    });
    if let Some(mut buf) = reused {
        buf.clear();
        if buf.capacity() < target {
            buf.reserve(target - buf.capacity());
        }
        return buf;
    }
    Vec::with_capacity(target)
}

fn release_write_buf(buf: &mut Vec<u8>) {
    if buf.capacity() == 0 {
        return;
    }
    let mut old = std::mem::take(buf);
    if old.capacity() >= WRITE_BUF_CAPACITY && old.capacity() <= MAX_POOLED_WRITE_CAP {
        old.clear();
        let _ = WRITE_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < BUF_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

struct PooledReadBuf(Vec<u8>);

impl Drop for PooledReadBuf {
    fn drop(&mut self) {
        release_read_buf(&mut self.0);
    }
}

struct PooledWriteBuf(Vec<u8>);

impl Drop for PooledWriteBuf {
    fn drop(&mut self) {
        release_write_buf(&mut self.0);
    }
}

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

/// Computes the 4-byte truncated `HMAC-SHA1` using a precomputed [`hmac::Key`].
fn hmac_sha1_tag4_with_key(key: &hmac::Key, data: &[u8]) -> [u8; HMAC_TAG_LEN] {
    let tag = hmac::sign(key, data);
    let mut out = [0u8; HMAC_TAG_LEN];
    out.copy_from_slice(&tag.as_ref()[..HMAC_TAG_LEN]);
    out
}

/// Computes the 4-byte truncated `HMAC-SHA1(password, data)`.
pub fn hmac_sha1_tag4(password: &str, data: &[u8]) -> [u8; HMAC_TAG_LEN] {
    let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    hmac_sha1_tag4_with_key(&key, data)
}

/// Builds a 32-byte ShadowTLS v3 ClientHello SessionID using a precomputed [`hmac::Key`].
fn build_session_id_with_key(key: &hmac::Key, nonce: &[u8; 28]) -> [u8; SESSION_ID_LEN] {
    let tag = hmac_sha1_tag4_with_key(key, nonce);
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id[..28].copy_from_slice(nonce);
    session_id[28..32].copy_from_slice(&tag);
    session_id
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

/// Generates a fresh random 32-byte ShadowTLS v3 ClientHello SessionID using a precomputed key.
fn generate_session_id_with_key(key: &hmac::Key) -> Result<[u8; SESSION_ID_LEN]> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 28];
    rng.fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed while generating ShadowTLS SessionID"))?;
    Ok(build_session_id_with_key(key, &nonce))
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
        Self::with_key(&key, server_random)
    }

    /// Creates a new rolling HMAC state from a precomputed [`hmac::Key`] and `server_random`.
    pub fn with_key(key: &hmac::Key, server_random: &[u8; SERVER_RANDOM_LEN]) -> Self {
        let mut ctx = hmac::Context::with_key(key);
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

    /// Verifies `expected_tag` against `payload` in constant time, advancing
    /// `self.ctx` in place (1 `hmac::Context` clone instead of 2).
    ///
    /// Use on post-handshake data streams where HMAC mismatch is fatal and
    /// terminates the stream without needing state rollback.
    pub fn verify_and_advance_in_place(
        &mut self,
        expected_tag: &[u8; HMAC_TAG_LEN],
        payload: &[u8],
    ) -> bool {
        self.ctx.update(payload);
        let digest = self.ctx.clone().sign();
        let computed = &digest.as_ref()[..HMAC_TAG_LEN];
        if bool::from(computed.ct_eq(expected_tag)) {
            self.ctx.update(expected_tag);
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

/// Reads a single raw TLS record into a contiguous `buf` (`buf[..5]` header,
/// `buf[5..]` body) so handshake relays can forward `&buf` with zero extra
/// allocation or copy.
async fn read_tls_record_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<()> {
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .await
        .context("read TLS record header")?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    ensure!(
        len <= MAX_WIRE_RECORD_LEN,
        "TLS record length {len} exceeds maximum {MAX_WIRE_RECORD_LEN}"
    );
    let total = TLS_RECORD_HEADER_LEN + len;
    buf.clear();
    buf.resize(total, 0);
    buf[..TLS_RECORD_HEADER_LEN].copy_from_slice(&header);
    reader
        .read_exact(&mut buf[TLS_RECORD_HEADER_LEN..])
        .await
        .context("read TLS record body")?;
    Ok(())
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
    dst.reserve(TLS_RECORD_HEADER_LEN + HMAC_TAG_LEN + payload.len());
    dst.put_u8(TLS_CONTENT_APPLICATION_DATA);
    dst.put_slice(&TLS_RECORD_VERSION);
    dst.put_u16(record_len);
    dst.put_slice(&tag);
    dst.put_slice(payload);
    Ok(())
}

fn frame_app_data_record_vec(
    hmac: &mut ShadowTlsHmac,
    payload: &[u8],
    dst: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        payload.len() <= MAX_APP_DATA_CHUNK,
        "ApplicationData payload {} exceeds max chunk {}",
        payload.len(),
        MAX_APP_DATA_CHUNK
    );
    let tag = hmac.sign_and_advance(payload);
    let record_len = (HMAC_TAG_LEN + payload.len()) as u16;
    dst.reserve(TLS_RECORD_HEADER_LEN + HMAC_TAG_LEN + payload.len());
    dst.push(TLS_CONTENT_APPLICATION_DATA);
    dst.extend_from_slice(&TLS_RECORD_VERSION);
    dst.extend_from_slice(&record_len.to_be_bytes());
    dst.extend_from_slice(&tag);
    dst.extend_from_slice(payload);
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

/// Authenticated ShadowTLS v3 stream wrapping an underlying async stream.
///
/// All writes are framed as TLS 1.3 ApplicationData (`0x17 0x03 0x03`) records
/// prefixed with a 4-byte rolling HMAC-SHA1 tag; all reads verify and strip the
/// record header and HMAC-SHA1 tag from a single read-ahead buffer.
pub struct ShadowTlsStream<S> {
    inner: S,
    read_hmac: ShadowTlsHmac,
    write_hmac: ShadowTlsHmac,
    /// Single read-ahead buffer storing:
    /// - `[plain_pos..plain_end]`: verified plaintext awaiting delivery to the caller
    /// - `[wire_pos..wire_end]`: unread raw TLS wire bytes fetched from `inner`
    ///
    /// Invariant: `0 <= plain_pos <= plain_end <= wire_pos <= wire_end == read_buf.0.len()`.
    read_buf: PooledReadBuf,
    plain_pos: usize,
    plain_end: usize,
    wire_pos: usize,
    wire_end: usize,
    encoded_write_buf: PooledWriteBuf,
    write_pos: usize,
    pending_err: Option<io::Error>,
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
        let initial_len = initial_read_data.len();
        Self {
            inner,
            read_hmac,
            write_hmac,
            read_buf: PooledReadBuf(initial_read_data),
            plain_pos: 0,
            plain_end: initial_len,
            wire_pos: initial_len,
            wire_end: initial_len,
            encoded_write_buf: PooledWriteBuf(Vec::new()),
            write_pos: 0,
            pending_err: None,
            eof: false,
        }
    }

    /// Creates a `ShadowTlsStream` reusing an already-read raw TLS record buffer whose
    /// verified plaintext starts at `plain_start`.
    fn from_raw_initial(
        inner: S,
        read_hmac: ShadowTlsHmac,
        write_hmac: ShadowTlsHmac,
        raw: Vec<u8>,
        plain_start: usize,
    ) -> Self {
        let total_len = raw.len();
        if plain_start >= total_len {
            return Self::new(inner, read_hmac, write_hmac, Vec::new());
        }
        Self {
            inner,
            read_hmac,
            write_hmac,
            read_buf: PooledReadBuf(raw),
            plain_pos: plain_start,
            plain_end: total_len,
            wire_pos: total_len,
            wire_end: total_len,
            encoded_write_buf: PooledWriteBuf(Vec::new()),
            write_pos: 0,
            pending_err: None,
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

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        let mut bytes_read = 0usize;

        loop {
            // 1. Serve any already-verified plaintext directly from `read_buf[plain_pos..plain_end]`.
            if this.plain_pos < this.plain_end {
                let avail = this.plain_end - this.plain_pos;
                let to_copy = avail.min(buf.remaining());
                buf.put_slice(&this.read_buf.0[this.plain_pos..this.plain_pos + to_copy]);
                this.plain_pos += to_copy;
                bytes_read += to_copy;
                if this.plain_pos == this.plain_end {
                    if this.wire_pos == this.wire_end {
                        this.plain_pos = 0;
                        this.plain_end = 0;
                        this.wire_pos = 0;
                        this.wire_end = 0;
                        this.read_buf.0.clear();
                    } else {
                        this.plain_pos = this.wire_pos;
                        this.plain_end = this.wire_pos;
                    }
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            if this.eof {
                if bytes_read == 0 && this.wire_pos == this.wire_end {
                    release_read_buf(&mut this.read_buf.0);
                    this.plain_pos = 0;
                    this.plain_end = 0;
                    this.wire_pos = 0;
                    this.wire_end = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // 2. Consume all complete buffered TLS records while `buf.remaining() > 0`.
            while buf.remaining() > 0 {
                let buffered = this.wire_end - this.wire_pos;
                if buffered < TLS_RECORD_HEADER_LEN {
                    break;
                }
                let hdr = &this.read_buf.0[this.wire_pos..this.wire_pos + TLS_RECORD_HEADER_LEN];
                let content_type = hdr[0];
                let record_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if record_len > MAX_WIRE_RECORD_LEN {
                    let err = io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("ShadowTLS record length {record_len} exceeds limit"),
                    );
                    if bytes_read > 0 {
                        this.pending_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                let total_len = TLS_RECORD_HEADER_LEN + record_len;
                if buffered < total_len {
                    break;
                }

                let body_start = this.wire_pos + TLS_RECORD_HEADER_LEN;
                let body_end = this.wire_pos + total_len;
                this.wire_pos = body_end;

                match content_type {
                    TLS_CONTENT_APPLICATION_DATA => {
                        if record_len < HMAC_TAG_LEN {
                            let err = io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ShadowTLS ApplicationData record too short for HMAC tag",
                            );
                            if bytes_read > 0 {
                                this.pending_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                        let mut tag = [0u8; HMAC_TAG_LEN];
                        tag.copy_from_slice(
                            &this.read_buf.0[body_start..body_start + HMAC_TAG_LEN],
                        );
                        let payload_start = body_start + HMAC_TAG_LEN;
                        let payload = &this.read_buf.0[payload_start..body_end];
                        if !this.read_hmac.verify_and_advance_in_place(&tag, payload) {
                            let err = io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ShadowTLS ApplicationData HMAC-SHA1 verification failed",
                            );
                            if bytes_read > 0 {
                                this.pending_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }

                        // Empty ApplicationData payload: valid HMAC, keep reading.
                        if payload_start == body_end {
                            if this.wire_pos == this.wire_end {
                                this.plain_pos = 0;
                                this.plain_end = 0;
                                this.wire_pos = 0;
                                this.wire_end = 0;
                                this.read_buf.0.clear();
                            } else {
                                this.plain_pos = this.wire_pos;
                                this.plain_end = this.wire_pos;
                            }
                            continue;
                        }

                        let avail = body_end - payload_start;
                        let to_copy = avail.min(buf.remaining());
                        buf.put_slice(&this.read_buf.0[payload_start..payload_start + to_copy]);
                        bytes_read += to_copy;
                        if to_copy < avail {
                            this.plain_pos = payload_start + to_copy;
                            this.plain_end = body_end;
                            return Poll::Ready(Ok(()));
                        } else if this.wire_pos == this.wire_end {
                            this.plain_pos = 0;
                            this.plain_end = 0;
                            this.wire_pos = 0;
                            this.wire_end = 0;
                            this.read_buf.0.clear();
                        } else {
                            this.plain_pos = this.wire_pos;
                            this.plain_end = this.wire_pos;
                        }
                    }
                    TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                        // Ignore middlebox compatibility ChangeCipherSpec records.
                        if this.wire_pos == this.wire_end {
                            this.plain_pos = 0;
                            this.plain_end = 0;
                            this.wire_pos = 0;
                            this.wire_end = 0;
                            this.read_buf.0.clear();
                        } else {
                            this.plain_pos = this.wire_pos;
                            this.plain_end = this.wire_pos;
                        }
                    }
                    TLS_CONTENT_ALERT => {
                        this.eof = true;
                        release_read_buf(&mut this.read_buf.0);
                        this.plain_pos = 0;
                        this.plain_end = 0;
                        this.wire_pos = 0;
                        this.wire_end = 0;
                        return Poll::Ready(Ok(()));
                    }
                    other => {
                        let err = io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected TLS record type 0x{other:02x} in ShadowTLS stream"),
                        );
                        if bytes_read > 0 {
                            this.pending_err = Some(err);
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(err));
                    }
                }
            }

            // If any plaintext was already delivered to `buf`, return immediately
            // rather than polling `inner` (which could return `Poll::Pending` or EOF).
            if bytes_read > 0 {
                return Poll::Ready(Ok(()));
            }

            // 3. Need more wire bytes from `inner` to complete the next TLS record.
            //    `plain_pos == plain_end` here, so everything before `wire_pos` is consumed.
            if this.wire_pos == this.wire_end {
                this.plain_pos = 0;
                this.plain_end = 0;
                this.wire_pos = 0;
                this.wire_end = 0;
                this.read_buf.0.clear();
            } else if this.wire_pos > 0 {
                let rem = this.wire_end - this.wire_pos;
                let needed_total = if rem >= TLS_RECORD_HEADER_LEN {
                    let record_len = u16::from_be_bytes([
                        this.read_buf.0[this.wire_pos + 3],
                        this.read_buf.0[this.wire_pos + 4],
                    ]) as usize;
                    TLS_RECORD_HEADER_LEN + record_len
                } else {
                    TLS_RECORD_HEADER_LEN
                };
                let tail_space = this.read_buf.0.capacity() - this.wire_end;
                let still_needed = needed_total.saturating_sub(rem);
                if tail_space < still_needed || tail_space < 4096 {
                    this.read_buf.0.copy_within(this.wire_pos..this.wire_end, 0);
                    this.read_buf.0.truncate(rem);
                    this.plain_pos = 0;
                    this.plain_end = 0;
                    this.wire_pos = 0;
                    this.wire_end = rem;
                }
            }

            if this.read_buf.0.capacity() < READ_AHEAD_CAPACITY {
                if this.read_buf.0.is_empty() {
                    this.read_buf.0 = take_read_buf(READ_AHEAD_CAPACITY);
                } else {
                    let needed = READ_AHEAD_CAPACITY - this.read_buf.0.len();
                    this.read_buf.0.reserve(needed);
                }
            }

            let spare = this.read_buf.0.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(spare);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    if this.wire_pos == this.wire_end {
                        release_read_buf(&mut this.read_buf.0);
                        this.plain_pos = 0;
                        this.plain_end = 0;
                        this.wire_pos = 0;
                        this.wire_end = 0;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    if this.wire_pos == this.wire_end {
                        release_read_buf(&mut this.read_buf.0);
                        this.plain_pos = 0;
                        this.plain_end = 0;
                        this.wire_pos = 0;
                        this.wire_end = 0;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        let rem = this.wire_end - this.wire_pos;
                        if rem == 0 {
                            this.eof = true;
                            release_read_buf(&mut this.read_buf.0);
                            this.plain_pos = 0;
                            this.plain_end = 0;
                            this.wire_pos = 0;
                            this.wire_end = 0;
                            return Poll::Ready(Ok(()));
                        }
                        let msg = if rem < TLS_RECORD_HEADER_LEN {
                            "EOF while reading ShadowTLS record header"
                        } else {
                            "EOF while reading ShadowTLS record body"
                        };
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg)));
                    }
                    // SAFETY: `poll_read` initialized `n` bytes at the start of `spare`,
                    // and `this.read_buf.0.len() == this.wire_end`.
                    unsafe {
                        this.read_buf.0.set_len(this.wire_end + n);
                    }
                    this.wire_end += n;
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
        while this.write_pos < this.encoded_write_buf.0.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.encoded_write_buf.0[this.write_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write ShadowTLS record to underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_pos += n;
                }
            }
        }
        if this.write_pos > 0 {
            this.encoded_write_buf.0.clear();
            this.write_pos = 0;
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_APP_DATA_CHUNK);
        let chunk = &buf[..chunk_len];
        let needed = TLS_RECORD_HEADER_LEN + HMAC_TAG_LEN + chunk_len;
        if this.encoded_write_buf.0.capacity() < needed {
            this.encoded_write_buf.0 = take_write_buf(needed);
        }
        frame_app_data_record_vec(&mut this.write_hmac, chunk, &mut this.encoded_write_buf.0)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        // Best-effort immediate write of the newly framed record.
        while this.write_pos < this.encoded_write_buf.0.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.encoded_write_buf.0[this.write_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write ShadowTLS record to underlying stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_pos += n;
                }
            }
        }
        if this.write_pos == this.encoded_write_buf.0.len() {
            this.encoded_write_buf.0.clear();
            this.write_pos = 0;
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.encoded_write_buf.0.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.encoded_write_buf.0[this.write_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to flush ShadowTLS record",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_pos += n;
                }
            }
        }
        this.write_pos = 0;
        release_write_buf(&mut this.encoded_write_buf.0);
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
    user_keys: Vec<hmac::Key>,
}

impl ShadowTlsInbound {
    pub fn new(config: ShadowTlsInboundConfig) -> Self {
        let user_keys = config
            .users
            .iter()
            .map(|user| hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, user.password.as_bytes()))
            .collect();
        Self { config, user_keys }
    }

    pub fn config(&self) -> &ShadowTlsInboundConfig {
        &self.config
    }

    /// Authenticates a ClientHello SessionID against precomputed user keys in constant time,
    /// returning the matching user index.
    fn authenticate_session_id_index(&self, session_id: &[u8]) -> Option<usize> {
        if session_id.len() != SESSION_ID_LEN {
            return None;
        }
        let nonce = &session_id[..28];
        let expected_tag = &session_id[28..32];
        let mut matched: Option<usize> = None;
        for (idx, key) in self.user_keys.iter().enumerate() {
            let tag = hmac::sign(key, nonce);
            if bool::from(expected_tag.ct_eq(&tag.as_ref()[..HMAC_TAG_LEN])) && matched.is_none() {
                matched = Some(idx);
            }
        }
        matched
    }

    /// Authenticates a ClientHello SessionID against configured users in constant time.
    pub fn authenticate_session_id(&self, session_id: &[u8]) -> Option<ShadowTlsUser> {
        self.authenticate_session_id_index(session_id)
            .map(|idx| self.config.users[idx].clone())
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
        let mut raw_rec = Vec::new();

        // 1. Read initial TLS record (expected ClientHello) into a single contiguous
        //    buffer (`[..5]` header, `[5..]` body) so forwarding writes `&raw_rec` directly.
        tokio::time::timeout_at(deadline, read_tls_record_into(&mut client, &mut raw_rec))
            .await
            .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out reading ClientHello"))??;
        let ct = raw_rec[0];
        let ch_body = &raw_rec[TLS_RECORD_HEADER_LEN..];

        let parsed_ch = if ct == TLS_CONTENT_HANDSHAKE {
            parse_client_hello(ch_body).ok()
        } else {
            None
        };

        let matched_idx = parsed_ch
            .as_ref()
            .and_then(|ch| self.authenticate_session_id_index(&ch.session_id));

        let sni = parsed_ch.as_ref().and_then(|ch| ch.sni.as_deref());
        let hs_target = self
            .config
            .resolve_handshake_server(sni, matched_idx.is_some());

        // 2. Connect to the real handshake server and forward the ClientHello verbatim.
        let mut hs_stream = tokio::time::timeout_at(deadline, dial_handshake(hs_target))
            .await
            .map_err(|_| {
                anyhow::anyhow!("ShadowTLS handshake timed out connecting to handshake server")
            })??;
        tokio::time::timeout_at(deadline, hs_stream.write_all(&raw_rec))
            .await
            .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out forwarding ClientHello"))?
            .context("forward ClientHello to handshake server")?;
        hs_stream.flush().await.ok();

        // 3. If unauthenticated, transparently proxy everything to handshake_server.
        let Some(user_idx) = matched_idx else {
            drop(raw_rec);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
            return Ok(ShadowTlsAcceptResult::FallbackCompleted);
        };
        let user = self.config.users[user_idx].clone();
        let user_key = &self.user_keys[user_idx];

        // 4. Relay handshake from handshake_server -> client to capture ServerHello & ServerRandom.
        let server_random = loop {
            tokio::time::timeout_at(deadline, read_tls_record_into(&mut hs_stream, &mut raw_rec))
                .await
                .map_err(|_| {
                    anyhow::anyhow!("ShadowTLS handshake timed out reading ServerHello")
                })??;
            tokio::time::timeout_at(deadline, client.write_all(&raw_rec))
                .await
                .map_err(|_| anyhow::anyhow!("ShadowTLS handshake timed out relaying ServerHello"))?
                .context("relay handshake server record to client")?;
            client.flush().await.ok();

            let s_ct = raw_rec[0];
            let s_body = &raw_rec[TLS_RECORD_HEADER_LEN..];
            if s_ct == TLS_CONTENT_HANDSHAKE && s_body.first() == Some(&TLS_HANDSHAKE_SERVER_HELLO)
            {
                let sh = parse_server_hello(s_body)?;
                if self.config.strict_mode && !sh.is_tls13 {
                    // Strict mode requires TLS 1.3; fall back transparently.
                    drop(raw_rec);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
                    return Ok(ShadowTlsAcceptResult::FallbackCompleted);
                }
                break sh.server_random;
            }
        };

        // 5. Initialize rolling HMACs from precomputed user key + ServerRandom.
        let mut read_hmac = ShadowTlsHmac::with_key(user_key, &server_random);
        let write_hmac = read_hmac.clone();

        // 6. Wait for client's first ApplicationData record carrying a valid ShadowTLS HMAC tag.
        //    Any non-ApplicationData records (e.g. ChangeCipherSpec) are forwarded to hs_stream.
        loop {
            tokio::time::timeout_at(deadline, read_tls_record_into(&mut client, &mut raw_rec))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "ShadowTLS handshake timed out waiting for client ApplicationData"
                    )
                })??;
            let c_ct = raw_rec[0];
            let c_body = &raw_rec[TLS_RECORD_HEADER_LEN..];
            if c_ct == TLS_CONTENT_APPLICATION_DATA {
                if unframe_app_data_body(&mut read_hmac, c_body).is_ok() {
                    drop(hs_stream);
                    let stream = ShadowTlsStream::from_raw_initial(
                        client,
                        read_hmac,
                        write_hmac,
                        raw_rec,
                        TLS_RECORD_HEADER_LEN + HMAC_TAG_LEN,
                    );
                    return Ok(ShadowTlsAcceptResult::Authenticated { user, stream });
                } else {
                    // HMAC mismatch -> active probe / replay; fall back transparently.
                    let _ = hs_stream.write_all(&raw_rec).await;
                    drop(raw_rec);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut hs_stream).await;
                    return Ok(ShadowTlsAcceptResult::FallbackCompleted);
                }
            } else {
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
    key: hmac::Key,
}

impl ShadowTlsOutbound {
    pub fn new(config: ShadowTlsOutboundConfig) -> Self {
        let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, config.password.as_bytes());
        Self { config, key }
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
        let session_id = generate_session_id_with_key(&self.key)?;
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
        let mut raw_rec = Vec::new();
        let server_random = loop {
            read_tls_record_into(&mut stream, &mut raw_rec).await?;
            let ct = raw_rec[0];
            let body = &raw_rec[TLS_RECORD_HEADER_LEN..];
            if ct == TLS_CONTENT_HANDSHAKE && body.first() == Some(&TLS_HANDSHAKE_SERVER_HELLO) {
                let sh = parse_server_hello(body)?;
                if self.config.strict_mode && !sh.is_tls13 {
                    bail!("ShadowTLS strict mode: server did not negotiate TLS 1.3");
                }
                break sh.server_random;
            }
            if ct == TLS_CONTENT_ALERT {
                bail!("ShadowTLS server sent TLS alert during handshake");
            }
        };

        let read_hmac = ShadowTlsHmac::with_key(&self.key, &server_random);
        let write_hmac = read_hmac.clone();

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

    #[test]
    fn verify_and_advance_in_place_matches_rolling_state() {
        let sr = [0x7Au8; SERVER_RANDOM_LEN];
        let mut signer = ShadowTlsHmac::new("pw-in-place", &sr);
        let mut verifier_safe = ShadowTlsHmac::new("pw-in-place", &sr);
        let mut verifier_fast = ShadowTlsHmac::new("pw-in-place", &sr);

        for msg in [b"first".as_slice(), b"", b"third-larger-payload-12345"] {
            let tag = signer.sign_and_advance(msg);
            assert!(verifier_safe.verify_and_advance(&tag, msg));
            assert!(verifier_fast.verify_and_advance_in_place(&tag, msg));
        }

        // Tampered tag must be rejected.
        let mut bad_tag = signer.sign_and_advance(b"fourth");
        bad_tag[0] ^= 0x80;
        assert!(!verifier_fast.verify_and_advance_in_place(&bad_tag, b"fourth"));
    }

    #[test]
    fn inbound_precomputed_keys_authenticate_multiple_users() {
        let inbound = ShadowTlsInbound::new(ShadowTlsInboundConfig {
            listen: None,
            port: 0,
            users: vec![
                ShadowTlsUser {
                    name: "alice".to_owned(),
                    password: "pw-alice".to_owned(),
                },
                ShadowTlsUser {
                    name: "bob".to_owned(),
                    password: "pw-bob".to_owned(),
                },
            ],
            handshake: ShadowTlsHandshakeServer {
                server: "example.com".to_owned(),
                port: 443,
            },
            handshake_for_server_name: HashMap::new(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        });

        let sid_alice = generate_session_id("pw-alice").unwrap();
        let sid_bob = generate_session_id("pw-bob").unwrap();
        let sid_bad = generate_session_id("pw-other").unwrap();

        assert_eq!(
            inbound.authenticate_session_id(&sid_alice).unwrap().name,
            "alice"
        );
        assert_eq!(
            inbound.authenticate_session_id(&sid_bob).unwrap().name,
            "bob"
        );
        assert!(inbound.authenticate_session_id(&sid_bad).is_none());
        assert!(inbound.authenticate_session_id(&sid_alice[..16]).is_none());
    }

    #[tokio::test]
    async fn read_ahead_stream_coalesced_partial_records_ccs_empty_and_alert() {
        let sr = [0x33u8; SERVER_RANDOM_LEN];
        let mut writer_hmac = ShadowTlsHmac::new("pw-stream", &sr);
        let reader_hmac = ShadowTlsHmac::new("pw-stream", &sr);
        let dummy_write_hmac = ShadowTlsHmac::new("pw-stream", &sr);

        let mut wire = BytesMut::new();
        // ChangeCipherSpec should be silently ignored.
        encode_tls_record(
            TLS_CONTENT_CHANGE_CIPHER_SPEC,
            TLS_RECORD_VERSION,
            &[0x01],
            &mut wire,
        );
        // Empty ApplicationData record (valid HMAC, 0 bytes payload) should not signal EOF.
        frame_app_data_record(&mut writer_hmac, b"", &mut wire).unwrap();
        // Two multi-kilobyte records coalesced together.
        let rec1 = vec![0xABu8; 5000];
        let rec2 = vec![0xCDu8; 12000];
        frame_app_data_record(&mut writer_hmac, &rec1, &mut wire).unwrap();
        frame_app_data_record(&mut writer_hmac, &rec2, &mut wire).unwrap();
        // Trailing TLS Alert should cleanly terminate the stream (EOF).
        encode_tls_record(
            TLS_CONTENT_ALERT,
            TLS_RECORD_VERSION,
            &[0x01, 0x00],
            &mut wire,
        );

        let (mut tx, rx) = tokio::io::duplex(256);
        let mut stream = ShadowTlsStream::new(rx, reader_hmac, dummy_write_hmac, b"init-".to_vec());

        // Drip wire bytes in awkward small chunks to stress partial headers/bodies & compaction.
        let wire_bytes = wire.freeze();
        let feeder = tokio::spawn(async move {
            for chunk in wire_bytes.chunks(137) {
                tx.write_all(chunk).await.unwrap();
            }
            tx.flush().await.unwrap();
        });

        // Read in small 113-byte slices to stress `(plain_pos, plain_end)` partial draining.
        let mut got = Vec::new();
        let mut small = [0u8; 113];
        loop {
            let n = stream.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&small[..n]);
        }
        feeder.await.unwrap();

        let mut expected = b"init-".to_vec();
        expected.extend_from_slice(&rec1);
        expected.extend_from_slice(&rec2);
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn read_ahead_stream_rejects_tampered_hmac_and_truncated_eof() {
        let sr = [0x55u8; SERVER_RANDOM_LEN];
        let mut writer_hmac = ShadowTlsHmac::new("pw-err", &sr);
        let reader_hmac = ShadowTlsHmac::new("pw-err", &sr);
        let dummy_write_hmac = ShadowTlsHmac::new("pw-err", &sr);

        // 1. Tampered HMAC on data record must fail with InvalidData.
        let mut wire = BytesMut::new();
        frame_app_data_record(&mut writer_hmac, b"secret-data", &mut wire).unwrap();
        wire[TLS_RECORD_HEADER_LEN] ^= 0x01;

        let (mut tx, rx) = tokio::io::duplex(1024);
        tx.write_all(&wire).await.unwrap();
        tx.shutdown().await.unwrap();

        let mut stream = ShadowTlsStream::new(rx, reader_hmac, dummy_write_hmac, Vec::new());
        let mut buf = [0u8; 64];
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Truncated header must fail with UnexpectedEof.
        let (mut tx2, rx2) = tokio::io::duplex(1024);
        tx2.write_all(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03])
            .await
            .unwrap();
        tx2.shutdown().await.unwrap();
        let mut stream2 = ShadowTlsStream::new(
            rx2,
            ShadowTlsHmac::new("pw-err", &sr),
            ShadowTlsHmac::new("pw-err", &sr),
            Vec::new(),
        );
        let err2 = stream2.read(&mut buf).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::UnexpectedEof);
    }
}
