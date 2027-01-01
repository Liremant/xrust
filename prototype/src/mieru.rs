//! Mieru protocol implementation (inbound + outbound, TCP/UDP obfuscated
//! multiplexed protocol) for `xrust`.
//!
//! Implements the Mieru wire protocol mechanics:
//! - Credential + time-windowed salt HKDF-SHA256 key derivation with replay
//!   protection and active-probing resistance
//! - ChaCha20-Poly1305 AEAD metadata & payload+padding segment framing
//! - Metadata & Data segment types (`OpenSessionRequest`, `OpenSessionResponse`,
//!   `CloseSessionRequest`, `CloseSessionResponse`, `DataClientToServer`,
//!   `DataServerToClient`, `AckClientToServer`, `AckServerToClient`)
//! - Multiplexed session (`MieruSession`) and `MieruStream` (`AsyncRead + AsyncWrite`)
//! - SOCKS5-style target address encoding (`crate::routing::Target`)
//! - `MieruInbound` and `MieruOutbound` entrypoints

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::routing::{Host, Target, validate_domain};

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

/// Salt length sent at the start of a Mieru session (32 bytes).
pub const SALT_LEN: usize = 32;

/// AEAD nonce length for ChaCha20-Poly1305 (12 bytes).
pub const NONCE_LEN: usize = 12;

/// AEAD authentication tag length for ChaCha20-Poly1305 (16 bytes).
pub const TAG_LEN: usize = 16;

/// Plaintext metadata header length (32 bytes).
pub const METADATA_PLAIN_LEN: usize = 32;

/// Encrypted metadata block length on the wire: `nonce (12) + ct (32) + tag (16)`.
pub const METADATA_WIRE_LEN: usize = NONCE_LEN + METADATA_PLAIN_LEN + TAG_LEN;

/// Default time window granularity for key derivation (60 seconds).
pub const DEFAULT_TIME_WINDOW_SECS: u64 = 60;

/// Default replay protection window (120 seconds).
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 120;

/// Default MTU for segment sizing.
pub const DEFAULT_MTU: u16 = 1400;

/// Maximum payload per segment.
pub const MAX_SEGMENT_PAYLOAD: usize = 16 * 1024;

/// Maximum random padding per segment.
pub const MAX_SEGMENT_PADDING: usize = 255;

/// Channel capacity for per-stream inbound data buffering.
const STREAM_CHANNEL_CAP: usize = 64;

/// Channel capacity for outbound segments queued to the session writer.
const WRITER_CHANNEL_CAP: usize = 256;

/// Channel capacity for newly accepted inbound streams.
const ACCEPT_CHANNEL_CAP: usize = 128;

/// Default timeout for the initial Mieru handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// SOCKS5 address type bytes.
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

// ---------------------------------------------------------------------------
// Configuration structs
// ---------------------------------------------------------------------------

/// Transport mode for Mieru.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MieruTransport {
    #[default]
    #[serde(alias = "TCP")]
    Tcp,
    #[serde(alias = "UDP")]
    Udp,
}

/// Multiplexing concurrency level for Mieru outbound sessions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MieruMultiplexingLevel {
    #[serde(alias = "MULTIPLEXING_OFF")]
    Off,
    #[default]
    #[serde(alias = "MULTIPLEXING_LOW")]
    Low,
    #[serde(alias = "MULTIPLEXING_MIDDLE")]
    Middle,
    #[serde(alias = "MULTIPLEXING_HIGH")]
    High,
}

impl MieruMultiplexingLevel {
    /// Returns the recommended maximum concurrent streams per session.
    pub fn max_streams(self) -> usize {
        match self {
            Self::Off => 1,
            Self::Low => 4,
            Self::Middle => 16,
            Self::High => 64,
        }
    }
}

/// An authorized Mieru user.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruUser {
    pub name: String,
    pub password: String,
}

impl MieruUser {
    /// Returns the 32-byte credential digest `SHA-256(name || 0x00 || password)`.
    pub fn credential_hash(&self) -> [u8; 32] {
        hash_credentials(&self.name, &self.password)
    }
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_replay_window_secs() -> u64 {
    DEFAULT_REPLAY_WINDOW_SECS
}

/// Configuration for a Mieru inbound listener.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruInboundConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub users: Vec<MieruUser>,
    #[serde(default)]
    pub transport: MieruTransport,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_replay_window_secs")]
    pub replay_window_secs: u64,
}

impl Default for MieruInboundConfig {
    fn default() -> Self {
        Self {
            listen: None,
            port: 0,
            users: Vec::new(),
            transport: MieruTransport::Tcp,
            mtu: DEFAULT_MTU,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
        }
    }
}

/// Configuration for a Mieru outbound client.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MieruOutboundConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub transport: MieruTransport,
    #[serde(default)]
    pub multiplexing: MieruMultiplexingLevel,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

// ---------------------------------------------------------------------------
// Key derivation & anti-replay
// ---------------------------------------------------------------------------

/// Computes `SHA-256(username || 0x00 || password)`.
pub fn hash_credentials(username: &str, password: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(username.len() + 1 + password.len());
    input.extend_from_slice(username.as_bytes());
    input.push(0x00);
    input.extend_from_slice(password.as_bytes());
    let d = digest(&SHA256, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Returns the current UNIX timestamp in seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Computes the discrete time window index for `timestamp_secs`.
pub fn time_window(timestamp_secs: u64, window_secs: u64) -> u64 {
    timestamp_secs / window_secs.max(1)
}

/// Derives a 32-byte ChaCha20-Poly1305 session key from `credential_hash`,
/// `salt`, and `window` using HKDF-SHA256.
pub fn derive_session_key(
    credential_hash: &[u8; 32],
    salt: &[u8; SALT_LEN],
    window: u64,
) -> Result<[u8; 32]> {
    let hkdf_salt = Salt::new(HKDF_SHA256, salt);
    let prk = hkdf_salt.extract(credential_hash);
    let window_bytes = window.to_be_bytes();
    let info: [&[u8]; 2] = [b"mieru-v3-session-key", &window_bytes];
    let okm = prk
        .expand(&info, HKDF_SHA256)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;
    Ok(key)
}

/// Fills `buf` with cryptographically secure random bytes.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| anyhow::anyhow!("CSPRNG fill failed"))
}

/// Generates a random 32-byte session salt.
pub fn generate_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}

/// Thread-safe anti-replay cache tracking seen session salts within a time window.
#[derive(Debug)]
pub struct ReplayGuard {
    window_secs: u64,
    seen: Mutex<HashMap<[u8; SALT_LEN], u64>>,
}

impl ReplayGuard {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Checks whether `salt` has already been seen. If not, records it at `now_secs`
    /// and returns `Ok(())`; otherwise returns an error.
    pub fn check_and_insert(&self, salt: [u8; SALT_LEN], now_secs: u64) -> Result<()> {
        let mut guard = self.seen.lock().expect("replay guard lock poisoned");
        let cutoff = now_secs.saturating_sub(self.window_secs);
        guard.retain(|_, ts| *ts >= cutoff);
        if guard.contains_key(&salt) {
            bail!("Mieru replay detected: duplicate session salt");
        }
        guard.insert(salt, now_secs);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Segment protocol & framing
// ---------------------------------------------------------------------------

/// Mieru segment protocol message types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SegmentProtocol {
    OpenSessionRequest = 1,
    OpenSessionResponse = 2,
    CloseSessionRequest = 3,
    CloseSessionResponse = 4,
    DataClientToServer = 5,
    DataServerToClient = 6,
    AckClientToServer = 7,
    AckServerToClient = 8,
}

impl SegmentProtocol {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::OpenSessionRequest),
            2 => Ok(Self::OpenSessionResponse),
            3 => Ok(Self::CloseSessionRequest),
            4 => Ok(Self::CloseSessionResponse),
            5 => Ok(Self::DataClientToServer),
            6 => Ok(Self::DataServerToClient),
            7 => Ok(Self::AckClientToServer),
            8 => Ok(Self::AckServerToClient),
            _ => bail!("unknown Mieru segment protocol: {v}"),
        }
    }
}

/// Decoded Mieru segment metadata (32 bytes plaintext on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentMetadata {
    pub protocol: SegmentProtocol,
    pub session_id: u32,
    pub seq: u32,
    pub unack_seq: u32,
    pub window_size: u16,
    pub payload_len: u16,
    pub padding_len: u16,
    pub flags: u8,
}

impl SegmentMetadata {
    /// Serializes metadata into a fixed 32-byte plaintext block.
    pub fn encode(&self) -> [u8; METADATA_PLAIN_LEN] {
        let mut out = [0u8; METADATA_PLAIN_LEN];
        out[0] = self.protocol as u8;
        out[1..5].copy_from_slice(&self.session_id.to_be_bytes());
        out[5..9].copy_from_slice(&self.seq.to_be_bytes());
        out[9..13].copy_from_slice(&self.unack_seq.to_be_bytes());
        out[13..15].copy_from_slice(&self.window_size.to_be_bytes());
        out[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
        out[17..19].copy_from_slice(&self.padding_len.to_be_bytes());
        out[19] = self.flags;
        // Bytes 20..32 reserved (zeroed).
        out
    }

    /// Deserializes metadata from a 32-byte plaintext block.
    pub fn decode(buf: &[u8; METADATA_PLAIN_LEN]) -> Result<Self> {
        let protocol = SegmentProtocol::from_u8(buf[0])?;
        let session_id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let seq = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let unack_seq = u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let window_size = u16::from_be_bytes([buf[13], buf[14]]);
        let payload_len = u16::from_be_bytes([buf[15], buf[16]]);
        let padding_len = u16::from_be_bytes([buf[17], buf[18]]);
        let flags = buf[19];
        Ok(Self {
            protocol,
            session_id,
            seq,
            unack_seq,
            window_size,
            payload_len,
            padding_len,
            flags,
        })
    }
}

/// A complete Mieru segment (metadata + application payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub metadata: SegmentMetadata,
    pub payload: Bytes,
}

impl Segment {
    pub fn new(protocol: SegmentProtocol, session_id: u32, seq: u32, payload: Bytes) -> Self {
        let payload_len = payload.len().min(u16::MAX as usize) as u16;
        Self {
            metadata: SegmentMetadata {
                protocol,
                session_id,
                seq,
                unack_seq: 0,
                window_size: 64,
                payload_len,
                padding_len: 0,
                flags: 0,
            },
            payload,
        }
    }
}

/// AEAD cipher for sealing and opening Mieru segments.
#[derive(Clone)]
pub struct SegmentCipher {
    key: Arc<LessSafeKey>,
}

impl SegmentCipher {
    pub fn new(key_bytes: &[u8; 32]) -> Result<Self> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 key"))?;
        Ok(Self {
            key: Arc::new(LessSafeKey::new(unbound)),
        })
    }

    /// Seals a segment into wire bytes:
    /// `[meta_nonce (12)][meta_ct + tag (48)]` followed (when `payload + padding > 0`)
    /// by `[body_nonce (12)][body_ct + tag (payload_len + padding_len + 16)]`.
    pub fn seal_segment(&self, segment: &Segment, padding_len: u16) -> Result<Vec<u8>> {
        let mut rng = FastPrng::from_system_random();
        self.seal_segment_with_rng(segment, padding_len, &mut rng)
    }

    /// Seals a segment using a per-session PRNG for padding bytes.
    fn seal_segment_with_rng(
        &self,
        segment: &Segment,
        padding_len: u16,
        rng: &mut FastPrng,
    ) -> Result<Vec<u8>> {
        ensure!(
            segment.payload.len() <= u16::MAX as usize,
            "segment payload exceeds u16::MAX"
        );
        let mut meta = segment.metadata.clone();
        meta.payload_len = segment.payload.len() as u16;
        meta.padding_len = padding_len;
        let meta_plain = meta.encode();

        let mut meta_nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut meta_nonce_bytes)?;
        let meta_nonce = Nonce::assume_unique_for_key(meta_nonce_bytes);

        let mut meta_in_out = meta_plain.to_vec();
        self.key
            .seal_in_place_append_tag(meta_nonce, Aad::empty(), &mut meta_in_out)
            .map_err(|_| anyhow::anyhow!("failed to seal Mieru metadata"))?;

        let body_plain_len = segment.payload.len() + padding_len as usize;
        let total_len = METADATA_WIRE_LEN
            + if body_plain_len > 0 {
                NONCE_LEN + body_plain_len + TAG_LEN
            } else {
                0
            };
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&meta_nonce_bytes);
        out.extend_from_slice(&meta_in_out);

        if body_plain_len > 0 {
            let mut body_nonce_bytes = [0u8; NONCE_LEN];
            fill_random(&mut body_nonce_bytes)?;
            let body_nonce = Nonce::assume_unique_for_key(body_nonce_bytes);

            let mut body_in_out = Vec::with_capacity(body_plain_len + TAG_LEN);
            body_in_out.extend_from_slice(&segment.payload);
            if padding_len > 0 {
                let start = body_in_out.len();
                body_in_out.resize(start + padding_len as usize, 0u8);
                rng.fill_bytes(&mut body_in_out[start..]);
            }

            // Bind the plaintext metadata as AAD for the payload block.
            self.key
                .seal_in_place_append_tag(body_nonce, Aad::from(&meta_plain), &mut body_in_out)
                .map_err(|_| anyhow::anyhow!("failed to seal Mieru payload"))?;

            out.extend_from_slice(&body_nonce_bytes);
            out.extend_from_slice(&body_in_out);
        }

        Ok(out)
    }

    /// Decrypts a fixed 60-byte encrypted metadata block, returning the decoded
    /// `SegmentMetadata` and its raw 32-byte plaintext (used as AAD for the body).
    pub fn open_metadata(
        &self,
        wire_meta: &[u8; METADATA_WIRE_LEN],
    ) -> Result<(SegmentMetadata, [u8; METADATA_PLAIN_LEN])> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&wire_meta[..NONCE_LEN]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = [0u8; METADATA_PLAIN_LEN + TAG_LEN];
        buf.copy_from_slice(&wire_meta[NONCE_LEN..]);
        let plain = self
            .key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow::anyhow!("Mieru metadata authentication failed"))?;
        ensure!(
            plain.len() == METADATA_PLAIN_LEN,
            "unexpected Mieru metadata length"
        );
        let mut meta_plain = [0u8; METADATA_PLAIN_LEN];
        meta_plain.copy_from_slice(plain);
        let meta = SegmentMetadata::decode(&meta_plain)?;
        Ok((meta, meta_plain))
    }

    /// Decrypts a payload+padding block using `meta_plain` as AAD and strips padding.
    pub fn open_body(
        &self,
        meta: &SegmentMetadata,
        meta_plain: &[u8; METADATA_PLAIN_LEN],
        wire_body: &[u8],
    ) -> Result<Bytes> {
        let body_plain_len = meta.payload_len as usize + meta.padding_len as usize;
        if body_plain_len == 0 {
            ensure!(wire_body.is_empty(), "unexpected non-empty Mieru body");
            return Ok(Bytes::new());
        }
        let expected_len = NONCE_LEN + body_plain_len + TAG_LEN;
        ensure!(
            wire_body.len() == expected_len,
            "Mieru body length mismatch: got {}, expected {}",
            wire_body.len(),
            expected_len
        );

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&wire_body[..NONCE_LEN]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = wire_body[NONCE_LEN..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(meta_plain), &mut buf)
            .map_err(|_| anyhow::anyhow!("Mieru payload authentication failed"))?;
        ensure!(
            plain.len() == body_plain_len,
            "unexpected Mieru body plaintext length"
        );
        Ok(Bytes::copy_from_slice(&plain[..meta.payload_len as usize]))
    }

    /// Opens a complete wire segment (e.g., from a UDP datagram or buffer).
    pub fn open_segment(&self, wire: &[u8]) -> Result<Segment> {
        ensure!(
            wire.len() >= METADATA_WIRE_LEN,
            "Mieru segment too short: {} bytes",
            wire.len()
        );
        let mut wire_meta = [0u8; METADATA_WIRE_LEN];
        wire_meta.copy_from_slice(&wire[..METADATA_WIRE_LEN]);
        let (metadata, meta_plain) = self.open_metadata(&wire_meta)?;
        let payload = self.open_body(&metadata, &meta_plain, &wire[METADATA_WIRE_LEN..])?;
        Ok(Segment { metadata, payload })
    }

    /// Writes a sealed segment to an `AsyncWrite` stream.
    pub async fn write_segment<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        segment: &Segment,
        padding_len: u16,
    ) -> Result<()> {
        let wire = self.seal_segment(segment, padding_len)?;
        writer
            .write_all(&wire)
            .await
            .context("write Mieru segment")?;
        Ok(())
    }

    /// Writes a sealed segment using a per-session PRNG for padding bytes.
    async fn write_segment_with_rng<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        segment: &Segment,
        padding_len: u16,
        rng: &mut FastPrng,
    ) -> Result<()> {
        let wire = self.seal_segment_with_rng(segment, padding_len, rng)?;
        writer
            .write_all(&wire)
            .await
            .context("write Mieru segment")?;
        Ok(())
    }

    /// Reads and decrypts a segment from an `AsyncRead` stream.
    pub async fn read_segment<R: AsyncRead + Unpin>(&self, reader: &mut R) -> Result<Segment> {
        let mut wire_meta = [0u8; METADATA_WIRE_LEN];
        reader
            .read_exact(&mut wire_meta)
            .await
            .context("read Mieru encrypted metadata")?;
        let (metadata, meta_plain) = self.open_metadata(&wire_meta)?;
        let body_plain_len = metadata.payload_len as usize + metadata.padding_len as usize;
        let payload = if body_plain_len == 0 {
            Bytes::new()
        } else {
            let mut wire_body = vec![0u8; NONCE_LEN + body_plain_len + TAG_LEN];
            reader
                .read_exact(&mut wire_body)
                .await
                .context("read Mieru encrypted body")?;
            self.open_body(&metadata, &meta_plain, &wire_body)?
        };
        Ok(Segment { metadata, payload })
    }
}

/// Fast per-session SplitMix64 PRNG seeded once from `SystemRandom`, used for
/// segment padding lengths and padding bytes.
struct FastPrng {
    state: u64,
}

impl FastPrng {
    fn from_system_random() -> Self {
        let mut seed_bytes = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut seed_bytes);
        let seed = u64::from_ne_bytes(seed_bytes);
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut chunks = buf.chunks_exact_mut(8);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_u64().to_ne_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_ne_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    fn padding_len(&mut self, max_pad: usize) -> u16 {
        if max_pad == 0 {
            return 0;
        }
        let bound = max_pad.min(MAX_SEGMENT_PADDING) + 1;
        (self.next_u64() as usize % bound) as u16
    }
}

// ---------------------------------------------------------------------------
// SOCKS5-style Target address encoding
// ---------------------------------------------------------------------------

/// Encodes a `Target` in SOCKS5 address format:
/// `[ATYP: 1B][ADDR][PORT: 2B BE]`.
pub fn encode_target(target: &Target) -> Result<Bytes> {
    let mut buf = BytesMut::new();
    match &target.host {
        Host::Ip(IpAddr::V4(v4)) => {
            buf.put_u8(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            buf.put_u8(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
        Host::Name(name) => {
            let valid = validate_domain(name)?;
            ensure!(
                valid.len() <= u8::MAX as usize,
                "domain name too long for SOCKS5 encoding"
            );
            buf.put_u8(ATYP_DOMAIN);
            buf.put_u8(valid.len() as u8);
            buf.extend_from_slice(valid.as_bytes());
        }
    }
    buf.put_u16(target.port);
    Ok(buf.freeze())
}

/// Decodes a SOCKS5-encoded `Target`.
pub fn decode_target(data: &[u8]) -> Result<Target> {
    ensure!(!data.is_empty(), "empty Mieru target address");
    let atyp = data[0];
    let rest = &data[1..];
    match atyp {
        ATYP_IPV4 => {
            ensure!(rest.len() >= 6, "truncated IPv4 target");
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V4(ip)),
                port,
            })
        }
        ATYP_IPV6 => {
            ensure!(rest.len() >= 18, "truncated IPv6 target");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V6(ip)),
                port,
            })
        }
        ATYP_DOMAIN => {
            ensure!(!rest.is_empty(), "truncated domain length");
            let len = rest[0] as usize;
            ensure!(rest.len() >= 1 + len + 2, "truncated domain target");
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .context("non-UTF-8 domain in Mieru target")?;
            let valid = validate_domain(domain)?.to_owned();
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            Ok(Target {
                host: Host::Name(valid),
                port,
            })
        }
        _ => bail!("unsupported Mieru target address type: {atyp:#x}"),
    }
}

// ---------------------------------------------------------------------------
// Multiplexed session & MieruStream
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionRole {
    Client,
    Server,
}

impl SessionRole {
    fn data_protocol(self) -> SegmentProtocol {
        match self {
            Self::Client => SegmentProtocol::DataClientToServer,
            Self::Server => SegmentProtocol::DataServerToClient,
        }
    }

    fn ack_protocol(self) -> SegmentProtocol {
        match self {
            Self::Client => SegmentProtocol::AckClientToServer,
            Self::Server => SegmentProtocol::AckServerToClient,
        }
    }
}

struct SessionState {
    streams: HashMap<u32, mpsc::Sender<Bytes>>,
    pending_opens: HashMap<u32, oneshot::Sender<Result<()>>>,
}

/// A multiplexed Mieru session over an encrypted transport.
pub struct MieruSession {
    role: SessionRole,
    next_stream_id: AtomicU32,
    tx_seq: AtomicU32,
    writer_tx: mpsc::Sender<Segment>,
    state: Arc<Mutex<SessionState>>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<(Target, MieruStream)>>,
    closed: Arc<AtomicBool>,
}

impl MieruSession {
    fn spawn<IO>(role: SessionRole, io: IO, cipher: SegmentCipher) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(io);
        let (writer_tx, mut writer_rx) = mpsc::channel::<Segment>(WRITER_CHANNEL_CAP);
        let (accept_tx, accept_rx) = mpsc::channel::<(Target, MieruStream)>(ACCEPT_CHANNEL_CAP);
        let state = Arc::new(Mutex::new(SessionState {
            streams: HashMap::new(),
            pending_opens: HashMap::new(),
        }));
        let closed = Arc::new(AtomicBool::new(false));

        // Writer task
        let write_cipher = cipher.clone();
        let write_closed = Arc::clone(&closed);
        tokio::spawn(async move {
            let mut rng = FastPrng::from_system_random();
            while let Some(first_seg) = writer_rx.recv().await {
                let mut seg = first_seg;
                let mut write_failed = false;
                loop {
                    let pad = rng.padding_len(64);
                    if write_cipher
                        .write_segment_with_rng(&mut writer, &seg, pad, &mut rng)
                        .await
                        .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                    match writer_rx.try_recv() {
                        Ok(next_seg) => seg = next_seg,
                        Err(_) => break,
                    }
                }
                if write_failed || writer.flush().await.is_err() {
                    break;
                }
            }
            write_closed.store(true, Ordering::Release);
            let _ = writer.shutdown().await;
        });

        // Reader task
        // Holds a WeakSender so dropping MieruSession (and all MieruStreams)
        // closes writer_rx, allowing the writer task to shut down cleanly.
        let read_state = Arc::clone(&state);
        let read_writer_tx = writer_tx.downgrade();
        let read_closed = Arc::clone(&closed);
        tokio::spawn(async move {
            loop {
                let seg = match cipher.read_segment(&mut reader).await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let sid = seg.metadata.session_id;
                match seg.metadata.protocol {
                    SegmentProtocol::OpenSessionRequest => {
                        if role != SessionRole::Server {
                            continue;
                        }
                        let Some(strong_tx) = read_writer_tx.upgrade() else {
                            break;
                        };
                        let Ok(target) = decode_target(&seg.payload) else {
                            let resp = Segment::new(
                                SegmentProtocol::CloseSessionRequest,
                                sid,
                                0,
                                Bytes::new(),
                            );
                            let _ = strong_tx.send(resp).await;
                            continue;
                        };
                        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAP);
                        {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.streams.insert(sid, stream_tx);
                        }
                        let resp = Segment::new(
                            SegmentProtocol::OpenSessionResponse,
                            sid,
                            0,
                            Bytes::new(),
                        );
                        if strong_tx.send(resp).await.is_err() {
                            break;
                        }
                        let stream = MieruStream::new(
                            sid,
                            role,
                            stream_rx,
                            strong_tx,
                            Arc::clone(&read_state),
                        );
                        if accept_tx.send((target, stream)).await.is_err() {
                            break;
                        }
                    }
                    SegmentProtocol::OpenSessionResponse => {
                        let tx = {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.pending_opens.remove(&sid)
                        };
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(()));
                        }
                    }
                    SegmentProtocol::DataClientToServer | SegmentProtocol::DataServerToClient => {
                        let tx = {
                            let st = read_state.lock().expect("session state poisoned");
                            st.streams.get(&sid).cloned()
                        };
                        if let Some(tx) = tx {
                            if !seg.payload.is_empty() && tx.send(seg.payload).await.is_err() {
                                let mut st = read_state.lock().expect("session state poisoned");
                                st.streams.remove(&sid);
                            }
                        }
                        // Send lightweight ACK back.
                        if let Some(strong_tx) = read_writer_tx.upgrade() {
                            let mut ack = Segment::new(role.ack_protocol(), sid, 0, Bytes::new());
                            ack.metadata.unack_seq = seg.metadata.seq.wrapping_add(1);
                            let _ = strong_tx.try_send(ack);
                        }
                    }
                    SegmentProtocol::CloseSessionRequest => {
                        {
                            let mut st = read_state.lock().expect("session state poisoned");
                            st.streams.remove(&sid);
                            if let Some(tx) = st.pending_opens.remove(&sid) {
                                let _ = tx.send(Err(anyhow::anyhow!("remote closed session")));
                            }
                        }
                        if let Some(strong_tx) = read_writer_tx.upgrade() {
                            let resp = Segment::new(
                                SegmentProtocol::CloseSessionResponse,
                                sid,
                                0,
                                Bytes::new(),
                            );
                            let _ = strong_tx.try_send(resp);
                        }
                    }
                    SegmentProtocol::CloseSessionResponse => {
                        // Acknowledgment of our write-side half-close; keep the
                        // read side open until the peer sends CloseSessionRequest.
                    }
                    SegmentProtocol::AckClientToServer | SegmentProtocol::AckServerToClient => {
                        // Heartbeat / flow-control ACK; no-op for stream delivery.
                    }
                }
            }
            read_closed.store(true, Ordering::Release);
            let mut st = read_state.lock().expect("session state poisoned");
            st.streams.clear();
            for (_, tx) in st.pending_opens.drain() {
                let _ = tx.send(Err(anyhow::anyhow!("Mieru session closed")));
            }
        });

        Self {
            role,
            next_stream_id: AtomicU32::new(1),
            tx_seq: AtomicU32::new(1),
            writer_tx,
            state,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            closed,
        }
    }

    /// Returns whether the underlying session has closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Opens a new multiplexed client stream to `target`.
    pub async fn open_stream(&self, target: &Target) -> Result<MieruStream> {
        ensure!(
            self.role == SessionRole::Client,
            "open_stream is only valid on client MieruSession"
        );
        ensure!(!self.is_closed(), "Mieru session is closed");

        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let encoded_target = encode_target(target)?;

        let (stream_tx, stream_rx) = mpsc::channel(STREAM_CHANNEL_CAP);
        let (open_tx, open_rx) = oneshot::channel();
        {
            let mut st = self.state.lock().expect("session state poisoned");
            st.streams.insert(sid, stream_tx);
            st.pending_opens.insert(sid, open_tx);
        }

        let req = Segment::new(
            SegmentProtocol::OpenSessionRequest,
            sid,
            seq,
            encoded_target,
        );
        if self.writer_tx.send(req).await.is_err() {
            let mut st = self.state.lock().expect("session state poisoned");
            st.streams.remove(&sid);
            st.pending_opens.remove(&sid);
            bail!("Mieru session writer closed");
        }

        open_rx
            .await
            .map_err(|_| anyhow::anyhow!("Mieru open_stream cancelled"))??;

        Ok(MieruStream::new(
            sid,
            self.role,
            stream_rx,
            self.writer_tx.clone(),
            Arc::clone(&self.state),
        ))
    }

    /// Accepts the next inbound multiplexed stream and its requested `Target`.
    pub async fn accept_stream(&self) -> Option<(Target, MieruStream)> {
        self.accept_rx.lock().await.recv().await
    }
}

/// A single multiplexed bidirectional stream inside a `MieruSession`.
pub struct MieruStream {
    session_id: u32,
    role: SessionRole,
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    writer_tx: mpsc::Sender<Segment>,
    state: Arc<Mutex<SessionState>>,
    tx_seq: u32,
    shutdown_sent: bool,
}

impl MieruStream {
    fn new(
        session_id: u32,
        role: SessionRole,
        rx: mpsc::Receiver<Bytes>,
        writer_tx: mpsc::Sender<Segment>,
        state: Arc<Mutex<SessionState>>,
    ) -> Self {
        Self {
            session_id,
            role,
            rx,
            read_buf: Bytes::new(),
            writer_tx,
            state,
            tx_seq: 1,
            shutdown_sent: false,
        }
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }
}

impl Drop for MieruStream {
    fn drop(&mut self) {
        if !self.shutdown_sent {
            let close = Segment::new(
                SegmentProtocol::CloseSessionRequest,
                self.session_id,
                self.tx_seq,
                Bytes::new(),
            );
            let _ = self.writer_tx.try_send(close);
        }
        if let Ok(mut st) = self.state.lock() {
            st.streams.remove(&self.session_id);
        }
    }
}

impl AsyncRead for MieruStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if self.read_buf.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(chunk)) => {
                    self.read_buf = chunk;
                }
            }
        }

        let to_copy = self.read_buf.len().min(buf.remaining());
        buf.put_slice(&self.read_buf.split_to(to_copy));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MieruStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_SEGMENT_PAYLOAD);
        let payload = Bytes::copy_from_slice(&buf[..chunk_len]);
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let seg = Segment::new(self.role.data_protocol(), self.session_id, seq, payload);

        match self.writer_tx.try_send(seg) {
            Ok(()) => Poll::Ready(Ok(chunk_len)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Backpressure: wake immediately to retry once writer drains.
                _cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let close = Segment::new(
                SegmentProtocol::CloseSessionRequest,
                self.session_id,
                self.tx_seq,
                Bytes::new(),
            );
            let _ = self.writer_tx.try_send(close);
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Inbound & Outbound entrypoints
// ---------------------------------------------------------------------------

/// Mieru inbound acceptor.
#[derive(Clone)]
pub struct MieruInbound {
    config: MieruInboundConfig,
    replay_guard: Arc<ReplayGuard>,
}

impl MieruInbound {
    pub fn new(config: MieruInboundConfig) -> Self {
        let replay_guard = Arc::new(ReplayGuard::new(config.replay_window_secs));
        Self {
            config,
            replay_guard,
        }
    }

    pub fn config(&self) -> &MieruInboundConfig {
        &self.config
    }

    /// Authenticates an incoming Mieru connection and upgrades it into a
    /// multiplexed `MieruSession`.
    ///
    /// Active-probing resistance: on any authentication, replay, or decryption
    /// failure, returns an error without writing any protocol response.
    pub async fn accept<IO>(&self, io: IO) -> Result<(MieruUser, MieruSession)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.accept_with_timeout(io, HANDSHAKE_TIMEOUT).await
    }

    /// Authenticates an incoming Mieru connection with an explicit handshake timeout.
    pub async fn accept_with_timeout<IO>(
        &self,
        mut io: IO,
        handshake_timeout: Duration,
    ) -> Result<(MieruUser, MieruSession)>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (user, cipher) = tokio::time::timeout(handshake_timeout, async {
            let mut salt = [0u8; SALT_LEN];
            io.read_exact(&mut salt)
                .await
                .context("read Mieru session salt")?;

            let now = current_unix_secs();
            self.replay_guard.check_and_insert(salt, now)?;

            let mut wire_meta = [0u8; METADATA_WIRE_LEN];
            io.read_exact(&mut wire_meta)
                .await
                .context("read Mieru initial metadata")?;

            let current_win = time_window(now, DEFAULT_TIME_WINDOW_SECS);
            let candidate_windows = [
                current_win,
                current_win.saturating_sub(1),
                current_win.saturating_add(1),
            ];

            let mut matched: Option<(
                MieruUser,
                SegmentCipher,
                SegmentMetadata,
                [u8; METADATA_PLAIN_LEN],
            )> = None;

            'outer: for user in &self.config.users {
                let cred_hash = user.credential_hash();
                for &win in &candidate_windows {
                    let key = derive_session_key(&cred_hash, &salt, win)?;
                    let cipher = SegmentCipher::new(&key)?;
                    if let Ok((meta, meta_plain)) = cipher.open_metadata(&wire_meta) {
                        matched = Some((user.clone(), cipher, meta, meta_plain));
                        break 'outer;
                    }
                }
            }

            let (user, cipher, meta, meta_plain) =
                matched.ok_or_else(|| anyhow::anyhow!("Mieru authentication failed"))?;

            // Consume and authenticate the initial handshake segment body (if any).
            let body_plain_len = meta.payload_len as usize + meta.padding_len as usize;
            if body_plain_len > 0 {
                let mut wire_body = vec![0u8; NONCE_LEN + body_plain_len + TAG_LEN];
                io.read_exact(&mut wire_body)
                    .await
                    .context("read Mieru initial body")?;
                let _ = cipher.open_body(&meta, &meta_plain, &wire_body)?;
            }

            ensure!(
                meta.protocol == SegmentProtocol::AckClientToServer,
                "unexpected initial Mieru handshake segment: {:?}",
                meta.protocol
            );

            Ok::<_, anyhow::Error>((user, cipher))
        })
        .await
        .map_err(|_| anyhow::anyhow!("Mieru handshake timed out"))??;

        let session = MieruSession::spawn(SessionRole::Server, io, cipher);
        Ok((user, session))
    }
}

/// Mieru outbound client.
#[derive(Clone, Debug)]
pub struct MieruOutbound {
    config: MieruOutboundConfig,
}

impl MieruOutbound {
    pub fn new(config: MieruOutboundConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &MieruOutboundConfig {
        &self.config
    }

    /// Performs the Mieru client handshake over an existing transport `io` and
    /// returns a multiplexed `MieruSession`.
    pub async fn connect_over<IO>(&self, mut io: IO) -> Result<MieruSession>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let salt = generate_salt()?;
        let now = current_unix_secs();
        let win = time_window(now, DEFAULT_TIME_WINDOW_SECS);
        let cred_hash = hash_credentials(&self.config.username, &self.config.password);
        let key = derive_session_key(&cred_hash, &salt, win)?;
        let cipher = SegmentCipher::new(&key)?;

        // Write 32-byte salt + initial authenticated handshake segment with random padding.
        io.write_all(&salt)
            .await
            .context("write Mieru session salt")?;
        let hello = Segment::new(SegmentProtocol::AckClientToServer, 0, 0, Bytes::new());
        let pad = FastPrng::from_system_random().padding_len(64);
        cipher.write_segment(&mut io, &hello, pad).await?;
        io.flush().await.context("flush Mieru client handshake")?;

        Ok(MieruSession::spawn(SessionRole::Client, io, cipher))
    }

    /// Connects to the configured Mieru server over TCP and returns a `MieruSession`.
    pub async fn connect_tcp(&self) -> Result<MieruSession> {
        let stream = TcpStream::connect((self.config.server.as_str(), self.config.port))
            .await
            .with_context(|| {
                format!(
                    "connect Mieru TCP server {}:{}",
                    self.config.server, self.config.port
                )
            })?;
        self.connect_over(stream).await
    }

    /// Convenience helper: connects over `io` and immediately opens a stream to `target`.
    pub async fn dial<IO>(&self, io: IO, target: &Target) -> Result<MieruStream>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = self.connect_over(io).await?;
        session.open_stream(target).await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_and_time_windows() {
        let h1 = hash_credentials("alice", "secret123");
        let h2 = hash_credentials("bob", "secret123");
        let h3 = hash_credentials("alice", "other");
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);

        let salt = [0x42u8; SALT_LEN];
        let k_win1 = derive_session_key(&h1, &salt, time_window(120, 60)).unwrap();
        let k_win1_same = derive_session_key(&h1, &salt, time_window(179, 60)).unwrap();
        let k_win2 = derive_session_key(&h1, &salt, time_window(180, 60)).unwrap();
        assert_eq!(k_win1, k_win1_same);
        assert_ne!(k_win1, k_win2);

        let salt2 = [0x43u8; SALT_LEN];
        let k_salt2 = derive_session_key(&h1, &salt2, time_window(120, 60)).unwrap();
        assert_ne!(k_win1, k_salt2);
    }

    #[test]
    fn aead_segment_seal_open_with_padding() {
        let key = [0x11u8; 32];
        let cipher = SegmentCipher::new(&key).unwrap();

        let protocols = [
            SegmentProtocol::OpenSessionRequest,
            SegmentProtocol::OpenSessionResponse,
            SegmentProtocol::CloseSessionRequest,
            SegmentProtocol::CloseSessionResponse,
            SegmentProtocol::DataClientToServer,
            SegmentProtocol::DataServerToClient,
            SegmentProtocol::AckClientToServer,
            SegmentProtocol::AckServerToClient,
        ];

        for (i, &proto) in protocols.iter().enumerate() {
            let payload = Bytes::from(format!("payload-{i}"));
            let seg = Segment::new(proto, i as u32 + 1, i as u32 * 10, payload.clone());
            let pad_len = (i as u16) * 17 + 5;
            let wire = cipher.seal_segment(&seg, pad_len).unwrap();
            let decoded = cipher.open_segment(&wire).unwrap();
            assert_eq!(decoded.metadata.protocol, proto);
            assert_eq!(decoded.metadata.session_id, i as u32 + 1);
            assert_eq!(decoded.metadata.seq, i as u32 * 10);
            assert_eq!(decoded.metadata.padding_len, pad_len);
            assert_eq!(decoded.payload, payload);
        }
    }

    #[tokio::test]
    async fn metadata_and_data_framing_roundtrip() {
        let targets = [
            Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                port: 443,
            },
            Target {
                host: Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                port: 8443,
            },
            Target {
                host: Host::Name("example.com".to_owned()),
                port: 80,
            },
        ];
        for t in &targets {
            let enc = encode_target(t).unwrap();
            let dec = decode_target(&enc).unwrap();
            assert_eq!(&dec, t);
        }

        let key = [0x22u8; 32];
        let cipher = SegmentCipher::new(&key).unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        let seg = Segment::new(
            SegmentProtocol::DataClientToServer,
            7,
            99,
            Bytes::from_static(b"hello mieru wire"),
        );
        cipher.write_segment(&mut a, &seg, 33).await.unwrap();
        a.flush().await.unwrap();
        let got = cipher.read_segment(&mut b).await.unwrap();
        assert_eq!(got.metadata.protocol, SegmentProtocol::DataClientToServer);
        assert_eq!(got.metadata.session_id, 7);
        assert_eq!(got.metadata.seq, 99);
        assert_eq!(got.payload, Bytes::from_static(b"hello mieru wire"));
    }

    #[test]
    fn replay_and_bad_tag_rejection() {
        let guard = ReplayGuard::new(60);
        let salt = [0xAAu8; SALT_LEN];
        assert!(guard.check_and_insert(salt, 1000).is_ok());
        assert!(guard.check_and_insert(salt, 1030).is_err());
        // After replay window expires, salt is pruned and accepted again.
        assert!(guard.check_and_insert(salt, 1061).is_ok());

        let cipher = SegmentCipher::new(&[0x33u8; 32]).unwrap();
        let wrong_cipher = SegmentCipher::new(&[0x44u8; 32]).unwrap();
        let seg = Segment::new(
            SegmentProtocol::DataServerToClient,
            3,
            1,
            Bytes::from_static(b"secret data"),
        );
        let mut wire = cipher.seal_segment(&seg, 16).unwrap();

        // Wrong key must fail.
        assert!(wrong_cipher.open_segment(&wire).is_err());

        // Flipping a bit in metadata ciphertext must fail.
        wire[NONCE_LEN + 2] ^= 0x01;
        assert!(cipher.open_segment(&wire).is_err());
        wire[NONCE_LEN + 2] ^= 0x01;

        // Flipping a bit in payload ciphertext must fail.
        let last = wire.len() - 1;
        wire[last] ^= 0x80;
        assert!(cipher.open_segment(&wire).is_err());
    }

    #[tokio::test]
    async fn multiplexed_stream_roundtrip_over_duplex() {
        let user = MieruUser {
            name: "alice".to_owned(),
            password: "s3cr3t-password".to_owned(),
        };
        let inbound = MieruInbound::new(MieruInboundConfig {
            listen: None,
            port: 0,
            users: vec![user.clone()],
            transport: MieruTransport::Tcp,
            mtu: DEFAULT_MTU,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
        });
        let outbound = MieruOutbound::new(MieruOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: 8443,
            username: user.name.clone(),
            password: user.password.clone(),
            transport: MieruTransport::Tcp,
            multiplexing: MieruMultiplexingLevel::Middle,
            mtu: DEFAULT_MTU,
        });

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let (authed_user, session) = inbound.accept(server_io).await.unwrap();
            assert_eq!(authed_user.name, "alice");

            // Accept two multiplexed streams and echo their payloads with a prefix.
            for _ in 0..2 {
                let (target, mut stream) = session.accept_stream().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap();
                    let mut reply = format!("echo({}):", target.authority()).into_bytes();
                    reply.extend_from_slice(&buf[..n]);
                    stream.write_all(&reply).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        });

        let client_session = outbound.connect_over(client_io).await.unwrap();

        let t1 = Target {
            host: Host::Name("one.example".to_owned()),
            port: 443,
        };
        let t2 = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            port: 8080,
        };

        let mut s1 = client_session.open_stream(&t1).await.unwrap();
        let mut s2 = client_session.open_stream(&t2).await.unwrap();

        s1.write_all(b"ping-1").await.unwrap();
        s2.write_all(b"ping-2").await.unwrap();

        let mut r1 = vec![0u8; 128];
        let n1 = s1.read(&mut r1).await.unwrap();
        assert_eq!(&r1[..n1], b"echo(one.example:443):ping-1");

        let mut r2 = vec![0u8; 128];
        let n2 = s2.read(&mut r2).await.unwrap();
        assert_eq!(&r2[..n2], b"echo(10.0.0.1:8080):ping-2");

        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn mieru_accept_times_out_on_silent_client() {
        let (_client_io, server_io) = tokio::io::duplex(16 * 1024);
        let inbound = MieruInbound::new(MieruInboundConfig {
            users: vec![MieruUser {
                name: "alice".to_owned(),
                password: "secret-password".to_owned(),
            }],
            ..Default::default()
        });

        let err = inbound
            .accept_with_timeout(server_io, Duration::from_millis(40))
            .await
            .err()
            .expect("silent client must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }
}
