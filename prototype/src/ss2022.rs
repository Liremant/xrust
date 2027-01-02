//! Shadowsocks 2022 (SIP022) with AES-GCM and ChaCha20-Poly1305, as Xray's
//! `shadowsocks_2022` speaks it: BLAKE3 subkeys, identity headers for many
//! users (AES), TCP and UDP (AES-GCM / XChaCha20-Poly1305).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead;
use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::Target;
use crate::shadowsocks::{append_sealed, nonce as aead_nonce, open};

pub const ACCOUNT_TYPE: &str = "xray.proxy.shadowsocks_2022.Account";
pub const TAG: usize = 16;
const BLOCK: usize = 16;
const CHACHA_UDP_NONCE: usize = 24;
const MAX_PADDING: usize = 900;
/// type, timestamp, length.
pub const FIXED_REQUEST: usize = 1 + 8 + 2;
const CLIENT: u8 = 0;
const SERVER: u8 = 1;
const CLOCK_SKEW: u64 = 30;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Method {
    Aes128,
    Aes256,
    ChaCha20Poly1305,
}

impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305)
    }

    pub fn key_length(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// A pre-shared key written in base64 (or, as Xray allows, as itself).
    pub fn key(self, text: &str) -> Result<Vec<u8>> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(text)
            .unwrap_or_else(|_| text.as_bytes().to_vec());
        ensure!(
            key.len() == self.key_length(),
            "Shadowsocks 2022 key of the wrong length"
        );
        Ok(key)
    }

    fn derive(self, context: &str, key: &[u8], salt: &[u8]) -> ([u8; 32], usize) {
        let total = key.len() + salt.len();
        let derived = if total <= 64 {
            let mut material = [0u8; 64];
            material[..key.len()].copy_from_slice(key);
            material[key.len()..total].copy_from_slice(salt);
            blake3::derive_key(context, &material[..total])
        } else {
            let mut hasher = blake3::Hasher::new_derive_key(context);
            hasher.update(key);
            hasher.update(salt);
            *hasher.finalize().as_bytes()
        };
        let len = self.key_length();
        let mut out = [0u8; 32];
        out[..len].copy_from_slice(&derived[..len]);
        (out, len)
    }

    /// The AEAD of a stream or UDP session keyed from `key` and `salt`.
    pub fn session(self, key: &[u8], salt: &[u8]) -> aead::LessSafeKey {
        let (subkey, len) = self.derive("shadowsocks 2022 session subkey", key, salt);
        let algorithm = match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm, &subkey[..len])
                .expect("subkey of the algorithm's length"),
        )
    }

    fn aes_bits(self, key: &[u8]) -> Result<std::os::raw::c_uint> {
        match self {
            Self::Aes128 => {
                ensure!(key.len() == 16, "invalid AES key");
                Ok(128)
            }
            Self::Aes256 => {
                ensure!(key.len() == 32, "invalid AES key");
                Ok(256)
            }
            Self::ChaCha20Poly1305 => {
                bail!("2022-blake3-chacha20-poly1305 does not use AES block headers")
            }
        }
    }

    fn encrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        let bits = self.aes_bits(key)?;
        let mut schedule = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `schedule` is valid writable memory.
        let rc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), bits, schedule.as_mut_ptr()) };
        ensure!(rc == 0, "AES encryption failed");
        let input = *block;
        // SAFETY: `schedule` was initialized by `AES_set_encrypt_key`; `input` and `block` are 16-byte arrays.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), schedule.as_ptr()) };
        Ok(())
    }

    fn decrypt_block(self, key: &[u8], block: &mut [u8; BLOCK]) -> Result<()> {
        let bits = self.aes_bits(key)?;
        let mut schedule = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `schedule` is valid writable memory.
        let rc =
            unsafe { aws_lc_sys::AES_set_decrypt_key(key.as_ptr(), bits, schedule.as_mut_ptr()) };
        ensure!(rc == 0, "AES decryption failed");
        let input = *block;
        // SAFETY: `schedule` was initialized by `AES_set_decrypt_key`; `input` and `block` are 16-byte arrays.
        unsafe { aws_lc_sys::AES_decrypt(input.as_ptr(), block.as_mut_ptr(), schedule.as_ptr()) };
        Ok(())
    }

    /// The user a request's identity header names, for a server keyed `server`.
    pub fn identify(self, server: &[u8], salt: &[u8], header: [u8; BLOCK]) -> Result<[u8; BLOCK]> {
        let (subkey, len) = self.derive("shadowsocks 2022 identity subkey", server, salt);
        let mut hash = header;
        self.decrypt_block(&subkey[..len], &mut hash)?;
        Ok(hash)
    }
}

/// Pre-expanded AES-128 / AES-256 ECB encrypt and decrypt key schedules.
#[derive(Clone)]
pub struct AesEcbKey {
    enc: aws_lc_sys::AES_KEY,
    dec: aws_lc_sys::AES_KEY,
}

// SAFETY: `aws_lc_sys::AES_KEY` is plain POD key schedule bytes with no interior
// mutability or thread affinity.
unsafe impl Send for AesEcbKey {}
unsafe impl Sync for AesEcbKey {}

impl AesEcbKey {
    pub fn new(method: Method, key: &[u8]) -> Result<Self> {
        let bits = method.aes_bits(key)?;
        let mut enc = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        let mut dec = std::mem::MaybeUninit::<aws_lc_sys::AES_KEY>::zeroed();
        // SAFETY: `key.len()` matches `bits` (16 for 128, 32 for 256) and `enc`/`dec` are valid writable memory.
        let rc_enc =
            unsafe { aws_lc_sys::AES_set_encrypt_key(key.as_ptr(), bits, enc.as_mut_ptr()) };
        ensure!(rc_enc == 0, "AES encryption key setup failed");
        let rc_dec =
            unsafe { aws_lc_sys::AES_set_decrypt_key(key.as_ptr(), bits, dec.as_mut_ptr()) };
        ensure!(rc_dec == 0, "AES decryption key setup failed");
        // SAFETY: both `AES_set_*_key` returned 0, fully initializing both schedules.
        Ok(Self {
            enc: unsafe { enc.assume_init() },
            dec: unsafe { dec.assume_init() },
        })
    }

    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK]) {
        let input = *block;
        // SAFETY: `input` and `block` are 16-byte arrays and `self.enc` is initialized.
        unsafe { aws_lc_sys::AES_encrypt(input.as_ptr(), block.as_mut_ptr(), &self.enc) }
    }

    #[inline]
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK]) {
        let input = *block;
        // SAFETY: `input` and `block` are 16-byte arrays and `self.dec` is initialized.
        unsafe { aws_lc_sys::AES_decrypt(input.as_ptr(), block.as_mut_ptr(), &self.dec) }
    }
}

/// How an identity header refers to a user's key.
pub fn key_hash(key: &[u8]) -> [u8; BLOCK] {
    let mut hash = [0; BLOCK];
    hash.copy_from_slice(&blake3::hash(key).as_bytes()[..BLOCK]);
    hash
}

fn random(bytes: &mut [u8]) -> Result<()> {
    crate::shadowsocks::fill_random(bytes)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn fresh(timestamp: &[u8]) -> Result<()> {
    let sent = u64::from_be_bytes(timestamp.try_into()?);
    ensure!(
        now().abs_diff(sent) <= CLOCK_SKEW,
        "Shadowsocks 2022 timestamp out of range"
    );
    Ok(())
}

fn padding_length(limit: usize) -> usize {
    let mut bytes = [0; 2];
    let _ = random(&mut bytes);
    usize::from(u16::from_le_bytes(bytes)) % limit + 1
}

/// Parses a SOCKS5 address from an in-memory slice, returning `(Target, remaining_slice)`.
fn parse_socks_target(rest: &[u8]) -> Result<(Target, &[u8])> {
    let (&atyp, tail) = rest.split_first().context("short SOCKS address")?;
    match atyp {
        1 => {
            ensure!(tail.len() >= 6, "short SOCKS IPv4 address");
            let ip = std::net::IpAddr::from([tail[0], tail[1], tail[2], tail[3]]);
            let port = u16::from_be_bytes([tail[4], tail[5]]);
            Ok((
                Target {
                    host: crate::routing::Host::Ip(ip),
                    port,
                },
                &tail[6..],
            ))
        }
        4 => {
            ensure!(tail.len() >= 18, "short SOCKS IPv6 address");
            let ip: [u8; 16] = tail[..16].try_into().unwrap();
            let port = u16::from_be_bytes([tail[16], tail[17]]);
            Ok((
                Target {
                    host: crate::routing::Host::Ip(std::net::IpAddr::from(ip)),
                    port,
                },
                &tail[18..],
            ))
        }
        3 => {
            let (&len, tail) = tail.split_first().context("short SOCKS domain length")?;
            let len = usize::from(len);
            ensure!(tail.len() >= len + 2, "short SOCKS domain address");
            let name = std::str::from_utf8(&tail[..len])?;
            crate::routing::validate_domain(name)?;
            let port = u16::from_be_bytes([tail[len], tail[len + 1]]);
            Ok((
                Target {
                    host: crate::routing::Host::Name(name.to_ascii_lowercase()),
                    port,
                },
                &tail[len + 2..],
            ))
        }
        _ => bail!("invalid SOCKS address"),
    }
}

/// Validates and skips a SOCKS5 address prefix in place without allocating a domain `String`.
pub(crate) fn skip_socks_target(rest: &[u8]) -> Result<&[u8]> {
    let (&atyp, tail) = rest.split_first().context("short SOCKS address")?;
    match atyp {
        1 => {
            ensure!(tail.len() >= 6, "short SOCKS IPv4 address");
            Ok(&tail[6..])
        }
        4 => {
            ensure!(tail.len() >= 18, "short SOCKS IPv6 address");
            Ok(&tail[18..])
        }
        3 => {
            let (&len, tail) = tail.split_first().context("short SOCKS domain length")?;
            let len = usize::from(len);
            ensure!(tail.len() >= len + 2, "short SOCKS domain address");
            let name = std::str::from_utf8(&tail[..len])?;
            crate::routing::validate_domain(name)?;
            Ok(&tail[len + 2..])
        }
        _ => bail!("invalid SOCKS address"),
    }
}

/// Opens and validates a request's fixed header (nonce 0), returning the variable body length.
pub(crate) fn parse_request_fixed(key: &aead::LessSafeKey, fixed: &mut [u8]) -> Result<usize> {
    ensure!(
        open(key, 0, fixed)? == FIXED_REQUEST && fixed[0] == CLIENT,
        "not a Shadowsocks 2022 request"
    );
    fresh(&fixed[1..9])?;
    let length = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    ensure!(length != 0, "empty Shadowsocks 2022 request");
    Ok(length)
}

/// Opens and parses a request's variable header (nonce 1) in place.
pub(crate) fn parse_request_body(
    key: &aead::LessSafeKey,
    body: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let size = open(key, 1, body)?;
    let (target, rest) = parse_socks_target(&body[..size])?;
    ensure!(rest.len() >= 2, "short Shadowsocks 2022 request");
    let padding = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    ensure!(rest.len() >= 2 + padding, "short Shadowsocks 2022 padding");
    let payload = &rest[2 + padding..];
    ensure!(
        padding != 0 || !payload.is_empty(),
        "Shadowsocks 2022 request with neither padding nor payload"
    );
    Ok((target, payload.to_vec()))
}

/// What follows a request's fixed header: where to, and the first payload.
pub async fn request_body(
    reader: &mut (impl AsyncRead + Unpin),
    key: &aead::LessSafeKey,
    fixed: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let length = parse_request_fixed(key, fixed)?;
    let mut body = vec![0; length + TAG];
    reader.read_exact(&mut body).await?;
    parse_request_body(key, &mut body)
}

/// Length-prefixed chunks from `sequence` on, until the stream ends cleanly.
pub async fn decrypt_chunks(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    key: aead::LessSafeKey,
    sequence: u64,
) -> Result<()> {
    let mut reader = crate::shadowsocks::SsChunkReader::modern_at(reader, key, sequence);
    crate::half_close::copy_with_capacity(&mut reader, &mut writer, crate::shadowsocks::BATCH)
        .await?;
    writer.shutdown().await?;
    Ok(())
}

/// Appends a Shadowsocks 2022 response header and first payload chunk, returning
/// the session key starting at nonce 2.
pub fn encode_response_header(
    method: Method,
    user: &[u8],
    request_salt: &[u8],
    first: &[u8],
    wire: &mut Vec<u8>,
) -> Result<aead::LessSafeKey> {
    let mut salt = vec![0; method.key_length()];
    random(&mut salt)?;
    let key = method.session(user, &salt);
    let mut fixed = vec![SERVER];
    fixed.extend_from_slice(&now().to_be_bytes());
    fixed.extend_from_slice(request_salt);
    fixed.extend_from_slice(&u16::try_from(first.len())?.to_be_bytes());
    wire.extend_from_slice(&salt);
    append_sealed(&key, 0, &fixed, wire)?;
    append_sealed(&key, 1, first, wire)?;
    Ok(key)
}

/// A client's keys: the servers' identity keys, if any, then its own.
#[derive(Clone)]
pub struct Keys {
    pub method: Method,
    chain: Vec<Vec<u8>>,
    /// Pre-expanded AES-ECB schedules for each key in `chain` (empty for ChaCha20).
    chain_ecb: Arc<[AesEcbKey]>,
    /// Precomputed `key_hash` for each key in `chain`.
    chain_hashes: Arc<[[u8; BLOCK]]>,
    /// Cached derived AEAD keys per client UDP session ID (AES methods only).
    udp_session_cache: Arc<Mutex<Vec<(u64, Arc<aead::LessSafeKey>)>>>,
    /// Cached derived AEAD keys per server UDP session ID on RX (AES methods only).
    rx_session_cache: Arc<Mutex<Vec<(u64, Arc<aead::LessSafeKey>)>>>,
}

impl Keys {
    /// "serverKey:userKey" for a user of a many-user server, or one key.
    pub fn parse(method: Method, password: &str) -> Result<Self> {
        let chain = password
            .split(':')
            .map(|key| method.key(key))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !method.is_chacha() || chain.len() == 1,
            "2022-blake3-chacha20-poly1305 does not support multiple keys"
        );
        let chain_ecb: Arc<[AesEcbKey]> = if method.is_chacha() {
            Arc::from(Vec::new())
        } else {
            chain
                .iter()
                .map(|key| AesEcbKey::new(method, key))
                .collect::<Result<Vec<_>>>()?
                .into()
        };
        let chain_hashes: Arc<[[u8; BLOCK]]> = chain
            .iter()
            .map(|key| key_hash(key))
            .collect::<Vec<_>>()
            .into();
        Ok(Self {
            method,
            chain,
            chain_ecb,
            chain_hashes,
            udp_session_cache: Arc::new(Mutex::new(Vec::new())),
            rx_session_cache: Arc::new(Mutex::new(Vec::new())),
        })
    }

    const MAX_CACHED_SESSIONS: usize = 64;

    fn udp_session_key(&self, session: u64, salt: &[u8]) -> Arc<aead::LessSafeKey> {
        {
            let mut cache = self
                .udp_session_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(pos) = cache.iter().rposition(|(id, _)| *id == session) {
                if pos + 1 < cache.len() {
                    cache[pos..].rotate_left(1);
                }
                return Arc::clone(&cache.last().unwrap().1);
            }
        }
        // Derive outside the mutex so cache misses do not stall other flows.
        let derived = Arc::new(self.method.session(self.user(), salt));
        let mut cache = self
            .udp_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = cache.iter().rposition(|(id, _)| *id == session) {
            if pos + 1 < cache.len() {
                cache[pos..].rotate_left(1);
            }
            return Arc::clone(&cache.last().unwrap().1);
        }
        if cache.len() >= Self::MAX_CACHED_SESSIONS {
            cache.remove(0);
        }
        cache.push((session, Arc::clone(&derived)));
        derived
    }

    fn cached_rx_session_key(&self, server_session: u64) -> Option<Arc<aead::LessSafeKey>> {
        let mut cache = self
            .rx_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let pos = cache.iter().rposition(|(id, _)| *id == server_session)?;
        if pos + 1 < cache.len() {
            cache[pos..].rotate_left(1);
        }
        Some(Arc::clone(&cache.last().unwrap().1))
    }

    fn cache_rx_session_key(&self, server_session: u64, key: aead::LessSafeKey) {
        let mut cache = self
            .rx_session_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = cache.iter().rposition(|(id, _)| *id == server_session) {
            if pos + 1 < cache.len() {
                cache[pos..].rotate_left(1);
            }
            return;
        }
        if cache.len() >= Self::MAX_CACHED_SESSIONS {
            cache.remove(0);
        }
        cache.push((server_session, Arc::new(key)));
    }

    fn user(&self) -> &[u8] {
        self.chain.last().expect("split yields at least one part")
    }

    /// Writes the salt, identity headers and header chunks that open a connection
    /// directly into `wire`, carrying `payload`; the stream continues at nonce 2.
    pub(crate) fn request_into(
        &self,
        target: &Target,
        payload: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<(Vec<u8>, aead::LessSafeKey)> {
        let method = self.method;
        let salt_len = method.key_length();
        let mut salt = [0u8; 32];
        random(&mut salt[..salt_len])?;
        let mut target_buf = Vec::with_capacity(32);
        put_socks_target(&mut target_buf, target)?;
        let padding = if payload.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        let body_len = target_buf.len() + 2 + padding + payload.len();
        let body_len_u16 = u16::try_from(body_len)?;
        wire.clear();
        wire.reserve(
            salt_len
                + self.chain.len().saturating_sub(1) * BLOCK
                + FIXED_REQUEST
                + TAG
                + body_len
                + TAG,
        );
        wire.extend_from_slice(&salt[..salt_len]);
        for (i, pair) in self.chain.windows(2).enumerate() {
            let (subkey, len) = method.derive(
                "shadowsocks 2022 identity subkey",
                &pair[0],
                &salt[..salt_len],
            );
            let mut header = self.chain_hashes[i + 1];
            method.encrypt_block(&subkey[..len], &mut header)?;
            wire.extend_from_slice(&header);
        }
        let key = method.session(self.user(), &salt[..salt_len]);
        let mut fixed = [0u8; FIXED_REQUEST];
        fixed[0] = CLIENT;
        fixed[1..9].copy_from_slice(&now().to_be_bytes());
        fixed[9..11].copy_from_slice(&body_len_u16.to_be_bytes());
        append_sealed(&key, 0, &fixed, wire)?;
        let body_start = wire.len();
        wire.extend_from_slice(&target_buf);
        wire.extend_from_slice(&(padding as u16).to_be_bytes());
        wire.resize(wire.len() + padding, 0);
        wire.extend_from_slice(payload);
        let tag = key
            .seal_in_place_separate_tag(aead_nonce(1), aead::Aad::empty(), &mut wire[body_start..])
            .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed"))?;
        wire.extend_from_slice(tag.as_ref());
        Ok((salt[..salt_len].to_vec(), key))
    }

    /// The salt, identity headers and header chunks that open a connection,
    /// carrying `payload`; the stream continues at nonce 2 under the key.
    pub fn request(
        &self,
        target: &Target,
        payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, aead::LessSafeKey)> {
        let mut wire = Vec::new();
        let (salt, key) = self.request_into(target, payload, &mut wire)?;
        Ok((salt, wire, key))
    }

    /// Validates a server response's salt + fixed header (nonce 0) in place,
    /// returning `(session_key, first_chunk_len)`.
    pub(crate) fn open_response_header(
        &self,
        request_salt: &[u8],
        header: &mut [u8],
    ) -> Result<(aead::LessSafeKey, usize)> {
        let length = self.method.key_length();
        ensure!(
            header.len() == length + 1 + 8 + length + 2 + TAG,
            "short Shadowsocks 2022 response header"
        );
        let (resp_salt, fixed) = header.split_at_mut(length);
        let key = self.method.session(self.user(), resp_salt);
        let size = open(&key, 0, fixed)?;
        ensure!(
            size == 1 + 8 + length + 2 && fixed[0] == SERVER,
            "not a Shadowsocks 2022 response"
        );
        fresh(&fixed[1..9])?;
        ensure!(
            fixed[9..9 + length] == request_salt[..],
            "Shadowsocks 2022 response to another request"
        );
        let first = usize::from(u16::from_be_bytes([fixed[9 + length], fixed[10 + length]]));
        Ok((key, first))
    }

    /// Runs a connection's two directions after `request` has been prepared.
    pub async fn relay(
        &self,
        server: impl AsyncRead + Unpin,
        send: impl AsyncWrite + Unpin,
        mut from_app: impl AsyncRead + Unpin,
        mut to_app: impl AsyncWrite + Unpin,
        request: (Vec<u8>, Vec<u8>, aead::LessSafeKey),
    ) -> Result<()> {
        let (salt, wire, key) = request;
        let uplink = async {
            let mut writer =
                crate::shadowsocks::SsChunkWriter::modern_client_started(send, key, 2, wire);
            writer.flush().await?;
            crate::half_close::copy_with_capacity(
                &mut from_app,
                &mut writer,
                crate::shadowsocks::BATCH,
            )
            .await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let downlink = async {
            let mut reader =
                crate::shadowsocks::SsChunkReader::modern_client(server, self.clone(), salt);
            crate::half_close::copy_with_capacity(
                &mut reader,
                &mut to_app,
                crate::shadowsocks::BATCH,
            )
            .await?;
            to_app.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(uplink, downlink)?;
        Ok(())
    }

    /// Builds and seals a client UDP packet of session `session`, number `packet`
    /// directly into `wire`, reusing its allocation.
    pub(crate) fn seal_datagram_into(
        &self,
        session: u64,
        packet: u64,
        target: &Target,
        data: &[u8],
        wire: &mut Vec<u8>,
    ) -> Result<()> {
        let method = self.method;
        // As Xray, DNS queries are padded so their size says less.
        let padding = if target.port == 53 && data.len() < MAX_PADDING {
            padding_length(MAX_PADDING)
        } else {
            0
        };
        wire.clear();
        if method.is_chacha() {
            let mut nonce = [0u8; CHACHA_UDP_NONCE];
            random(&mut nonce)?;
            wire.reserve(CHACHA_UDP_NONCE + 16 + 11 + padding + 260 + data.len() + TAG);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&session.to_be_bytes());
            wire.extend_from_slice(&packet.to_be_bytes());
            wire.push(CLIENT);
            wire.extend_from_slice(&now().to_be_bytes());
            wire.extend_from_slice(&(padding as u16).to_be_bytes());
            wire.resize(wire.len() + padding, 0);
            put_socks_target(wire, target)?;
            wire.extend_from_slice(data);
            let (aead_key, ietf_nonce) = xchacha20_subkey_and_nonce(self.user(), &nonce)?;
            let tag = aead_key
                .seal_in_place_separate_tag(
                    ietf_nonce,
                    aead::Aad::empty(),
                    &mut wire[CHACHA_UDP_NONCE..],
                )
                .map_err(|_| {
                    anyhow::anyhow!("Shadowsocks 2022 XChaCha20-Poly1305 encryption failed")
                })?;
            wire.extend_from_slice(tag.as_ref());
            return Ok(());
        }
        let header = udp_header(session, packet);
        let prefix_len = BLOCK * self.chain.len();
        wire.reserve(prefix_len + 11 + padding + 260 + data.len() + TAG);
        let mut sealed = header;
        self.chain_ecb[0].encrypt_block(&mut sealed);
        wire.extend_from_slice(&sealed);
        for (ecb, &hash) in self.chain_ecb.iter().zip(self.chain_hashes.iter().skip(1)) {
            let mut identity = hash;
            for (byte, mask) in identity.iter_mut().zip(header) {
                *byte ^= mask;
            }
            ecb.encrypt_block(&mut identity);
            wire.extend_from_slice(&identity);
        }
        wire.push(CLIENT);
        wire.extend_from_slice(&now().to_be_bytes());
        wire.extend_from_slice(&(padding as u16).to_be_bytes());
        wire.resize(wire.len() + padding, 0);
        put_socks_target(wire, target)?;
        wire.extend_from_slice(data);
        let key = self.udp_session_key(session, &header[..8]);
        let tag = key
            .seal_in_place_separate_tag(
                packet_nonce(&header),
                aead::Aad::empty(),
                &mut wire[prefix_len..],
            )
            .map_err(|_| anyhow::anyhow!("Shadowsocks 2022 encryption failed"))?;
        wire.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// A client UDP packet of session `session`, number `packet`.
    pub fn seal_datagram(
        &self,
        session: u64,
        packet: u64,
        target: &Target,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        self.seal_datagram_into(session, packet, target, data, &mut wire)?;
        Ok(wire)
    }

    /// Decrypts a server UDP packet answering session `session` in place,
    /// returning a slice of the decrypted payload inside `packet`.
    pub(crate) fn open_datagram_in_place<'a>(
        &self,
        session: u64,
        packet: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        if self.method.is_chacha() {
            ensure!(
                packet.len() > CHACHA_UDP_NONCE + TAG,
                "short Shadowsocks 2022 packet"
            );
            let (nonce_bytes, ciphertext) = packet.split_at_mut(CHACHA_UDP_NONCE);
            let nonce: [u8; CHACHA_UDP_NONCE] = (&*nonce_bytes).try_into()?;
            let plain = xchacha20_poly1305_open(self.user(), &nonce, ciphertext)?;
            ensure!(
                plain.len() >= 16 + 19 && plain[16] == SERVER,
                "not a Shadowsocks 2022 response packet"
            );
            let body = &plain[16..];
            fresh(&body[1..9])?;
            ensure!(
                body[9..17] == session.to_be_bytes(),
                "Shadowsocks 2022 packet for another session"
            );
            let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
            let rest = body.get(19 + padding..).context("short padding")?;
            return skip_socks_target(rest);
        }
        ensure!(packet.len() > BLOCK + TAG, "short Shadowsocks 2022 packet");
        let (header, body) = packet.split_at_mut(BLOCK);
        let mut header: [u8; BLOCK] = (&*header).try_into()?;
        self.chain_ecb
            .last()
            .expect("AES method has ECB keys")
            .decrypt_block(&mut header);
        let server_session = u64::from_be_bytes(header[..8].try_into().unwrap());
        let body = if let Some(key) = self.cached_rx_session_key(server_session) {
            open_packet(&key, &header, body)?
        } else {
            let key = self.method.session(self.user(), &header[..8]);
            let opened = open_packet(&key, &header, body)?;
            self.cache_rx_session_key(server_session, key);
            opened
        };
        ensure!(
            body.len() >= 19 && body[0] == SERVER,
            "not a Shadowsocks 2022 response packet"
        );
        fresh(&body[1..9])?;
        ensure!(
            body[9..17] == session.to_be_bytes(),
            "Shadowsocks 2022 packet for another session"
        );
        let padding = usize::from(u16::from_be_bytes([body[17], body[18]]));
        let rest = body.get(19 + padding..).context("short padding")?;
        skip_socks_target(rest)
    }

    /// The payload of a server's UDP packet answering session `session`.
    pub async fn open_datagram(&self, session: u64, packet: &mut [u8]) -> Result<Vec<u8>> {
        Ok(self.open_datagram_in_place(session, packet)?.to_vec())
    }
}

fn udp_header(session: u64, packet: u64) -> [u8; BLOCK] {
    let mut header = [0; BLOCK];
    header[..8].copy_from_slice(&session.to_be_bytes());
    header[8..].copy_from_slice(&packet.to_be_bytes());
    header
}

/// UDP bodies take their nonce from the header, which travels encrypted.
fn packet_nonce(header: &[u8; BLOCK]) -> aead::Nonce {
    let mut nonce = [0; aead::NONCE_LEN];
    nonce.copy_from_slice(&header[4..]);
    aead::Nonce::assume_unique_for_key(nonce)
}

fn open_packet<'a>(
    key: &aead::LessSafeKey,
    header: &[u8; BLOCK],
    body: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    key.open_in_place(packet_nonce(header), aead::Aad::empty(), body)
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks 2022 packet"))
}

/// HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha §2.2).
fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }
    let u = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
    let mut s = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u(&key[0..4]),
        u(&key[4..8]),
        u(&key[8..12]),
        u(&key[12..16]),
        u(&key[16..20]),
        u(&key[20..24]),
        u(&key[24..28]),
        u(&key[28..32]),
        u(&nonce[0..4]),
        u(&nonce[4..8]),
        u(&nonce[8..12]),
        u(&nonce[12..16]),
    ];
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14);
        qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15);
        qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);
        qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for (i, &w) in s[0..4].iter().chain(s[12..16].iter()).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn xchacha20_subkey_and_nonce(
    key: &[u8],
    nonce: &[u8; CHACHA_UDP_NONCE],
) -> Result<(aead::LessSafeKey, aead::Nonce)> {
    let key32: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid XChaCha20-Poly1305 key length"))?;
    let n16: [u8; 16] = nonce[..16].try_into().unwrap();
    let subkey = hchacha20(&key32, &n16);
    let mut ietf_nonce = [0u8; aead::NONCE_LEN];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);
    let aead_key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &subkey)
            .map_err(|_| anyhow::anyhow!("invalid ChaCha20-Poly1305 subkey"))?,
    );
    Ok((aead_key, aead::Nonce::assume_unique_for_key(ietf_nonce)))
}

fn xchacha20_poly1305_open<'a>(
    key: &[u8],
    nonce: &[u8; CHACHA_UDP_NONCE],
    body: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    let (aead_key, ietf_nonce) = xchacha20_subkey_and_nonce(key, nonce)?;
    aead_key
        .open_in_place(ietf_nonce, aead::Aad::empty(), body)
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks 2022 XChaCha20-Poly1305 packet"))
}

/// Decodes a `2022-blake3-chacha20-poly1305` client UDP packet.
pub async fn open_chacha_client_packet(
    psk: &[u8],
    packet: &mut [u8],
) -> Result<(u64, u64, Target, Vec<u8>)> {
    ensure!(
        packet.len() > CHACHA_UDP_NONCE + TAG,
        "short Shadowsocks 2022 packet"
    );
    let (nonce_bytes, ciphertext) = packet.split_at_mut(CHACHA_UDP_NONCE);
    let nonce: [u8; CHACHA_UDP_NONCE] = (&*nonce_bytes).try_into()?;
    let plain = xchacha20_poly1305_open(psk, &nonce, ciphertext)?;
    ensure!(
        plain.len() >= 16 + 11 && plain[16] == CLIENT,
        "not a Shadowsocks 2022 request packet"
    );
    let session = u64::from_be_bytes(plain[..8].try_into()?);
    let number = u64::from_be_bytes(plain[8..16].try_into()?);
    let body = &plain[16..];
    fresh(&body[1..9])?;
    let padding = usize::from(u16::from_be_bytes([body[9], body[10]]));
    let mut rest = body.get(11 + padding..).context("short padding")?;
    let target = read_socks_target(&mut rest).await?;
    Ok((session, number, target, rest.to_vec()))
}

/// A server's first look at a client packet using a pre-expanded AES-ECB key.
pub fn packet_identity_with_ecb(
    ecb: &AesEcbKey,
    packet: &[u8],
    many: bool,
) -> Result<([u8; BLOCK], Option<[u8; BLOCK]>)> {
    let least = if many { 2 * BLOCK } else { BLOCK };
    ensure!(packet.len() > least + TAG, "short Shadowsocks 2022 packet");
    let mut header: [u8; BLOCK] = packet[..BLOCK].try_into()?;
    ecb.decrypt_block(&mut header);
    if !many {
        return Ok((header, None));
    }
    let mut identity: [u8; BLOCK] = packet[BLOCK..2 * BLOCK].try_into()?;
    ecb.decrypt_block(&mut identity);
    for (byte, mask) in identity.iter_mut().zip(header) {
        *byte ^= mask;
    }
    Ok((header, Some(identity)))
}

/// A server's first look at a client packet: its decrypted header and, on a
/// many-user server, the user it names.
pub fn packet_identity(
    method: Method,
    server: &[u8],
    packet: &[u8],
    many: bool,
) -> Result<([u8; BLOCK], Option<[u8; BLOCK]>)> {
    let ecb = AesEcbKey::new(method, server)?;
    packet_identity_with_ecb(&ecb, packet, many)
}

/// A relay server's view of a client's first TCP bytes (`salt | identity
/// header | ...`): the user the identity header names, and the bytes the next
/// hop receives. As Xray's `RelayInbound`, the next hop gets the salt and what
/// follows the identity header, still encrypted for its own key.
pub fn relay_request(method: Method, server: &[u8], head: &[u8]) -> Result<([u8; BLOCK], Vec<u8>)> {
    let salt_length = method.key_length();
    ensure!(
        head.len() >= salt_length + BLOCK,
        "short Shadowsocks 2022 relay request"
    );
    ensure!(
        !method.is_chacha(),
        "Shadowsocks 2022 relay needs an AES method"
    );
    let (salt, rest) = head.split_at(salt_length);
    let identity = method.identify(server, salt, rest[..BLOCK].try_into()?)?;
    let mut forwarded = salt.to_vec();
    forwarded.extend_from_slice(&rest[BLOCK..]);
    Ok((identity, forwarded))
}

/// A relay server's view of a client UDP packet using a pre-expanded AES-ECB key.
pub fn relay_identity_with_ecb(
    ecb: &AesEcbKey,
    packet: &[u8],
) -> Result<([u8; BLOCK], [u8; BLOCK])> {
    let (header, identity) = packet_identity_with_ecb(ecb, packet, true)?;
    Ok((
        header,
        identity.context("relay packet without identity header")?,
    ))
}

/// A relay server's view of a client UDP packet: the session and the user it
/// names. `relay_packet` turns it into the packet for that user's server.
pub fn relay_identity(
    method: Method,
    server: &[u8],
    packet: &[u8],
) -> Result<([u8; BLOCK], [u8; BLOCK])> {
    ensure!(
        !method.is_chacha(),
        "Shadowsocks 2022 relay needs an AES method"
    );
    let (header, identity) = packet_identity(method, server, packet, true)?;
    Ok((
        header,
        identity.context("relay packet without identity header")?,
    ))
}

/// The packet the destination server expects using a pre-expanded AES-ECB key.
pub fn relay_packet_with_ecb(
    ecb: &AesEcbKey,
    header: &[u8; BLOCK],
    packet: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        packet.len() > 2 * BLOCK,
        "short Shadowsocks 2022 relay packet"
    );
    let mut sealed = *header;
    ecb.encrypt_block(&mut sealed);
    let mut forwarded = Vec::with_capacity(packet.len() - BLOCK);
    forwarded.extend_from_slice(&sealed);
    forwarded.extend_from_slice(&packet[2 * BLOCK..]);
    Ok(forwarded)
}

/// The packet the destination server expects: its own encrypted packet header
/// in place of the relay's two blocks, the body untouched.
pub fn relay_packet(
    method: Method,
    destination: &[u8],
    header: &[u8; BLOCK],
    packet: &[u8],
) -> Result<Vec<u8>> {
    let ecb = AesEcbKey::new(method, destination)?;
    relay_packet_with_ecb(&ecb, header, packet)
}

/// The target and payload of a client packet, using a pre-derived session AEAD key.
pub async fn packet_payload_with_key(
    key: &aead::LessSafeKey,
    header: &[u8; BLOCK],
    body: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let body = open_packet(key, header, body)?;
    ensure!(
        body.len() >= 11 && body[0] == CLIENT,
        "not a Shadowsocks 2022 request packet"
    );
    fresh(&body[1..9])?;
    let padding = usize::from(u16::from_be_bytes([body[9], body[10]]));
    let mut rest = body.get(11 + padding..).context("short padding")?;
    let target = read_socks_target(&mut rest).await?;
    Ok((target, rest.to_vec()))
}

/// The target and payload of a client packet, once its user is known.
pub async fn packet_payload(
    method: Method,
    user: &[u8],
    header: &[u8; BLOCK],
    body: &mut [u8],
) -> Result<(Target, Vec<u8>)> {
    let key = method.session(user, &header[..8]);
    packet_payload_with_key(&key, header, body).await
}

/// A server's side of one UDP session.
pub struct Replies {
    method: Method,
    user: Vec<u8>,
    ecb: Option<Arc<AesEcbKey>>,
    key: aead::LessSafeKey,
    client_session: u64,
    session: u64,
    packet: u64,
}

impl Replies {
    pub fn new(method: Method, user: &[u8], client_session: u64) -> Result<Self> {
        let ecb = if method.is_chacha() {
            None
        } else {
            Some(Arc::new(AesEcbKey::new(method, user)?))
        };
        Self::with_ecb(method, user, ecb, client_session)
    }

    pub fn with_ecb(
        method: Method,
        user: &[u8],
        ecb: Option<Arc<AesEcbKey>>,
        client_session: u64,
    ) -> Result<Self> {
        let ecb = if method.is_chacha() {
            None
        } else {
            match ecb {
                Some(ecb) => Some(ecb),
                None => Some(Arc::new(AesEcbKey::new(method, user)?)),
            }
        };
        let mut session = [0; 8];
        random(&mut session)?;
        Ok(Self {
            method,
            user: user.to_vec(),
            ecb,
            key: method.session(user, &session),
            client_session,
            session: u64::from_be_bytes(session),
            packet: 0,
        })
    }

    /// Builds and seals a reply datagram in place into `wire`, reusing its allocation.
    pub fn seal_into(&mut self, from: &Target, data: &[u8], wire: &mut Vec<u8>) -> Result<()> {
        let packet_id = self.packet;
        self.packet = self.packet.checked_add(1).context("packet numbers spent")?;
        wire.clear();
        // Nonce or encrypted header, then the body sealed in place.
        let prefix = if self.method.is_chacha() {
            wire.reserve(CHACHA_UDP_NONCE + 16 + 19 + 260 + data.len() + TAG);
            let mut nonce = [0u8; CHACHA_UDP_NONCE];
            random(&mut nonce)?;
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&self.session.to_be_bytes());
            wire.extend_from_slice(&packet_id.to_be_bytes());
            CHACHA_UDP_NONCE
        } else {
            wire.reserve(BLOCK + 19 + 260 + data.len() + TAG);
            let mut header = udp_header(self.session, packet_id);
            self.ecb
                .as_ref()
                .expect("AES method has ECB key")
                .encrypt_block(&mut header);
            wire.extend_from_slice(&header);
            BLOCK
        };
        wire.push(SERVER);
        wire.extend_from_slice(&now().to_be_bytes());
        wire.extend_from_slice(&self.client_session.to_be_bytes());
        wire.extend_from_slice(&[0, 0]);
        put_socks_target(wire, from)?;
        wire.extend_from_slice(data);
        let (head, body) = wire.split_at_mut(prefix);
        let tag = if self.method.is_chacha() {
            let nonce: &[u8; CHACHA_UDP_NONCE] = (&*head).try_into().expect("nonce prefix");
            let (key, nonce) = xchacha20_subkey_and_nonce(&self.user, nonce)?;
            key.seal_in_place_separate_tag(nonce, aead::Aad::empty(), body)
                .map_err(|_| {
                    anyhow::anyhow!("Shadowsocks 2022 XChaCha20-Poly1305 encryption failed")
                })?
        } else {
            let header = udp_header(self.session, packet_id);
            self.key
                .seal_in_place_separate_tag(packet_nonce(&header), aead::Aad::empty(), body)
                .map_err(|_| anyhow::anyhow!("Shadowsocks 2022 encryption failed"))?
        };
        wire.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// The reply datagram, built and sealed in one buffer.
    pub fn seal(&mut self, from: &Target, data: &[u8]) -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        self.seal_into(from, data, &mut wire)?;
        Ok(wire)
    }
}

/// Packet numbers already seen, over the last `WINDOW` of them.
#[derive(Default)]
pub struct Window {
    /// One past the highest number taken.
    next: u64,
    seen: [u64; Window::WORDS],
}

impl Window {
    const WORDS: usize = 32;
    const SIZE: u64 = (Self::WORDS as u64 - 1) * 64;

    pub fn fresh(&self, packet: u64) -> bool {
        // `next` cannot go past this number, so it could never be marked as seen.
        if packet == u64::MAX {
            return false;
        }
        if packet >= self.next {
            return true;
        }
        if self.next - packet > Self::SIZE {
            return false;
        }
        self.seen[(packet / 64) as usize % Self::WORDS] & (1 << (packet % 64)) == 0
    }

    /// Marks a number whose packet has authenticated.
    pub fn take(&mut self, packet: u64) -> Result<()> {
        if !self.fresh(packet) {
            bail!("repeated Shadowsocks 2022 packet");
        }
        if packet >= self.next {
            // Words entered by this advance hold numbers from a past lap.
            let last = self.next.saturating_sub(1) / 64;
            let steps = (packet / 64 - last).min(Self::WORDS as u64);
            for step in 1..=steps {
                self.seen[((last + step) as usize) % Self::WORDS] = 0;
            }
            self.next = packet.saturating_add(1);
        }
        self.seen[(packet / 64) as usize % Self::WORDS] |= 1 << (packet % 64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER_KEY: &str = "c2VydmVyIGtleSBvZiB0aGlydHktdHdvIGJ5dGVzISE=";
    const USER_KEY: &str = "dXNlcidzIG93biBrZXk6IHRoaXJ0eS10d28gYnl0ZXM=";

    #[tokio::test]
    async fn a_request_names_its_user_and_carries_the_target() {
        let method = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        let keys = Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).unwrap();
        let target = Target::socket("1.2.3.4:443".parse().unwrap());
        let (salt, wire, _) = keys.request(&target, b"hello").unwrap();
        let server = method.key(SERVER_KEY).unwrap();
        let user = method.key(USER_KEY).unwrap();
        let mut rest = &wire[32..];
        let mut identity = [0; 16];
        rest.read_exact(&mut identity).await.unwrap();
        assert_eq!(
            method.identify(&server, &salt, identity).unwrap(),
            key_hash(&user)
        );
        let mut fixed = [0; FIXED_REQUEST + TAG];
        rest.read_exact(&mut fixed).await.unwrap();
        let key = method.session(&user, &salt);
        let (to, payload) = request_body(&mut rest, &key, &mut fixed).await.unwrap();
        assert_eq!((to, payload), (target, b"hello".to_vec()));
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn datagrams_go_both_ways() {
        for (name, length) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let server = vec![1; length];
            let user = vec![2; length];
            let b64 = |key: &[u8]| base64::engine::general_purpose::STANDARD.encode(key);
            let keys = Keys::parse(method, &format!("{}:{}", b64(&server), b64(&user))).unwrap();
            let target = Target::socket("9.9.9.9:53".parse().unwrap());
            let mut packet = keys.seal_datagram(7, 0, &target, b"query").unwrap();
            let (header, identity) = packet_identity(method, &server, &packet, true).unwrap();
            assert_eq!(identity, Some(key_hash(&user)));
            let got = packet_payload(method, &user, &header, &mut packet[32..])
                .await
                .unwrap();
            assert_eq!(got, (target.clone(), b"query".to_vec()));
            let mut reply = Replies::new(method, &user, 7).unwrap();
            let mut answer = reply.seal(&target, b"answer").unwrap();
            assert!(keys.open_datagram(8, &mut answer.clone()).await.is_err());
            assert_eq!(keys.open_datagram(7, &mut answer).await.unwrap(), b"answer");
        }
    }

    #[test]
    fn the_window_refuses_repeats_and_the_distant_past() {
        let mut window = Window::default();
        for packet in [0, 2, 1, 5000, 4999] {
            window.take(packet).unwrap();
            assert!(window.take(packet).is_err(), "{packet}");
        }
        assert!(!window.fresh(2));
        assert!(window.fresh(5000 - Window::SIZE + 1));
        window.take(1 << 40).unwrap();
        assert!(window.fresh((1 << 40) - 1));
    }

    #[test]
    fn the_window_never_accepts_the_last_number_twice() {
        let mut window = Window::default();
        assert!(window.take(u64::MAX).is_err());
        window.take(u64::MAX - 1).unwrap();
        assert!(!window.fresh(u64::MAX));
        assert!(window.take(u64::MAX).is_err());
        assert!(window.take(u64::MAX - 1).is_err());
    }

    #[test]
    fn xray_ss2022_kdf_and_key_parsing() {
        let m16 = Method::parse("2022-blake3-aes-128-gcm").unwrap();
        let m32 = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        assert!(m16.key("").is_err());
        let short_b64 = base64::engine::general_purpose::STANDARD.encode(b"short");
        assert!(m16.key(&short_b64).is_err());
        let exact = b"0123456789abcdef";
        let exact_b64 = base64::engine::general_purpose::STANDARD.encode(exact);
        let parsed = m16.key(&exact_b64).unwrap();
        assert_eq!(parsed.as_slice(), exact);
        let long_b64 = base64::engine::general_purpose::STANDARD
            .encode(b"0123456789abcdef_longer_key_for_testing");
        assert!(m16.key(&long_b64).is_err());
        assert_eq!(m32.key_length(), 32);

        let salt = b"random_salt_1234";
        let sk1 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let sk2 = m16.derive("shadowsocks 2022 session subkey", &parsed, salt);
        let idk = m16.derive("shadowsocks 2022 identity subkey", &parsed, salt);
        assert_eq!(sk1, sk2);
        assert_ne!(sk1, idk);
        assert_eq!(key_hash(&parsed), key_hash(&parsed));
    }

    #[test]
    fn xray_ss2022_sliding_window() {
        let mut w = Window::default();
        assert!(w.fresh(1));
        w.take(1).unwrap();
        assert!(!w.fresh(1));
        assert!(w.fresh(100));
        w.take(100).unwrap();
        assert!(!w.fresh(100));
        assert!(w.fresh(50));
        w.take(50).unwrap();
        assert!(!w.fresh(50));
        w.take(10_000).unwrap();
        assert!(!w.fresh(1));
    }

    #[tokio::test]
    async fn xray_ss2022_udp_replay_and_multi_destination() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x37u8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Keys::parse(method, &psk_b64).unwrap();
            let sid = 0x1122_3344_5566_7788;
            let dest1 = Target::socket("127.0.0.1:53".parse().unwrap());
            let dest2 = Target::socket("127.0.0.2:53".parse().unwrap());

            let pkt1 = keys
                .seal_datagram(sid, 0, &dest1, b"query-google-dns")
                .unwrap();
            let pkt2 = keys
                .seal_datagram(sid, 1, &dest2, b"query-cloudflare-dns")
                .unwrap();

            let mut win = Window::default();
            for (pkt, want_target, want_payload) in [
                (&pkt1, &dest1, b"query-google-dns".as_slice()),
                (&pkt2, &dest2, b"query-cloudflare-dns".as_slice()),
            ] {
                let (hdr, id) = packet_identity(method, &psk, pkt, false).unwrap();
                assert!(id.is_none());
                assert_eq!(u64::from_be_bytes(hdr[..8].try_into().unwrap()), sid);
                let seq = u64::from_be_bytes(hdr[8..].try_into().unwrap());
                win.take(seq).unwrap();
                assert!(win.take(seq).is_err(), "replay must fail");
                let mut body = pkt[BLOCK..].to_vec();
                let (got_target, got_payload) =
                    packet_payload(method, &psk, &hdr, &mut body).await.unwrap();
                assert_eq!(&got_target, want_target);
                assert_eq!(got_payload, want_payload);
            }

            let mut replies = Replies::new(method, &psk, sid).unwrap();
            let mut r1 = replies.seal(&dest1, b"reply-google-dns").unwrap();
            let mut r2 = replies.seal(&dest2, b"reply-cloudflare-dns").unwrap();
            assert_eq!(
                keys.open_datagram(sid, &mut r1).await.unwrap(),
                b"reply-google-dns"
            );
            assert_eq!(
                keys.open_datagram(sid, &mut r2).await.unwrap(),
                b"reply-cloudflare-dns"
            );
        }
    }

    #[test]
    fn hchacha20_matches_rfc_vector() {
        // draft-irtf-cfrg-xchacha §2.2.1 test vector
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 16] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41,
            0x59, 0x27,
        ];
        let expected: [u8; 32] = [
            0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87,
            0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13,
            0x26, 0xd3, 0xec, 0xdc,
        ];
        assert_eq!(hchacha20(&key, &nonce), expected);
    }

    #[tokio::test]
    async fn chacha20_poly1305_tcp_and_udp_roundtrip() {
        let method = Method::parse("2022-blake3-chacha20-poly1305").unwrap();
        assert!(method.is_chacha());
        assert_eq!(method.key_length(), 32);
        // Multi-key must be rejected for ChaCha20-Poly1305.
        assert!(Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).is_err());

        let keys = Keys::parse(method, USER_KEY).unwrap();
        let psk = method.key(USER_KEY).unwrap();
        let target = Target::socket("1.2.3.4:443".parse().unwrap());

        // TCP request + response header
        let (salt, wire, _) = keys.request(&target, b"hello-chacha").unwrap();
        let mut rest = &wire[32..];
        let mut fixed = [0; FIXED_REQUEST + TAG];
        rest.read_exact(&mut fixed).await.unwrap();
        let key = method.session(&psk, &salt);
        let (to, payload) = request_body(&mut rest, &key, &mut fixed).await.unwrap();
        assert_eq!((to, payload), (target.clone(), b"hello-chacha".to_vec()));
        assert!(rest.is_empty());

        let mut resp_wire = Vec::new();
        let _resp_key =
            encode_response_header(method, &psk, &salt, b"resp-chacha", &mut resp_wire).unwrap();
        assert!(resp_wire.len() > 32 + TAG);

        // UDP client -> server -> client via XChaCha20-Poly1305
        let sid = 0xfeed_beef_cafe_babe;
        let udp_target = Target::socket("9.9.9.9:53".parse().unwrap());
        let mut pkt = keys.seal_datagram(sid, 0, &udp_target, b"dns-q").unwrap();
        let (got_sid, got_num, got_target, got_payload) =
            open_chacha_client_packet(&psk, &mut pkt).await.unwrap();
        assert_eq!(got_sid, sid);
        assert_eq!(got_num, 0);
        assert_eq!(got_target, udp_target);
        assert_eq!(got_payload, b"dns-q");

        let mut replies = Replies::new(method, &psk, sid).unwrap();
        let mut answer = replies.seal(&udp_target, b"dns-a").unwrap();
        assert!(
            keys.open_datagram(sid + 1, &mut answer.clone())
                .await
                .is_err()
        );
        assert_eq!(
            keys.open_datagram(sid, &mut answer).await.unwrap(),
            b"dns-a"
        );
    }

    #[test]
    fn udp_session_caches_promote_hot_flows_and_hold_64_entries() {
        let method = Method::Aes256;
        let keys = Keys::parse(method, USER_KEY).unwrap();
        // Insert 64 TX sessions; touch session 0 so it becomes MRU.
        for id in 0..64u64 {
            let _ = keys.udp_session_key(id, &id.to_be_bytes());
        }
        let hot = keys.udp_session_key(0, &0u64.to_be_bytes());
        // Insert a 65th session: session 1 (LRU) is evicted, session 0 stays cached.
        let _ = keys.udp_session_key(64, &64u64.to_be_bytes());
        let after = keys.udp_session_key(0, &0u64.to_be_bytes());
        assert!(Arc::ptr_eq(&hot, &after));
        assert_eq!(keys.udp_session_cache.lock().unwrap().len(), 64);

        // Same for RX session cache.
        for id in 0..64u64 {
            let k = method.session(keys.user(), &id.to_be_bytes());
            keys.cache_rx_session_key(id, k);
        }
        let hot_rx = keys.cached_rx_session_key(0).expect("session 0 cached");
        let k64 = method.session(keys.user(), &64u64.to_be_bytes());
        keys.cache_rx_session_key(64, k64);
        assert!(keys.cached_rx_session_key(1).is_none());
        let after_rx = keys.cached_rx_session_key(0).expect("hot session retained");
        assert!(Arc::ptr_eq(&hot_rx, &after_rx));
        assert_eq!(keys.rx_session_cache.lock().unwrap().len(), 64);
    }

    #[test]
    fn seal_datagram_into_and_open_datagram_in_place_reuse_buffers() {
        for (name, len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let method = Method::parse(name).unwrap();
            let psk = vec![0x5au8; len];
            let psk_b64 = base64::engine::general_purpose::STANDARD.encode(&psk);
            let keys = Keys::parse(method, &psk_b64).unwrap();
            let target = Target {
                host: crate::routing::Host::Name("example.test".into()),
                port: 443,
            };
            let mut wire = Vec::new();
            keys.seal_datagram_into(99, 0, &target, b"first", &mut wire)
                .unwrap();
            let cap = wire.capacity();
            keys.seal_datagram_into(99, 1, &target, b"second", &mut wire)
                .unwrap();
            assert!(wire.capacity() >= cap);

            let mut replies = Replies::new(method, &psk, 99).unwrap();
            let mut reply = replies.seal(&target, b"zero-copy-reply").unwrap();
            let payload = keys.open_datagram_in_place(99, &mut reply).unwrap();
            assert_eq!(payload, b"zero-copy-reply");
        }
    }
}
