//! Server-side Encrypted Client Hello (ECH, draft-ietf-tls-esni) support.
//!
//! Implements:
//! - [`EchServerConfig`]: parsing `ECHConfigList` + X25519 private keys from
//!   base64, PEM, Xray-style binary key bundles, or files, with `config_id`
//!   lookup and `public_name` fallback.
//! - Parsing TLS `ClientHello` `encrypted_client_hello` (`0xfe0d`) outer
//!   extensions.
//! - RFC 9180 HPKE decryption (`DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` +
//!   `AES-128-GCM` / `ChaCha20Poly1305`) using `aws-lc-rs`.
//! - Reconstruction of `ClientHelloInner` (including `legacy_session_id`
//!   copying and `ech_outer_extensions` (`0xfd00`) expansion) with safe
//!   fallback to `ClientHelloOuter` on GREASE or unknown `config_id`.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

/// ECH configuration version (draft-ietf-tls-esni-13+).
pub const ECH_VERSION: u16 = 0xfe0d;
/// TLS extension type for `encrypted_client_hello`.
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
/// TLS extension type for `ech_outer_extensions`.
pub const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;
/// TLS extension type for `server_name` (SNI).
pub const EXT_SERVER_NAME: u16 = 0x0000;

/// HPKE KEM ID: `DHKEM(X25519, HKDF-SHA256)`.
pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// HPKE KDF ID: `HKDF-SHA256`.
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// HPKE AEAD ID: `AES-128-GCM`.
pub const AEAD_AES_128_GCM: u16 = 0x0001;
/// HPKE AEAD ID: `ChaCha20Poly1305`.
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

const HPKE_MODE_BASE: u8 = 0x00;
const ECH_TYPE_OUTER: u8 = 0;
const ECH_TYPE_INNER: u8 = 1;
const ECH_INFO_PREFIX: &[u8] = b"tls ech\0";

/// HPKE symmetric cipher suite `(kdf_id, aead_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpkeCipherSuite {
    pub kdf_id: u16,
    pub aead_id: u16,
}

impl HpkeCipherSuite {
    pub const fn is_supported(&self) -> bool {
        self.kdf_id == KDF_HKDF_SHA256
            && matches!(self.aead_id, AEAD_AES_128_GCM | AEAD_CHACHA20_POLY1305)
    }
}

/// Parsed single `ECHConfig` entry.
#[derive(Debug, Clone)]
pub struct EchConfigEntry {
    pub version: u16,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub cipher_suites: Vec<HpkeCipherSuite>,
    pub maximum_name_length: u8,
    pub public_name: String,
    pub extensions: Vec<u8>,
    /// Exact serialized `ECHConfig` bytes (including version and length prefix),
    /// used as the HPKE `info` suffix (`"tls ech\0" || raw_ech_config`).
    pub raw_ech_config: Vec<u8>,
}

/// An `ECHConfig` paired with its corresponding X25519 private key.
#[derive(Clone)]
pub struct EchKeyEntry {
    pub config: EchConfigEntry,
    private_key: [u8; 32],
    public_key: [u8; 32],
}

impl std::fmt::Debug for EchKeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchKeyEntry")
            .field("config_id", &self.config.config_id)
            .field("public_name", &self.config.public_name)
            .field("kem_id", &self.config.kem_id)
            .finish_non_exhaustive()
    }
}

/// Server-side ECH configuration holding one or more `ECHConfig` + private key pairs.
#[derive(Debug, Clone)]
pub struct EchServerConfig {
    entries: Vec<EchKeyEntry>,
    public_name: String,
}

/// Parsed `encrypted_client_hello` (`0xfe0d`) outer extension payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchOuterPayload {
    pub cipher_suite: HpkeCipherSuite,
    pub config_id: u8,
    pub enc: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Reason ECH decryption fell back to `ClientHelloOuter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchFallbackReason {
    /// No configured key matched `config_id` (common for GREASE or rotated keys).
    UnknownConfigId(u8),
    /// The advertised HPKE cipher suite is not supported by the matched config.
    UnsupportedCipherSuite(HpkeCipherSuite),
    /// HPKE `Decap` or AEAD `Open` failed (expected for GREASE ECH).
    DecryptionFailed,
    /// Decrypted `EncodedClientHelloInner` was malformed or violated ECH rules.
    InvalidInnerClientHello(String),
}

/// Result of inspecting and optionally decrypting a TLS `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchDecryptOutcome {
    /// The `ClientHello` did not contain an `encrypted_client_hello` (`0xfe0d`) extension.
    NotEch,
    /// ECH decryption succeeded and `ClientHelloInner` was reconstructed.
    Decrypted {
        /// Reconstructed `ClientHelloInner` handshake message (`0x01` + 3-byte len + body).
        inner_client_hello: Vec<u8>,
        /// Reconstructed `ClientHelloInner` wrapped in a TLS 1.0/1.2 record (`0x16 0x03 0x01 ...`).
        inner_tls_record: Vec<u8>,
        /// Extracted SNI from `ClientHelloInner`, if present.
        inner_sni: Option<String>,
        /// The `config_id` that decrypted the ECH payload.
        config_id: u8,
    },
    /// ECH was present, but decryption was not performed or failed (e.g. GREASE).
    /// The server should continue the handshake using `ClientHelloOuter` and `public_name`.
    FallbackToOuter {
        public_name: String,
        reason: EchFallbackReason,
    },
}

impl EchServerConfig {
    /// Builds an [`EchServerConfig`] from a serialized `ECHConfigList` and a raw 32-byte X25519 private key.
    ///
    /// Matches the private key's derived X25519 public key against the configs in `ech_config_list`.
    pub fn from_config_list_and_key(
        ech_config_list: &[u8],
        private_key_bytes: &[u8],
    ) -> Result<Self> {
        let sk = parse_x25519_private_key(private_key_bytes)?;
        let pk = derive_x25519_public_key(&sk)?;
        let configs = parse_ech_config_list(ech_config_list)?;
        ensure!(!configs.is_empty(), "ECHConfigList contains no entries");

        let mut entries = Vec::new();
        for cfg in configs {
            if cfg.kem_id == KEM_X25519_HKDF_SHA256 && cfg.public_key.as_slice() == pk.as_slice() {
                entries.push(EchKeyEntry {
                    config: cfg,
                    private_key: sk,
                    public_key: pk,
                });
            }
        }
        ensure!(
            !entries.is_empty(),
            "no ECHConfig in ECHConfigList matched the provided X25519 private key"
        );
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Builds an [`EchServerConfig`] from base64-encoded `ECHConfigList` and base64-encoded private key.
    pub fn from_base64(ech_config_list_b64: &str, private_key_b64: &str) -> Result<Self> {
        let cfg_bytes = decode_base64_flexible(ech_config_list_b64)
            .context("invalid base64 in ECHConfigList")?;
        let key_bytes =
            decode_base64_flexible(private_key_b64).context("invalid base64 in ECH private key")?;
        Self::from_config_list_and_key(&cfg_bytes, &key_bytes)
    }

    /// Parses a combined `echServerKeys` string in any of the supported formats:
    /// 1. PEM containing `ECHCONFIG` (or `ECH CONFIG`) and `PRIVATE KEY` / `ECH PRIVATE KEY` blocks.
    /// 2. Base64-encoded Xray/Go `echServerKeys` binary bundle:
    ///    repeated `[u16 priv_len][priv_key][u16 cfg_len][ech_config]` entries.
    pub fn from_pem_or_base64(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        ensure!(!trimmed.is_empty(), "empty ECH server key configuration");

        if trimmed.contains("-----BEGIN ") {
            return Self::from_pem(trimmed);
        }

        let raw = decode_base64_flexible(trimmed).context("invalid base64 in echServerKeys")?;
        Self::from_binary_key_bundle(&raw)
    }

    /// Loads an [`EchServerConfig`] from a file containing PEM or base64 `echServerKeys`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read ECH key file: {}", path.as_ref().display()))?;
        Self::from_pem_or_base64(&content)
    }

    fn from_pem(pem_text: &str) -> Result<Self> {
        let blocks = pem::parse_many(pem_text).context("failed to parse ECH PEM")?;
        let mut keys: Vec<[u8; 32]> = Vec::new();
        let mut configs: Vec<EchConfigEntry> = Vec::new();

        for block in blocks {
            let tag = block.tag().to_ascii_uppercase();
            if tag.contains("PRIVATE KEY") {
                keys.push(parse_x25519_private_key(block.contents())?);
            } else if tag.contains("ECHCONFIG") || tag.contains("ECH CONFIG") {
                if let Ok(list) = parse_ech_config_list(block.contents()) {
                    configs.extend(list);
                } else {
                    configs.push(parse_single_ech_config(block.contents())?);
                }
            }
        }

        ensure!(!keys.is_empty(), "no private key block found in ECH PEM");
        ensure!(!configs.is_empty(), "no ECHCONFIG block found in ECH PEM");

        let mut entries = Vec::new();
        for sk in keys {
            let pk = derive_x25519_public_key(&sk)?;
            for cfg in &configs {
                if cfg.kem_id == KEM_X25519_HKDF_SHA256
                    && cfg.public_key.as_slice() == pk.as_slice()
                {
                    entries.push(EchKeyEntry {
                        config: cfg.clone(),
                        private_key: sk,
                        public_key: pk,
                    });
                }
            }
        }
        ensure!(
            !entries.is_empty(),
            "no PEM private key matched any PEM ECHConfig"
        );
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Parses Xray/Go-style binary `echServerKeys` bundle:
    /// repeated `[u16 priv_len][priv_bytes][u16 config_len][ech_config_bytes]`.
    pub fn from_binary_key_bundle(mut data: &[u8]) -> Result<Self> {
        let mut entries = Vec::new();
        while !data.is_empty() {
            let priv_bytes = read_u16_vec(&mut data).context("truncated ECH private key length")?;
            let cfg_bytes = read_u16_vec(&mut data).context("truncated ECHConfig length")?;
            let sk = parse_x25519_private_key(priv_bytes)?;
            let pk = derive_x25519_public_key(&sk)?;
            let cfg = parse_single_ech_config(cfg_bytes)?;
            ensure!(
                cfg.kem_id == KEM_X25519_HKDF_SHA256 && cfg.public_key.as_slice() == pk.as_slice(),
                "ECHConfig public key does not match bundled private key"
            );
            entries.push(EchKeyEntry {
                config: cfg,
                private_key: sk,
                public_key: pk,
            });
        }
        ensure!(!entries.is_empty(), "empty ECH binary key bundle");
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Looks up a configured ECH key entry by `config_id`.
    pub fn lookup_config(&self, config_id: u8) -> Option<&EchKeyEntry> {
        self.entries
            .iter()
            .find(|entry| entry.config.config_id == config_id)
    }

    /// Returns the fallback `public_name` advertised by this server configuration.
    pub fn public_name(&self) -> &str {
        &self.public_name
    }

    /// Returns all configured key entries.
    pub fn entries(&self) -> &[EchKeyEntry] {
        &self.entries
    }

    /// Serializes all configured `ECHConfig` entries into an `ECHConfigList`.
    pub fn ech_config_list_bytes(&self) -> Vec<u8> {
        let body_len: usize = self
            .entries
            .iter()
            .map(|e| e.config.raw_ech_config.len())
            .sum();
        let mut out = Vec::with_capacity(2 + body_len);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.config.raw_ech_config);
        }
        out
    }

    /// Processes a TLS record (starting with `0x16`) or raw handshake message (starting with `0x01`)
    /// containing a `ClientHello`.
    ///
    /// - Returns [`EchDecryptOutcome::NotEch`] if no `0xfe0d` extension is present.
    /// - Returns [`EchDecryptOutcome::Decrypted`] with reconstructed `ClientHelloInner` on success.
    /// - Returns [`EchDecryptOutcome::FallbackToOuter`] on unknown `config_id`, unsupported suite,
    ///   or HPKE decryption failure (GREASE).
    pub fn process_client_hello(&self, input: &[u8]) -> Result<EchDecryptOutcome> {
        let handshake = extract_client_hello_handshake(input)?;
        ensure!(
            handshake.len() >= 4 && handshake[0] == 0x01,
            "expected TLS ClientHello handshake message"
        );
        let msg_len = ((handshake[1] as usize) << 16)
            | ((handshake[2] as usize) << 8)
            | (handshake[3] as usize);
        ensure!(
            handshake.len() >= 4 + msg_len,
            "truncated ClientHello handshake message"
        );
        let ch_body = &handshake[4..4 + msg_len];
        self.process_client_hello_body(ch_body)
    }

    /// Processes a raw `ClientHello` body (starting at `legacy_version`, without the 4-byte
    /// handshake header).
    pub fn process_client_hello_body(&self, ch_body: &[u8]) -> Result<EchDecryptOutcome> {
        let outer = parse_client_hello_body(ch_body)?;
        let Some(ech_ext) = outer
            .extensions
            .iter()
            .find(|ext| ext.ext_type == EXT_ENCRYPTED_CLIENT_HELLO)
        else {
            return Ok(EchDecryptOutcome::NotEch);
        };

        let Some(outer_ech) = parse_ech_outer_extension(ech_ext.data)? else {
            // `ech_type == inner (1)` in an outer ClientHello: treat as non-outer / invalid.
            return Ok(EchDecryptOutcome::FallbackToOuter {
                public_name: self.public_name.clone(),
                reason: EchFallbackReason::InvalidInnerClientHello(
                    "received ECH inner extension in outer ClientHello".into(),
                ),
            });
        };

        let Some(entry) = self.lookup_config(outer_ech.config_id) else {
            return Ok(EchDecryptOutcome::FallbackToOuter {
                public_name: self.public_name.clone(),
                reason: EchFallbackReason::UnknownConfigId(outer_ech.config_id),
            });
        };

        if !outer_ech.cipher_suite.is_supported()
            || !entry.config.cipher_suites.contains(&outer_ech.cipher_suite)
        {
            return Ok(EchDecryptOutcome::FallbackToOuter {
                public_name: entry.config.public_name.clone(),
                reason: EchFallbackReason::UnsupportedCipherSuite(outer_ech.cipher_suite),
            });
        }

        // Build ClientHelloOuterAAD: ClientHello body with ECH `payload` bytes zeroed.
        let aad = build_client_hello_outer_aad(ch_body, ech_ext.data_offset, ech_ext.data.len())?;

        // Build HPKE info: "tls ech\0" || raw_ech_config.
        let mut info =
            Vec::with_capacity(ECH_INFO_PREFIX.len() + entry.config.raw_ech_config.len());
        info.extend_from_slice(ECH_INFO_PREFIX);
        info.extend_from_slice(&entry.config.raw_ech_config);

        let plaintext = match hpke_open_single_shot(
            &entry.private_key,
            &entry.public_key,
            outer_ech.cipher_suite,
            &outer_ech.enc,
            &info,
            &aad,
            &outer_ech.payload,
        ) {
            Ok(pt) => pt,
            Err(_) => {
                return Ok(EchDecryptOutcome::FallbackToOuter {
                    public_name: entry.config.public_name.clone(),
                    reason: EchFallbackReason::DecryptionFailed,
                });
            }
        };

        match reconstruct_client_hello_inner(&plaintext, &outer) {
            Ok((inner_body, inner_sni)) => {
                let inner_client_hello = wrap_handshake_client_hello(&inner_body)?;
                let inner_tls_record = wrap_tls_handshake_record(&inner_client_hello)?;
                Ok(EchDecryptOutcome::Decrypted {
                    inner_client_hello,
                    inner_tls_record,
                    inner_sni,
                    config_id: outer_ech.config_id,
                })
            }
            Err(err) => Ok(EchDecryptOutcome::FallbackToOuter {
                public_name: entry.config.public_name.clone(),
                reason: EchFallbackReason::InvalidInnerClientHello(err.to_string()),
            }),
        }
    }
}

/// Parses an `ECHConfigList` (`u16 length` followed by one or more `ECHConfig` entries).
pub fn parse_ech_config_list(mut data: &[u8]) -> Result<Vec<EchConfigEntry>> {
    let mut list_bytes = read_u16_vec(&mut data).context("truncated ECHConfigList")?;
    ensure!(data.is_empty(), "trailing bytes after ECHConfigList");
    let mut configs = Vec::new();
    while !list_bytes.is_empty() {
        ensure!(list_bytes.len() >= 4, "truncated ECHConfig header");
        let len = u16::from_be_bytes([list_bytes[2], list_bytes[3]]) as usize;
        let total = 4 + len;
        ensure!(list_bytes.len() >= total, "truncated ECHConfig body");
        let raw = &list_bytes[..total];
        list_bytes = &list_bytes[total..];
        let version = u16::from_be_bytes([raw[0], raw[1]]);
        if version == ECH_VERSION {
            configs.push(parse_single_ech_config(raw)?);
        }
    }
    Ok(configs)
}

/// Parses a single `ECHConfig` (`version: u16`, `length: u16`, `contents`).
pub fn parse_single_ech_config(raw: &[u8]) -> Result<EchConfigEntry> {
    ensure!(raw.len() >= 4, "ECHConfig too short");
    let version = u16::from_be_bytes([raw[0], raw[1]]);
    ensure!(
        version == ECH_VERSION,
        "unsupported ECHConfig version: 0x{version:04x}"
    );
    let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    ensure!(
        raw.len() == 4 + length,
        "ECHConfig length mismatch: header={length}, actual={}",
        raw.len() - 4
    );

    let mut cur = &raw[4..];
    let config_id = read_u8(&mut cur).context("missing ECH config_id")?;
    let kem_id = read_u16(&mut cur).context("missing ECH kem_id")?;
    let public_key = read_u16_vec(&mut cur)
        .context("missing ECH public_key")?
        .to_vec();
    let mut suites_bytes = read_u16_vec(&mut cur).context("missing ECH cipher_suites")?;
    ensure!(
        !suites_bytes.is_empty() && suites_bytes.len() % 4 == 0,
        "invalid ECH cipher_suites length"
    );
    let mut cipher_suites = Vec::with_capacity(suites_bytes.len() / 4);
    while !suites_bytes.is_empty() {
        let kdf_id = read_u16(&mut suites_bytes)?;
        let aead_id = read_u16(&mut suites_bytes)?;
        cipher_suites.push(HpkeCipherSuite { kdf_id, aead_id });
    }
    let maximum_name_length = read_u8(&mut cur).context("missing ECH maximum_name_length")?;
    let public_name_bytes = read_u8_vec(&mut cur).context("missing ECH public_name")?;
    let public_name = std::str::from_utf8(public_name_bytes)
        .context("non-UTF8 ECH public_name")?
        .to_owned();
    ensure!(!public_name.is_empty(), "empty ECH public_name");
    let extensions = read_u16_vec(&mut cur)
        .context("missing ECH extensions")?
        .to_vec();
    ensure!(cur.is_empty(), "trailing bytes in ECHConfig contents");

    Ok(EchConfigEntry {
        version,
        config_id,
        kem_id,
        public_key,
        cipher_suites,
        maximum_name_length,
        public_name,
        extensions,
        raw_ech_config: raw.to_vec(),
    })
}

/// Parses the value of TLS extension `0xfe0d` (`encrypted_client_hello`).
///
/// Returns `Ok(Some(EchOuterPayload))` for `ech_type == outer (0)`,
/// or `Ok(None)` for `ech_type == inner (1)`.
pub fn parse_ech_outer_extension(mut data: &[u8]) -> Result<Option<EchOuterPayload>> {
    let ech_type = read_u8(&mut data).context("empty encrypted_client_hello extension")?;
    match ech_type {
        ECH_TYPE_INNER => {
            ensure!(
                data.is_empty(),
                "non-empty encrypted_client_hello inner extension"
            );
            Ok(None)
        }
        ECH_TYPE_OUTER => {
            let kdf_id = read_u16(&mut data).context("missing ECH kdf_id")?;
            let aead_id = read_u16(&mut data).context("missing ECH aead_id")?;
            let config_id = read_u8(&mut data).context("missing ECH config_id")?;
            let enc = read_u16_vec(&mut data).context("missing ECH enc")?.to_vec();
            let payload = read_u16_vec(&mut data)
                .context("missing ECH payload")?
                .to_vec();
            ensure!(data.is_empty(), "trailing bytes in ECH outer extension");
            Ok(Some(EchOuterPayload {
                cipher_suite: HpkeCipherSuite { kdf_id, aead_id },
                config_id,
                enc,
                payload,
            }))
        }
        other => bail!("unknown ECHClientHello type: {other}"),
    }
}

// ---------------------------------------------------------------------------
// RFC 9180 HPKE (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / ChaCha20Poly1305)
// ---------------------------------------------------------------------------

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let key = hmac::Key::new(
        hmac::HMAC_SHA256,
        if salt.is_empty() { &zero_salt } else { salt },
    );
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8], len: usize) -> Result<Vec<u8>> {
    ensure!(len <= 255 * 32, "HKDF-Expand output length too large");
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut out = Vec::with_capacity(len);
    let mut prev: &[u8] = &[];
    let mut prev_buf = [0u8; 32];
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(prev);
        ctx.update(info);
        ctx.update(&[counter]);
        let tag = ctx.sign();
        prev_buf.copy_from_slice(tag.as_ref());
        prev = &prev_buf;
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&prev_buf[..take]);
        counter = counter.wrapping_add(1);
    }
    Ok(out)
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    hkdf_extract_sha256(salt, &labeled)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let len_u16 = u16::try_from(len).context("HPKE LabeledExpand length overflow")?;
    let mut labeled = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&len_u16.to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    hkdf_expand_sha256(prk, &labeled, len)
}

fn kem_suite_id() -> [u8; 5] {
    let mut id = [0u8; 5];
    id[..3].copy_from_slice(b"KEM");
    id[3..5].copy_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
    id
}

fn hpke_suite_id(suite: HpkeCipherSuite) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
    id[6..8].copy_from_slice(&suite.kdf_id.to_be_bytes());
    id[8..10].copy_from_slice(&suite.aead_id.to_be_bytes());
    id
}

fn dhkem_x25519_decap(sk_r: &[u8; 32], pk_r: &[u8; 32], enc: &[u8]) -> Result<[u8; 32]> {
    ensure!(enc.len() == 32, "invalid X25519 enc length: {}", enc.len());
    let priv_key = PrivateKey::from_private_key(&X25519, sk_r)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    let peer_pub = UnparsedPublicKey::new(&X25519, enc);
    let dh = agreement::agree(&priv_key, &peer_pub, (), |shared| Ok(shared.to_vec()))
        .map_err(|_| anyhow::anyhow!("X25519 key agreement failed"))?;

    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r);

    let suite_id = kem_suite_id();
    let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", &dh);
    let shared = labeled_expand(&suite_id, &eae_prk, b"shared_secret", &kem_context, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared);
    Ok(out)
}

fn hpke_key_schedule_base(
    suite: HpkeCipherSuite,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<(Vec<u8>, [u8; 12])> {
    ensure!(suite.is_supported(), "unsupported HPKE cipher suite");
    let suite_id = hpke_suite_id(suite);
    let psk_id_hash = labeled_extract(&suite_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite_id, b"", b"info_hash", info);

    let mut ks_context = [0u8; 65];
    ks_context[0] = HPKE_MODE_BASE;
    ks_context[1..33].copy_from_slice(&psk_id_hash);
    ks_context[33..65].copy_from_slice(&info_hash);

    let secret = labeled_extract(&suite_id, shared_secret, b"secret", b"");
    let key_len = match suite.aead_id {
        AEAD_AES_128_GCM => 16,
        AEAD_CHACHA20_POLY1305 => 32,
        other => bail!("unsupported HPKE AEAD: 0x{other:04x}"),
    };
    let key = labeled_expand(&suite_id, &secret, b"key", &ks_context, key_len)?;
    let nonce_vec = labeled_expand(&suite_id, &secret, b"base_nonce", &ks_context, 12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    Ok((key, nonce))
}

/// Single-shot HPKE Base-mode decryption (`OpenBase` at sequence number 0).
pub fn hpke_open_single_shot(
    sk_r: &[u8; 32],
    pk_r: &[u8; 32],
    suite: HpkeCipherSuite,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let shared_secret = dhkem_x25519_decap(sk_r, pk_r, enc)?;
    let (key_bytes, nonce_bytes) = hpke_key_schedule_base(suite, &shared_secret, info)?;

    let alg = match suite.aead_id {
        AEAD_AES_128_GCM => &AES_128_GCM,
        AEAD_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
        other => bail!("unsupported HPKE AEAD: 0x{other:04x}"),
    };
    let unbound = UnboundKey::new(alg, &key_bytes)
        .map_err(|_| anyhow::anyhow!("failed to initialize HPKE AEAD key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut buf = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| anyhow::anyhow!("HPKE AEAD decryption failed"))?;
    let pt_len = plaintext.len();
    buf.truncate(pt_len);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// TLS ClientHello parsing & ClientHelloInner reconstruction
// ---------------------------------------------------------------------------

struct ParsedExtension<'a> {
    ext_type: u16,
    data: &'a [u8],
    /// Byte offset of `data` within the `ClientHello` body.
    data_offset: usize,
}

struct ParsedClientHello<'a> {
    legacy_version: [u8; 2],
    random: [u8; 32],
    legacy_session_id: &'a [u8],
    cipher_suites: &'a [u8],
    legacy_compression_methods: &'a [u8],
    extensions: Vec<ParsedExtension<'a>>,
}

fn extract_client_hello_handshake(input: &[u8]) -> Result<&[u8]> {
    ensure!(!input.is_empty(), "empty ClientHello input");
    if input[0] == 0x16 {
        // TLS Handshake record: 5-byte header + payload.
        ensure!(input.len() >= 5, "truncated TLS record header");
        let rec_len = u16::from_be_bytes([input[3], input[4]]) as usize;
        ensure!(
            input.len() >= 5 + rec_len,
            "truncated TLS handshake record payload"
        );
        Ok(&input[5..5 + rec_len])
    } else if input[0] == 0x01 {
        Ok(input)
    } else {
        bail!(
            "expected TLS record (0x16) or ClientHello (0x01), got 0x{:02x}",
            input[0]
        )
    }
}

fn parse_client_hello_body(body: &[u8]) -> Result<ParsedClientHello<'_>> {
    let base_ptr = body.as_ptr() as usize;
    let mut cur = body;

    ensure!(cur.len() >= 34, "ClientHello too short");
    let legacy_version = [cur[0], cur[1]];
    let mut random = [0u8; 32];
    random.copy_from_slice(&cur[2..34]);
    cur = &cur[34..];

    let legacy_session_id = read_u8_vec(&mut cur).context("truncated legacy_session_id")?;
    let cipher_suites = read_u16_vec(&mut cur).context("truncated cipher_suites")?;
    let legacy_compression_methods =
        read_u8_vec(&mut cur).context("truncated legacy_compression_methods")?;

    let mut extensions = Vec::new();
    if !cur.is_empty() {
        let mut ext_buf = read_u16_vec(&mut cur).context("truncated ClientHello extensions")?;
        while !ext_buf.is_empty() {
            let ext_type = read_u16(&mut ext_buf).context("truncated extension type")?;
            let ext_data = read_u16_vec(&mut ext_buf).context("truncated extension data")?;
            let data_offset = (ext_data.as_ptr() as usize) - base_ptr;
            extensions.push(ParsedExtension {
                ext_type,
                data: ext_data,
                data_offset,
            });
        }
    }

    Ok(ParsedClientHello {
        legacy_version,
        random,
        legacy_session_id,
        cipher_suites,
        legacy_compression_methods,
        extensions,
    })
}

/// Builds `ClientHelloOuterAAD` by copying `ch_body` and zeroing out the `payload`
/// bytes inside the `encrypted_client_hello` (`0xfe0d`) extension.
fn build_client_hello_outer_aad(
    ch_body: &[u8],
    ech_data_offset: usize,
    ech_data_len: usize,
) -> Result<Vec<u8>> {
    let ech_data = &ch_body[ech_data_offset..ech_data_offset + ech_data_len];
    // Layout of ECHClientHello outer:
    // [0]: ech_type (1)
    // [1..5]: cipher_suite (4)
    // [5]: config_id (1)
    // [6..8]: enc_len (2)
    // [8..8+enc_len]: enc
    // [8+enc_len..10+enc_len]: payload_len (2)
    // [10+enc_len..10+enc_len+payload_len]: payload
    ensure!(ech_data.len() >= 10, "truncated ECH outer extension");
    let enc_len = u16::from_be_bytes([ech_data[6], ech_data[7]]) as usize;
    let payload_len_off = 8 + enc_len;
    ensure!(
        ech_data.len() >= payload_len_off + 2,
        "truncated ECH outer payload length"
    );
    let payload_len =
        u16::from_be_bytes([ech_data[payload_len_off], ech_data[payload_len_off + 1]]) as usize;
    let payload_rel_start = payload_len_off + 2;
    let payload_rel_end = payload_rel_start + payload_len;
    ensure!(
        payload_rel_end == ech_data.len(),
        "ECH outer payload length mismatch"
    );

    let mut aad = ch_body.to_vec();
    let abs_start = ech_data_offset + payload_rel_start;
    let abs_end = ech_data_offset + payload_rel_end;
    aad[abs_start..abs_end].fill(0);
    Ok(aad)
}

/// Reconstructs `ClientHelloInner` body from `EncodedClientHelloInner` plaintext and `ClientHelloOuter`.
fn reconstruct_client_hello_inner(
    encoded_inner: &[u8],
    outer: &ParsedClientHello<'_>,
) -> Result<(Vec<u8>, Option<String>)> {
    let inner = parse_client_hello_body(encoded_inner)
        .context("failed to parse EncodedClientHelloInner")?;
    ensure!(
        inner.legacy_session_id.is_empty(),
        "EncodedClientHelloInner must have empty legacy_session_id"
    );

    // Verify all trailing padding bytes after extensions are zero (draft-ietf-tls-esni).
    // `parse_client_hello_body` stops at the end of the extensions vector; check any remainder.
    let consumed_end = if let Some(last) = inner.extensions.last() {
        last.data_offset + last.data.len()
    } else {
        // 2 + 32 + 1 + 2 + cipher_suites + 1 + comp + 2 (ext len)
        34 + 1
            + inner.legacy_session_id.len()
            + 2
            + inner.cipher_suites.len()
            + 1
            + inner.legacy_compression_methods.len()
            + 2
    };
    if consumed_end < encoded_inner.len() {
        ensure!(
            encoded_inner[consumed_end..].iter().all(|&b| b == 0),
            "non-zero padding after EncodedClientHelloInner"
        );
    }

    // Reconstruct extensions, expanding `ech_outer_extensions` (0xfd00) in place.
    let mut expanded_exts: Vec<(u16, &[u8])> = Vec::with_capacity(inner.extensions.len() + 4);
    let mut seen_outer_refs: HashSet<u16> = HashSet::new();
    let mut inner_sni: Option<String> = None;

    for ext in &inner.extensions {
        if ext.ext_type == EXT_ECH_OUTER_EXTENSIONS {
            let mut list = ext.data;
            let mut types_bytes =
                read_u8_vec(&mut list).context("invalid ech_outer_extensions length")?;
            ensure!(
                list.is_empty() && types_bytes.len() % 2 == 0,
                "malformed ech_outer_extensions payload"
            );
            while !types_bytes.is_empty() {
                let ref_type = read_u16(&mut types_bytes)?;
                ensure!(
                    ref_type != EXT_ENCRYPTED_CLIENT_HELLO && ref_type != EXT_ECH_OUTER_EXTENSIONS,
                    "ech_outer_extensions cannot reference 0x{ref_type:04x}"
                );
                ensure!(
                    seen_outer_refs.insert(ref_type),
                    "duplicate extension 0x{ref_type:04x} in ech_outer_extensions"
                );
                let outer_ext = outer
                    .extensions
                    .iter()
                    .find(|oe| oe.ext_type == ref_type)
                    .with_context(|| {
                        format!(
                            "ech_outer_extensions referenced missing outer extension 0x{ref_type:04x}"
                        )
                    })?;
                if ref_type == EXT_SERVER_NAME && inner_sni.is_none() {
                    inner_sni = parse_sni_extension(outer_ext.data);
                }
                expanded_exts.push((outer_ext.ext_type, outer_ext.data));
            }
        } else {
            if ext.ext_type == EXT_SERVER_NAME {
                inner_sni = parse_sni_extension(ext.data);
            }
            expanded_exts.push((ext.ext_type, ext.data));
        }
    }

    // Serialize reconstructed ClientHelloInner body.
    let exts_total_len: usize = expanded_exts.iter().map(|(_, d)| 4 + d.len()).sum();
    let exts_len_u16 = u16::try_from(exts_total_len).context("inner extensions overflow u16")?;

    let mut out = Vec::with_capacity(
        34 + 1
            + outer.legacy_session_id.len()
            + 2
            + inner.cipher_suites.len()
            + 1
            + inner.legacy_compression_methods.len()
            + 2
            + exts_total_len,
    );
    out.extend_from_slice(&inner.legacy_version);
    out.extend_from_slice(&inner.random);
    out.push(u8::try_from(outer.legacy_session_id.len()).context("session_id overflow")?);
    out.extend_from_slice(outer.legacy_session_id);
    out.extend_from_slice(
        &u16::try_from(inner.cipher_suites.len())
            .context("cipher_suites overflow")?
            .to_be_bytes(),
    );
    out.extend_from_slice(inner.cipher_suites);
    out.push(
        u8::try_from(inner.legacy_compression_methods.len())
            .context("compression_methods overflow")?,
    );
    out.extend_from_slice(inner.legacy_compression_methods);
    out.extend_from_slice(&exts_len_u16.to_be_bytes());
    for (ext_type, ext_data) in expanded_exts {
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        out.extend_from_slice(ext_data);
    }

    Ok((out, inner_sni))
}

fn wrap_handshake_client_hello(body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() <= 0x00ff_ffff, "ClientHello body too large");
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(0x01);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

fn wrap_tls_handshake_record(handshake: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(handshake.len()).context("ClientHello exceeds single TLS record")?;
    let mut out = Vec::with_capacity(5 + handshake.len());
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(handshake);
    Ok(out)
}

fn parse_sni_extension(mut data: &[u8]) -> Option<String> {
    let mut list = read_u16_vec(&mut data).ok()?;
    while !list.is_empty() {
        let name_type = read_u8(&mut list).ok()?;
        let name_bytes = read_u16_vec(&mut list).ok()?;
        if name_type == 0 {
            return std::str::from_utf8(name_bytes).ok().map(str::to_owned);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Key & wire helpers
// ---------------------------------------------------------------------------

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| anyhow::anyhow!("base64 decode failed: {e}"))
}

fn parse_x25519_private_key(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() == 32 {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(bytes);
        return Ok(sk);
    }
    // Support standard PKCS#8 v1 DER wrapping for X25519 (48 bytes: 16-byte header + 32-byte key).
    const PKCS8_X25519_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
        0x20,
    ];
    if bytes.len() == 48 && bytes[..16] == PKCS8_X25519_PREFIX {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&bytes[16..48]);
        return Ok(sk);
    }
    bail!(
        "unsupported X25519 private key length: {} (expected 32 raw bytes or 48-byte PKCS#8 DER)",
        bytes.len()
    )
}

fn derive_x25519_public_key(sk: &[u8; 32]) -> Result<[u8; 32]> {
    let priv_key = PrivateKey::from_private_key(&X25519, sk)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("failed to derive X25519 public key"))?;
    let mut pk = [0u8; 32];
    pk.copy_from_slice(pub_key.as_ref());
    Ok(pk)
}

fn read_u8(buf: &mut &[u8]) -> Result<u8> {
    ensure!(!buf.is_empty(), "unexpected EOF reading u8");
    let v = buf[0];
    *buf = &buf[1..];
    Ok(v)
}

fn read_u16(buf: &mut &[u8]) -> Result<u16> {
    ensure!(buf.len() >= 2, "unexpected EOF reading u16");
    let v = u16::from_be_bytes([buf[0], buf[1]]);
    *buf = &buf[2..];
    Ok(v)
}

fn read_u8_vec<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(read_u8(buf)?);
    ensure!(buf.len() >= len, "unexpected EOF reading u8-prefixed vec");
    let slice = &buf[..len];
    *buf = &buf[len..];
    Ok(slice)
}

fn read_u16_vec<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(read_u16(buf)?);
    ensure!(buf.len() >= len, "unexpected EOF reading u16-prefixed vec");
    let slice = &buf[..len];
    *buf = &buf[len..];
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> ([u8; 32], [u8; 32]) {
        let sk = [0x42u8; 32];
        let pk = derive_x25519_public_key(&sk).expect("derive public key");
        (sk, pk)
    }

    fn build_test_ech_config(config_id: u8, pk: &[u8; 32], public_name: &str) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(config_id);
        contents.extend_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&(pk.len() as u16).to_be_bytes());
        contents.extend_from_slice(pk);
        // 2 cipher suites: AES-128-GCM and ChaCha20Poly1305
        contents.extend_from_slice(&8u16.to_be_bytes());
        contents.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        contents.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&AEAD_CHACHA20_POLY1305.to_be_bytes());
        contents.push(64); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

        let mut ech_cfg = Vec::with_capacity(4 + contents.len());
        ech_cfg.extend_from_slice(&ECH_VERSION.to_be_bytes());
        ech_cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&contents);
        ech_cfg
    }

    fn build_test_ech_config_list(configs: &[Vec<u8>]) -> Vec<u8> {
        let total: usize = configs.iter().map(Vec::len).sum();
        let mut out = Vec::with_capacity(2 + total);
        out.extend_from_slice(&(total as u16).to_be_bytes());
        for c in configs {
            out.extend_from_slice(c);
        }
        out
    }

    /// Test-only HPKE Base-mode single-shot seal (`SealBase`).
    fn hpke_seal_single_shot(
        pk_r: &[u8; 32],
        suite: HpkeCipherSuite,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let eph_sk_bytes = [0x11u8; 32];
        let eph_priv = PrivateKey::from_private_key(&X25519, &eph_sk_bytes).unwrap();
        let enc = eph_priv.compute_public_key().unwrap().as_ref().to_vec();
        let peer_pub = UnparsedPublicKey::new(&X25519, pk_r);
        let dh = agreement::agree(&eph_priv, &peer_pub, (), |s| Ok(s.to_vec())).unwrap();

        let mut kem_context = [0u8; 64];
        kem_context[..32].copy_from_slice(&enc);
        kem_context[32..].copy_from_slice(pk_r);

        let suite_id = kem_suite_id();
        let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", &dh);
        let shared =
            labeled_expand(&suite_id, &eae_prk, b"shared_secret", &kem_context, 32).unwrap();
        let mut shared_arr = [0u8; 32];
        shared_arr.copy_from_slice(&shared);

        let (key_bytes, nonce_bytes) = hpke_key_schedule_base(suite, &shared_arr, info).unwrap();
        let alg = match suite.aead_id {
            AEAD_AES_128_GCM => &AES_128_GCM,
            AEAD_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
            _ => unreachable!(),
        };
        let key = LessSafeKey::new(UnboundKey::new(alg, &key_bytes).unwrap());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ct = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut ct)
            .unwrap();
        (enc, ct)
    }

    fn build_sni_ext(host: &str) -> Vec<u8> {
        let mut list = Vec::new();
        list.push(0u8); // host_name
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
        let mut ext = Vec::new();
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        ext
    }

    fn build_client_hello_body(session_id: &[u8], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null
        let ext_len: usize = exts.iter().map(|(_, d)| 4 + d.len()).sum();
        body.extend_from_slice(&(ext_len as u16).to_be_bytes());
        for (ty, data) in exts {
            body.extend_from_slice(&ty.to_be_bytes());
            body.extend_from_slice(&(data.len() as u16).to_be_bytes());
            body.extend_from_slice(data);
        }
        body
    }

    #[test]
    fn ech_config_list_parse_and_lookup() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "public.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);

        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        assert_eq!(server_cfg.public_name(), "public.example.com");
        assert!(server_cfg.lookup_config(7).is_some());
        assert!(server_cfg.lookup_config(99).is_none());
        assert_eq!(server_cfg.ech_config_list_bytes(), list);

        // Base64 constructor round-trip
        let b64_cfg =
            EchServerConfig::from_base64(&STANDARD.encode(&list), &STANDARD.encode(sk)).unwrap();
        assert_eq!(b64_cfg.public_name(), "public.example.com");
    }

    #[test]
    fn hpke_seal_open_roundtrip_aes128_and_chacha20() {
        let (sk, pk) = test_keypair();
        for aead_id in [AEAD_AES_128_GCM, AEAD_CHACHA20_POLY1305] {
            let suite = HpkeCipherSuite {
                kdf_id: KDF_HKDF_SHA256,
                aead_id,
            };
            let info = b"tls ech\0test-config";
            let aad = b"client-hello-outer-aad";
            let pt = b"encoded-client-hello-inner-payload";
            let (enc, ct) = hpke_seal_single_shot(&pk, suite, info, aad, pt);
            let opened = hpke_open_single_shot(&sk, &pk, suite, &enc, info, aad, &ct).unwrap();
            assert_eq!(opened, pt);

            // Tampered AAD must fail
            assert!(hpke_open_single_shot(&sk, &pk, suite, &enc, info, b"wrong-aad", &ct).is_err());
        }
    }

    #[test]
    fn client_hello_outer_to_inner_reconstruction() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(42, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };

        // Build EncodedClientHelloInner with empty session_id, inner SNI, inner ECH marker,
        // and ech_outer_extensions referencing supported_versions (0x002b) and key_share (0x0033).
        let outer_ext_refs = vec![4u8, 0x00, 0x2b, 0x00, 0x33];
        let mut encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("secret.example.com")),
                (EXT_ECH_OUTER_EXTENSIONS, outer_ext_refs),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        // Append valid zero padding
        encoded_inner.extend_from_slice(&[0u8; 16]);

        // Placeholder ECH outer extension (payload_len = encoded_inner.len() + 16 AEAD tag)
        let payload_len = encoded_inner.len() + 16;
        let build_outer_ech_ext = |enc: &[u8], payload: &[u8]| -> Vec<u8> {
            let mut ext = Vec::new();
            ext.push(ECH_TYPE_OUTER);
            ext.extend_from_slice(&suite.kdf_id.to_be_bytes());
            ext.extend_from_slice(&suite.aead_id.to_be_bytes());
            ext.push(42); // config_id
            ext.extend_from_slice(&(enc.len() as u16).to_be_bytes());
            ext.extend_from_slice(enc);
            ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext.extend_from_slice(payload);
            ext
        };

        let session_id = [0x99u8; 32];
        let supported_versions_data = vec![0x02, 0x03, 0x04];
        let key_share_data = vec![0xde, 0xad, 0xbe, 0xef];

        // First build with dummy enc/zero payload to get AAD after we know enc.
        let mut info = Vec::new();
        info.extend_from_slice(ECH_INFO_PREFIX);
        info.extend_from_slice(&raw_cfg);

        // Compute ephemeral enc deterministically via seal with dummy AAD, then seal with real AAD.
        let (enc, _) = hpke_seal_single_shot(&pk, suite, &info, b"", &encoded_inner);
        let zero_payload = vec![0u8; payload_len];
        let outer_aad = build_client_hello_body(
            &session_id,
            &[
                (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
                (0x002b, supported_versions_data.clone()),
                (0x0033, key_share_data.clone()),
                (
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(&enc, &zero_payload),
                ),
            ],
        );

        let (enc2, real_payload) =
            hpke_seal_single_shot(&pk, suite, &info, &outer_aad, &encoded_inner);
        assert_eq!(enc, enc2);

        let outer_body = build_client_hello_body(
            &session_id,
            &[
                (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
                (0x002b, supported_versions_data.clone()),
                (0x0033, key_share_data.clone()),
                (
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(&enc2, &real_payload),
                ),
            ],
        );
        let outer_record =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_body).unwrap()).unwrap();

        let outcome = server_cfg.process_client_hello(&outer_record).unwrap();
        match outcome {
            EchDecryptOutcome::Decrypted {
                inner_client_hello,
                inner_tls_record,
                inner_sni,
                config_id,
            } => {
                assert_eq!(config_id, 42);
                assert_eq!(inner_sni.as_deref(), Some("secret.example.com"));
                assert_eq!(inner_tls_record[0], 0x16);
                let parsed_inner = parse_client_hello_body(&inner_client_hello[4..]).unwrap();
                assert_eq!(parsed_inner.legacy_session_id, &session_id);
                assert!(
                    parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == 0x002b
                            && e.data == supported_versions_data.as_slice())
                );
                assert!(
                    parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == 0x0033 && e.data == key_share_data.as_slice())
                );
                assert!(
                    !parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == EXT_ECH_OUTER_EXTENSIONS)
                );
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }
    }

    #[test]
    fn grease_and_unknown_config_id_fallback() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "fallback.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        // Case 1: Unknown config_id (GREASE)
        let mut grease_ext = Vec::new();
        grease_ext.push(ECH_TYPE_OUTER);
        grease_ext.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        grease_ext.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        grease_ext.push(99); // unknown config_id
        grease_ext.extend_from_slice(&32u16.to_be_bytes());
        grease_ext.extend_from_slice(&[0x55; 32]);
        grease_ext.extend_from_slice(&48u16.to_be_bytes());
        grease_ext.extend_from_slice(&[0x77; 48]);

        let body1 =
            build_client_hello_body(&[1, 2, 3], &[(EXT_ENCRYPTED_CLIENT_HELLO, grease_ext)]);
        let rec1 =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&body1).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec1).unwrap(),
            EchDecryptOutcome::FallbackToOuter {
                public_name: "fallback.example.com".into(),
                reason: EchFallbackReason::UnknownConfigId(99),
            }
        );

        // Case 2: Matching config_id (7) but random GREASE ciphertext -> DecryptionFailed
        let mut grease_ext2 = Vec::new();
        grease_ext2.push(ECH_TYPE_OUTER);
        grease_ext2.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        grease_ext2.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        grease_ext2.push(7);
        grease_ext2.extend_from_slice(&32u16.to_be_bytes());
        grease_ext2.extend_from_slice(&[0x55; 32]);
        grease_ext2.extend_from_slice(&48u16.to_be_bytes());
        grease_ext2.extend_from_slice(&[0x77; 48]);

        let body2 =
            build_client_hello_body(&[1, 2, 3], &[(EXT_ENCRYPTED_CLIENT_HELLO, grease_ext2)]);
        let rec2 =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&body2).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec2).unwrap(),
            EchDecryptOutcome::FallbackToOuter {
                public_name: "fallback.example.com".into(),
                reason: EchFallbackReason::DecryptionFailed,
            }
        );
    }

    #[test]
    fn non_ech_client_hello_returns_not_ech() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "public.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        let body = build_client_hello_body(
            &[],
            &[(EXT_SERVER_NAME, build_sni_ext("plain.example.com"))],
        );
        let rec = wrap_tls_handshake_record(&wrap_handshake_client_hello(&body).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec).unwrap(),
            EchDecryptOutcome::NotEch
        );
    }
}
