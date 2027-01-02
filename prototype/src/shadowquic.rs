//! ShadowQUIC inbound and outbound implementation over QUIC (`quinn` 0.11).
//!
//! Implements the ShadowQUIC (0-RTT QUIC with SNI/JLS-style camouflage) wire protocol:
//! - JLS-style HMAC-SHA256 session authentication binding `username`, `password`,
//!   `server_name` (SNI), and TLS 1.3 exported keying material, verified in
//!   constant time with stealth/fallback handling for unauthenticated peers.
//! - Sunny/ShadowQUIC framing (`SQReq`): `ConnectTcp` (0x01), `AssocUdp` (0x02),
//!   `UdpDatagram` (0x03), and `KeepAlive` (0x04) with `Target` address encoding.
//! - 0-RTT QUIC handshake support and UDP-over-QUIC relay via native QUIC
//!   datagrams or unidirectional streams (`over_stream`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{
    AtomicU16, AtomicU64,
    Ordering::{self, Relaxed},
};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::hmac;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::FutureExt;
use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls as tls;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::quic::{self, Certificate, Certificates};
use crate::routing::{Host, Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::state::{Traffic, User};
use crate::udp::{self, Activity, ContextInfo, Packet as UdpPacket, until_idle};
use crate::udpmask::UdpMask;
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, canonical_address};

// ---------------------------------------------------------------------------
// Protocol Constants
// ---------------------------------------------------------------------------

/// ShadowQUIC wire protocol version.
pub const VERSION: u8 = 0x01;

/// `SQReq` command codes.
pub const CMD_CONNECT_TCP: u8 = 0x01;
pub const CMD_ASSOC_UDP: u8 = 0x02;
pub const CMD_UDP_DATAGRAM: u8 = 0x03;
pub const CMD_KEEP_ALIVE: u8 = 0x04;

/// Target address type codes (SOCKS5 / ShadowQUIC ATYP).
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// Fixed byte length of the JLS/HMAC session authentication token.
pub const AUTH_TOKEN_LEN: usize = 32;

/// TLS 1.3 exporter label for ShadowQUIC JLS session binding.
const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-shadowquic-jls";
const JLS_KEY_DOMAIN_SEP: &[u8] = b"shadowquic-jls-v1";
const DEFAULT_ALPN: &str = "h3";
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_INFLIGHT_UNI: usize = 128;
const MAX_UDP_PAYLOAD: usize = 65_507;
const MAX_UNI_FRAME_BYTES: usize = MAX_UDP_PAYLOAD + 512;
const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 20 << 20;

// ---------------------------------------------------------------------------
// Configuration Structs
// ---------------------------------------------------------------------------

/// Congestion control algorithm for ShadowQUIC connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

/// A ShadowQUIC user credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowQuicUser {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub email: String,
}

fn default_alpn() -> Vec<String> {
    vec![DEFAULT_ALPN.to_owned()]
}

fn default_zero_rtt() -> bool {
    true
}

fn default_auth_timeout_secs() -> u64 {
    3
}

fn default_max_idle_time_secs() -> u64 {
    30
}

fn default_keep_alive_secs() -> u64 {
    15
}

fn default_udp_idle_secs() -> u64 {
    60
}

fn default_max_datagram_size() -> usize {
    1350
}

/// Configuration for a ShadowQUIC inbound server.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowQuicInboundConfig {
    #[serde(default)]
    pub tag: String,
    pub addresses: Vec<SocketAddr>,
    pub users: Vec<ShadowQuicUser>,
    pub certificates: Vec<Certificate>,
    /// Expected camouflage SNI bound into JLS authentication (empty allows any cert SNI).
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub reject_unknown_sni: bool,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    /// Enable 0-RTT QUIC early data.
    #[serde(default = "default_zero_rtt")]
    pub zero_rtt: bool,
    /// Relay UDP packets over QUIC unidirectional streams instead of QUIC datagrams.
    #[serde(default)]
    pub over_stream: bool,
    /// Optional stealth fallback address for unauthenticated probes.
    #[serde(default)]
    pub fallback: Option<SocketAddr>,
    #[serde(default = "default_auth_timeout_secs")]
    pub auth_timeout_secs: u64,
    #[serde(default = "default_max_idle_time_secs")]
    pub max_idle_time_secs: u64,
    #[serde(default = "default_udp_idle_secs")]
    pub udp_idle_secs: u64,
    #[serde(default = "default_max_datagram_size")]
    pub max_datagram_size: usize,
    #[serde(default)]
    pub sockopt: crate::config::SocketOptions,
    #[serde(default)]
    pub sniffing: Sniffing,
}

/// Configuration for a ShadowQUIC outbound client.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShadowQuicOutboundConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Camouflage SNI (defaults to `server` when empty).
    #[serde(default)]
    pub server_name: String,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    /// Enable 0-RTT QUIC early data.
    #[serde(default = "default_zero_rtt")]
    pub zero_rtt: bool,
    /// Relay UDP packets over QUIC unidirectional streams instead of QUIC datagrams.
    #[serde(default)]
    pub over_stream: bool,
    #[serde(default = "default_keep_alive_secs")]
    pub keep_alive_secs: u64,
    #[serde(default = "default_max_idle_time_secs")]
    pub max_idle_time_secs: u64,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub pinned_sha256: Vec<[u8; 32]>,
    #[serde(default)]
    pub mark: u32,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub strategy: crate::address::Strategy,
}

impl ShadowQuicOutboundConfig {
    /// Target host and port for DNS resolution.
    pub fn target(&self) -> Result<Target> {
        ensure!(self.port != 0, "ShadowQUIC outbound port must be non-zero");
        if let Ok(ip) = self.server.parse::<IpAddr>() {
            return Ok(Target::socket(SocketAddr::new(ip, self.port)));
        }
        let domain = crate::routing::validate_domain(&self.server)?.to_ascii_lowercase();
        Ok(Target {
            host: Host::Name(domain),
            port: self.port,
        })
    }

    /// Camouflage SNI server name (falls back to `server`).
    pub fn sni(&self) -> &str {
        if self.server_name.is_empty() {
            &self.server
        } else {
            &self.server_name
        }
    }
}

// ---------------------------------------------------------------------------
// JLS-Style Session Authentication
// ---------------------------------------------------------------------------

/// Derives the 32-byte JLS-style identity key binding `username`, `password`,
/// and camouflage `server_name` via HMAC-SHA256.
pub fn derive_jls_key(username: &str, password: &str, server_name: &str) -> [u8; AUTH_TOKEN_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, password.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(JLS_KEY_DOMAIN_SEP);
    ctx.update(&[0]);
    ctx.update(username.as_bytes());
    ctx.update(&[0]);
    ctx.update(server_name.to_ascii_lowercase().as_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; AUTH_TOKEN_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Derives a 32-byte ShadowQUIC session authentication token from a TLS exporter
/// secret (or test secret) and JLS credentials (`username`, `password`, `server_name`).
pub fn derive_session_token(
    exporter_secret: &[u8],
    username: &str,
    password: &str,
    server_name: &str,
) -> [u8; AUTH_TOKEN_LEN] {
    let jls_key = derive_jls_key(username, password, server_name);
    let key = hmac::Key::new(hmac::HMAC_SHA256, &jls_key);
    let tag = hmac::sign(&key, exporter_secret);
    let mut out = [0u8; AUTH_TOKEN_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Exports TLS 1.3 keying material from a QUIC connection and derives the
/// ShadowQUIC JLS session authentication token.
pub fn export_session_token(
    connection: &quinn::Connection,
    username: &str,
    password: &str,
    server_name: &str,
) -> Result<[u8; AUTH_TOKEN_LEN]> {
    let mut exporter_secret = [0u8; AUTH_TOKEN_LEN];
    let normalized_sni = server_name.to_ascii_lowercase();
    connection
        .export_keying_material(
            &mut exporter_secret,
            TLS_EXPORTER_LABEL,
            normalized_sni.as_bytes(),
        )
        .map_err(|_| anyhow::anyhow!("failed to export ShadowQUIC TLS keying material"))?;
    Ok(derive_session_token(
        &exporter_secret,
        username,
        password,
        &normalized_sni,
    ))
}

/// Constant-time verification of a 32-byte ShadowQUIC session authentication token.
pub fn verify_session_token(
    expected: &[u8; AUTH_TOKEN_LEN],
    received: &[u8; AUTH_TOKEN_LEN],
) -> bool {
    bool::from(expected.ct_eq(received))
}

/// Initial session authentication frame sent on a unidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SQAuth {
    pub username: String,
    pub token: [u8; AUTH_TOKEN_LEN],
}

impl SQAuth {
    /// Encodes the authentication frame: `version(1) + ulen(1) + username + token(32)`.
    pub fn encode(&self) -> Result<Bytes> {
        ensure!(
            !self.username.is_empty() && self.username.len() <= usize::from(u8::MAX),
            "ShadowQUIC username length out of range: {}",
            self.username.len()
        );
        let mut buf = BytesMut::with_capacity(2 + self.username.len() + AUTH_TOKEN_LEN);
        buf.put_u8(VERSION);
        buf.put_u8(self.username.len() as u8);
        buf.put_slice(self.username.as_bytes());
        buf.put_slice(&self.token);
        Ok(buf.freeze())
    }

    /// Reads an authentication frame from an `AsyncRead` stream.
    pub async fn read_from(reader: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let mut head = [0u8; 2];
        reader.read_exact(&mut head).await?;
        ensure!(
            head[0] == VERSION,
            "unsupported ShadowQUIC auth version: 0x{:02x}",
            head[0]
        );
        let ulen = usize::from(head[1]);
        ensure!(ulen > 0, "empty ShadowQUIC username");
        let mut ubuf = vec![0u8; ulen];
        reader.read_exact(&mut ubuf).await?;
        let username = String::from_utf8(ubuf).context("invalid UTF-8 in ShadowQUIC username")?;
        let mut token = [0u8; AUTH_TOKEN_LEN];
        reader.read_exact(&mut token).await?;
        Ok(Self { username, token })
    }
}

// ---------------------------------------------------------------------------
// Wire Codec: Target Address & SQReq Framing
// ---------------------------------------------------------------------------

/// Encoded byte length of a `Target` on the ShadowQUIC wire.
pub fn encoded_target_len(target: &Target) -> usize {
    match &target.host {
        Host::Ip(IpAddr::V4(_)) => 1 + 4 + 2,
        Host::Ip(IpAddr::V6(_)) => 1 + 16 + 2,
        Host::Name(name) => 1 + 1 + name.len() + 2,
    }
}

/// Encodes a `Target` into `buf` using ShadowQUIC ATYP framing.
pub fn encode_target(target: &Target, buf: &mut impl BufMut) -> Result<()> {
    ensure!(target.port != 0, "ShadowQUIC target port must be non-zero");
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            buf.put_u8(ATYP_IPV4);
            buf.put_slice(&ip.octets());
            buf.put_u16(target.port);
        }
        Host::Ip(IpAddr::V6(ip)) => {
            buf.put_u8(ATYP_IPV6);
            buf.put_slice(&ip.octets());
            buf.put_u16(target.port);
        }
        Host::Name(domain) => {
            ensure!(
                !domain.is_empty() && domain.len() <= usize::from(u8::MAX),
                "ShadowQUIC domain length out of range: {}",
                domain.len()
            );
            buf.put_u8(ATYP_DOMAIN);
            buf.put_u8(domain.len() as u8);
            buf.put_slice(domain.as_bytes());
            buf.put_u16(target.port);
        }
    }
    Ok(())
}

/// Decodes a `Target` from a byte slice, returning `(target, consumed_bytes)`.
pub fn decode_target_slice(data: &[u8]) -> Result<(Target, usize)> {
    let &atyp = data.first().context("truncated ShadowQUIC address type")?;
    match atyp {
        ATYP_IPV4 => {
            ensure!(data.len() >= 7, "truncated ShadowQUIC IPv4 target");
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok((Target::socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        ATYP_DOMAIN => {
            let &len = data.get(1).context("truncated ShadowQUIC domain length")?;
            let len = usize::from(len);
            ensure!(len > 0, "empty ShadowQUIC domain");
            let end = 2 + len + 2;
            ensure!(data.len() >= end, "truncated ShadowQUIC domain target");
            let raw = std::str::from_utf8(&data[2..2 + len])
                .context("invalid UTF-8 in ShadowQUIC domain")?;
            let domain = crate::routing::validate_domain(raw)?.to_ascii_lowercase();
            let port = u16::from_be_bytes([data[2 + len], data[2 + len + 1]]);
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok((
                Target {
                    host: Host::Name(domain),
                    port,
                },
                end,
            ))
        }
        ATYP_IPV6 => {
            ensure!(data.len() >= 19, "truncated ShadowQUIC IPv6 target");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok((Target::socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => bail!("unsupported ShadowQUIC address type: 0x{other:02x}"),
    }
}

/// Reads a `Target` from an `AsyncRead` stream.
pub async fn read_target_from(reader: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let atyp = reader.read_u8().await?;
    match atyp {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok(Target::socket(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            ensure!(len > 0, "empty ShadowQUIC domain");
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let raw = String::from_utf8(buf).context("invalid UTF-8 in ShadowQUIC domain")?;
            let domain = crate::routing::validate_domain(&raw)?.to_ascii_lowercase();
            let port = reader.read_u16().await?;
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok(Target {
                host: Host::Name(domain),
                port,
            })
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            ensure!(port != 0, "ShadowQUIC target port must be non-zero");
            Ok(Target::socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        other => bail!("unsupported ShadowQUIC address type: 0x{other:02x}"),
    }
}

/// Sunny/ShadowQUIC request and datagram framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SQReq {
    /// Open a proxied TCP stream to `target` over a QUIC bidirectional stream.
    ConnectTcp { target: Target },
    /// Associate a UDP session ID.
    AssocUdp { assoc_id: u16 },
    /// Relay a single UDP datagram for `assoc_id` to/from `target`.
    UdpDatagram {
        assoc_id: u16,
        target: Target,
        payload: Bytes,
    },
    /// Keep-alive probe.
    KeepAlive,
}

impl SQReq {
    /// Exact encoded byte length on the wire.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::ConnectTcp { target } => 2 + encoded_target_len(target),
            Self::AssocUdp { .. } => 4,
            Self::UdpDatagram {
                target, payload, ..
            } => 4 + encoded_target_len(target) + 2 + payload.len(),
            Self::KeepAlive => 2,
        }
    }

    /// Encodes the request into a `Bytes` buffer.
    pub fn encode(&self) -> Result<Bytes> {
        let mut buf = BytesMut::with_capacity(self.encoded_len());
        self.encode_into(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Encodes the request into `buf`.
    pub fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        buf.put_u8(VERSION);
        match self {
            Self::ConnectTcp { target } => {
                buf.put_u8(CMD_CONNECT_TCP);
                encode_target(target, buf)?;
            }
            Self::AssocUdp { assoc_id } => {
                buf.put_u8(CMD_ASSOC_UDP);
                buf.put_u16(*assoc_id);
            }
            Self::UdpDatagram {
                assoc_id,
                target,
                payload,
            } => {
                ensure!(
                    payload.len() <= MAX_UDP_PAYLOAD,
                    "ShadowQUIC UDP payload too large: {} bytes",
                    payload.len()
                );
                let len = u16::try_from(payload.len()).context("UDP payload exceeds u16::MAX")?;
                buf.put_u8(CMD_UDP_DATAGRAM);
                buf.put_u16(*assoc_id);
                encode_target(target, buf)?;
                buf.put_u16(len);
                buf.put_slice(payload);
            }
            Self::KeepAlive => {
                buf.put_u8(CMD_KEEP_ALIVE);
            }
        }
        Ok(())
    }

    /// Decodes a request from a byte slice, returning `(request, consumed_bytes)`.
    pub fn decode_slice(data: &[u8]) -> Result<(Self, usize)> {
        ensure!(data.len() >= 2, "truncated ShadowQUIC request header");
        ensure!(
            data[0] == VERSION,
            "unsupported ShadowQUIC version: 0x{:02x}",
            data[0]
        );
        match data[1] {
            CMD_CONNECT_TCP => {
                let (target, tlen) = decode_target_slice(&data[2..])?;
                Ok((Self::ConnectTcp { target }, 2 + tlen))
            }
            CMD_ASSOC_UDP => {
                ensure!(data.len() >= 4, "truncated ShadowQUIC AssocUdp");
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                Ok((Self::AssocUdp { assoc_id }, 4))
            }
            CMD_UDP_DATAGRAM => {
                ensure!(data.len() >= 4, "truncated ShadowQUIC UdpDatagram header");
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                let (target, tlen) = decode_target_slice(&data[4..])?;
                let len_offset = 4 + tlen;
                ensure!(
                    data.len() >= len_offset + 2,
                    "truncated ShadowQUIC UdpDatagram payload length"
                );
                let payload_len =
                    usize::from(u16::from_be_bytes([data[len_offset], data[len_offset + 1]]));
                let payload_start = len_offset + 2;
                let payload_end = payload_start + payload_len;
                ensure!(
                    data.len() >= payload_end,
                    "truncated ShadowQUIC UdpDatagram payload: expected {payload_len} bytes, have {}",
                    data.len().saturating_sub(payload_start)
                );
                let payload = Bytes::copy_from_slice(&data[payload_start..payload_end]);
                Ok((
                    Self::UdpDatagram {
                        assoc_id,
                        target,
                        payload,
                    },
                    payload_end,
                ))
            }
            CMD_KEEP_ALIVE => Ok((Self::KeepAlive, 2)),
            other => bail!("unknown ShadowQUIC command: 0x{other:02x}"),
        }
    }

    /// Zero-copy decode of a request from a `Bytes` buffer (e.g. a QUIC datagram),
    /// slicing the UDP payload directly out of `data` instead of copying.
    pub fn decode_bytes(data: Bytes) -> Result<(Self, usize)> {
        ensure!(data.len() >= 2, "truncated ShadowQUIC request header");
        ensure!(
            data[0] == VERSION,
            "unsupported ShadowQUIC version: 0x{:02x}",
            data[0]
        );
        match data[1] {
            CMD_UDP_DATAGRAM => {
                ensure!(data.len() >= 4, "truncated ShadowQUIC UdpDatagram header");
                let assoc_id = u16::from_be_bytes([data[2], data[3]]);
                let (target, tlen) = decode_target_slice(&data[4..])?;
                let len_offset = 4 + tlen;
                ensure!(
                    data.len() >= len_offset + 2,
                    "truncated ShadowQUIC UdpDatagram payload length"
                );
                let payload_len =
                    usize::from(u16::from_be_bytes([data[len_offset], data[len_offset + 1]]));
                let payload_start = len_offset + 2;
                let payload_end = payload_start + payload_len;
                ensure!(
                    data.len() >= payload_end,
                    "truncated ShadowQUIC UdpDatagram payload: expected {payload_len} bytes, have {}",
                    data.len().saturating_sub(payload_start)
                );
                let payload = data.slice(payload_start..payload_end);
                Ok((
                    Self::UdpDatagram {
                        assoc_id,
                        target,
                        payload,
                    },
                    payload_end,
                ))
            }
            _ => Self::decode_slice(&data),
        }
    }

    /// Reads a request from an `AsyncRead` stream.
    pub async fn read_from(reader: &mut (impl AsyncRead + Unpin)) -> Result<Self> {
        let mut head = [0u8; 2];
        reader.read_exact(&mut head).await?;
        ensure!(
            head[0] == VERSION,
            "unsupported ShadowQUIC version: 0x{:02x}",
            head[0]
        );
        match head[1] {
            CMD_CONNECT_TCP => {
                let target = read_target_from(reader).await?;
                Ok(Self::ConnectTcp { target })
            }
            CMD_ASSOC_UDP => {
                let assoc_id = reader.read_u16().await?;
                Ok(Self::AssocUdp { assoc_id })
            }
            CMD_UDP_DATAGRAM => {
                let assoc_id = reader.read_u16().await?;
                let target = read_target_from(reader).await?;
                let payload_len = usize::from(reader.read_u16().await?);
                let mut payload = vec![0u8; payload_len];
                reader.read_exact(&mut payload).await?;
                Ok(Self::UdpDatagram {
                    assoc_id,
                    target,
                    payload: Bytes::from(payload),
                })
            }
            CMD_KEEP_ALIVE => Ok(Self::KeepAlive),
            other => bail!("unknown ShadowQUIC command: 0x{other:02x}"),
        }
    }
}

/// Encodes a `UdpDatagram` frame directly into one pre-sized `BytesMut`
/// without cloning `Target` or wrapping `payload` in `SQReq`.
fn encode_udp_datagram(assoc_id: u16, target: &Target, payload: &[u8]) -> Result<Bytes> {
    ensure!(
        payload.len() <= MAX_UDP_PAYLOAD,
        "ShadowQUIC UDP payload too large: {} bytes",
        payload.len()
    );
    let len = u16::try_from(payload.len()).context("UDP payload exceeds u16::MAX")?;
    let mut buf = BytesMut::with_capacity(4 + encoded_target_len(target) + 2 + payload.len());
    buf.put_u8(VERSION);
    buf.put_u8(CMD_UDP_DATAGRAM);
    buf.put_u16(assoc_id);
    encode_target(target, &mut buf)?;
    buf.put_u16(len);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Result of a non-blocking single-poll probe on a QUIC unidirectional stream.
enum UniProbe<T> {
    Ready(T),
    NeedMore(Option<Bytes>),
    Closed,
}

/// Attempts a non-blocking single-poll read of a complete `SQReq` from `recv`.
fn try_read_uni_req(recv: &mut quinn::RecvStream) -> UniProbe<SQReq> {
    match std::pin::pin!(recv.read_chunk(MAX_UNI_FRAME_BYTES, true)).now_or_never() {
        Some(Ok(Some(chunk))) => match SQReq::decode_bytes(chunk.bytes.clone()) {
            Ok((req, _)) => UniProbe::Ready(req),
            Err(_) => UniProbe::NeedMore(Some(chunk.bytes)),
        },
        Some(Ok(None)) | Some(Err(_)) => UniProbe::Closed,
        None => UniProbe::NeedMore(None),
    }
}

/// Reads an `SQReq` from a QUIC unidirectional stream, continuing from a
/// partial `prefix` chunk if one was already pulled during the non-blocking probe.
async fn read_uni_req(recv: &mut quinn::RecvStream, prefix: Option<Bytes>) -> Result<SQReq> {
    let first = match prefix {
        Some(bytes) => bytes,
        None => {
            let Some(chunk) = recv.read_chunk(MAX_UNI_FRAME_BYTES, true).await? else {
                bail!("unexpected EOF on ShadowQUIC unidirectional stream");
            };
            if let Ok((req, _)) = SQReq::decode_bytes(chunk.bytes.clone()) {
                return Ok(req);
            }
            chunk.bytes
        }
    };
    let mut chained = AsyncReadExt::chain(
        std::io::Cursor::new(first),
        BufReader::with_capacity(2048, recv),
    );
    SQReq::read_from(&mut chained).await
}

// ---------------------------------------------------------------------------
// QUIC Transport & TLS Helpers
// ---------------------------------------------------------------------------

fn build_transport_config(
    congestion: CongestionControl,
    max_idle_secs: u64,
) -> Result<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(CONNECTION_WINDOW))
        .send_window(u64::from(CONNECTION_WINDOW))
        .max_idle_timeout(Some(Duration::from_secs(max_idle_secs.max(4)).try_into()?))
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(1024u32.into())
        .datagram_receive_buffer_size(Some(2 << 20))
        .datagram_send_buffer_size(2 << 20);

    match congestion {
        CongestionControl::Bbr => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        CongestionControl::Cubic => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        CongestionControl::NewReno => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
    }
    Ok(transport)
}

fn build_server_config(
    certificates: Arc<Certificates>,
    alpn: &[String],
    congestion: CongestionControl,
    max_idle_secs: u64,
    zero_rtt: bool,
) -> Result<quinn::ServerConfig> {
    let provider = quic::provider();
    let mut crypto = tls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    crypto.alpn_protocols = if alpn.is_empty() {
        vec![DEFAULT_ALPN.as_bytes().to_vec()]
    } else {
        alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    crypto.max_early_data_size = if zero_rtt { u32::MAX } else { 0 };

    let transport = build_transport_config(congestion, max_idle_secs)?;
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[derive(Debug)]
struct InsecureVerifier {
    algorithms: tls::crypto::WebPkiSupportedAlgorithms,
}

impl tls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tls::pki_types::CertificateDer<'_>,
        _intermediates: &[tls::pki_types::CertificateDer<'_>],
        _server_name: &tls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tls::pki_types::UnixTime,
    ) -> std::result::Result<tls::client::danger::ServerCertVerified, tls::Error> {
        Ok(tls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tls::pki_types::CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tls::pki_types::CertificateDer<'_>,
        dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        tls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<tls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn build_client_config(config: &ShadowQuicOutboundConfig) -> Result<quinn::ClientConfig> {
    let alpn_list: Vec<Vec<u8>> = if config.alpn.is_empty() {
        vec![DEFAULT_ALPN.as_bytes().to_vec()]
    } else {
        config.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let quic_crypto: Arc<QuicClientConfig> = if config.allow_insecure {
        let provider = quic::provider();
        let algorithms = provider.signature_verification_algorithms;
        let mut tls_cfg = tls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&tls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier { algorithms }))
            .with_no_client_auth();
        tls_cfg.alpn_protocols = alpn_list;
        tls_cfg.enable_early_data = config.zero_rtt;
        Arc::new(QuicClientConfig::try_from(tls_cfg)?)
    } else {
        let alpn_first = alpn_list
            .first()
            .map(Vec::as_slice)
            .unwrap_or(DEFAULT_ALPN.as_bytes());
        quic::client_crypto(config.pinned_sha256.clone(), || Ok(Vec::new()), alpn_first)?
    };

    let transport = build_transport_config(config.congestion_control, config.max_idle_time_secs)?;
    let mut client_cfg = quinn::ClientConfig::new(quic_crypto);
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

// ---------------------------------------------------------------------------
// ShadowQUIC Inbound Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RegisteredUser {
    username: String,
    password: String,
    id: Uuid,
    user: User,
}

/// ShadowQUIC inbound server.
pub struct ShadowQuicInbound {
    pub tag: String,
    pub addresses: Vec<SocketAddr>,
    pub socket_options: crate::config::SocketOptions,
    pub sniffing: Sniffing,
    users: Arc<RwLock<HashMap<String, RegisteredUser>>>,
    certificates: Arc<Certificates>,
    server_name: String,
    alpn: Vec<String>,
    congestion_control: CongestionControl,
    zero_rtt: bool,
    over_stream: bool,
    fallback: Option<SocketAddr>,
    auth_timeout: Duration,
    max_idle_time_secs: u64,
    udp_idle: Duration,
    max_datagram_size: usize,
    udp_mask: UdpMask,
}

impl ShadowQuicInbound {
    /// Creates a new `ShadowQuicInbound` from a parsed `ShadowQuicInboundConfig`.
    pub fn new(config: ShadowQuicInboundConfig) -> Result<Self> {
        ensure!(
            !config.addresses.is_empty(),
            "ShadowQUIC inbound without listen addresses"
        );
        ensure!(!config.users.is_empty(), "ShadowQUIC inbound without users");
        let certificates = Certificates::new(config.certificates, config.reject_unknown_sni)?;
        let mut users = HashMap::with_capacity(config.users.len());
        for u in config.users {
            ensure!(
                !u.username.is_empty(),
                "ShadowQUIC username must not be empty"
            );
            let email = if u.email.is_empty() {
                u.username.clone()
            } else {
                u.email
            };
            let user = User::new(email, "")?;
            let id = Uuid::new_v4();
            ensure!(
                users
                    .insert(
                        u.username.clone(),
                        RegisteredUser {
                            username: u.username.clone(),
                            password: u.password,
                            id,
                            user,
                        },
                    )
                    .is_none(),
                "duplicate ShadowQUIC username: {}",
                u.username
            );
        }
        Ok(Self {
            tag: config.tag,
            addresses: config.addresses,
            socket_options: config.sockopt,
            sniffing: config.sniffing,
            users: Arc::new(RwLock::new(users)),
            certificates: Arc::new(certificates),
            server_name: config.server_name.to_ascii_lowercase(),
            alpn: config.alpn,
            congestion_control: config.congestion_control,
            zero_rtt: config.zero_rtt,
            over_stream: config.over_stream,
            fallback: config.fallback,
            auth_timeout: Duration::from_secs(config.auth_timeout_secs.max(1)),
            max_idle_time_secs: config.max_idle_time_secs.max(4),
            udp_idle: Duration::from_secs(config.udp_idle_secs.max(2)),
            max_datagram_size: config.max_datagram_size.max(512),
            udp_mask: UdpMask::default(),
        })
    }

    /// Parses a JSON inbound configuration into `ShadowQuicInbound`.
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let config: ShadowQuicInboundConfig =
            serde_json::from_value(value).context("invalid ShadowQUIC inbound configuration")?;
        Self::new(config)
    }

    /// Binds a QUIC endpoint on `address`.
    pub fn bind_endpoint(&self, address: SocketAddr) -> Result<quinn::Endpoint> {
        let server_cfg = build_server_config(
            self.certificates.clone(),
            &self.alpn,
            self.congestion_control,
            self.max_idle_time_secs,
            self.zero_rtt,
        )?;
        quic::listen_with(
            address,
            server_cfg,
            &self.udp_mask,
            self.socket_options.mark as u32,
            &self.socket_options.interface,
            self.socket_options.v6only,
        )
    }

    /// Starts accepting connections on the bound endpoints.
    pub fn start_bound(
        self: &Arc<Self>,
        endpoints: &[quinn::Endpoint],
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let mut handles = Vec::new();
        for endpoint in endpoints {
            let endpoint = endpoint.clone();
            let inbound = self.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            let shutdown = shutdown.clone();
            handles.push(tokio::spawn(async move {
                crate::log::info(
                    "proxy/shadowquic/inbound",
                    &format!(
                        "listening UDP on {} [{}]",
                        endpoint.local_addr()?,
                        crate::state::display_tag(&inbound.tag)
                    ),
                );
                let slots = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_CONNECTIONS));
                let counters = traffic.metrics.inbound_counters(&inbound.tag, "shadowquic");
                let mut shutdown = crate::inbound_pipeline::ShutdownToken::new(shutdown);
                loop {
                    let incoming = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        next = endpoint.accept() => {
                            let Some(incoming) = next else {
                                break;
                            };
                            incoming
                        }
                    };
                    let peer = canonical_address(incoming.remote_address());
                    if crate::tblocker::registry().is_ip_banned(peer.ip()) {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let active = traffic.metrics.track_connection(&counters);
                    let (inbound, backend, traffic) =
                        (inbound.clone(), backend.clone(), traffic.clone());
                    let listener = canonical_address(endpoint.local_addr()?);
                    tokio::spawn(async move {
                        let _slot = slot;
                        let _active = active;
                        let tag = inbound.tag.clone();
                        if let Err(error) =
                            handle_inbound_connection(incoming, listener, inbound, backend, traffic)
                                .await
                        {
                            crate::inbound_pipeline::log_inbound_error(
                                &tag,
                                "shadowquic",
                                Some(peer),
                                "session",
                                &error,
                            );
                        }
                    });
                }
                bail!("ShadowQUIC endpoint closed")
            }));
        }
        handles
    }

    fn authenticate_user(
        &self,
        connection: &quinn::Connection,
        auth: &SQAuth,
    ) -> Option<RegisteredUser> {
        let user = self.users.read().ok()?.get(&auth.username)?.clone();
        let expected = export_session_token(
            connection,
            &user.username,
            &user.password,
            &self.server_name,
        )
        .ok()?;
        verify_session_token(&expected, &auth.token).then_some(user)
    }
}

struct InboundSession {
    user: RegisteredUser,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: Arc<ShadowQuicInbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
}

impl InboundSession {
    fn flow(&self) -> Flow<'_> {
        Flow {
            inbound: &self.inbound.tag,
            email: &self.user.user.email,
            id: self.user.id,
            route: 0,
            peer: self.peer,
            listener: self.listener,
        }
    }
}

async fn handle_inbound_connection(
    incoming: quinn::Incoming,
    listener: SocketAddr,
    inbound: Arc<ShadowQuicInbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let connecting = incoming.accept()?;
    let connection = if inbound.zero_rtt {
        match connecting.into_0rtt() {
            Ok((conn, _zero_rtt_accepted)) => conn,
            Err(connecting) => timeout(CONNECT_TIMEOUT, connecting).await??,
        }
    } else {
        timeout(CONNECT_TIMEOUT, connecting).await??
    };
    let peer = canonical_address(connection.remote_address());

    // Authenticate via JLS-style session token on the initial unidirectional stream.
    let auth_result = timeout(inbound.auth_timeout, async {
        let mut recv = connection.accept_uni().await?;
        let auth = SQAuth::read_from(&mut recv).await?;
        Ok::<Option<RegisteredUser>, anyhow::Error>(inbound.authenticate_user(&connection, &auth))
    })
    .await;

    let user = match auth_result {
        Ok(Ok(Some(user))) => user,
        _ => {
            // Stealth / fallback handling: close cleanly with QUIC NO_ERROR (0)
            // without leaking protocol-specific error reasons to active probes.
            if let Some(fallback_addr) = inbound.fallback {
                crate::log::debug(
                    "proxy/shadowquic/inbound",
                    &format!(
                        "unauthenticated peer {peer}; stealth-closing (fallback {fallback_addr})"
                    ),
                );
            } else {
                crate::log::debug(
                    "proxy/shadowquic/inbound",
                    &format!("unauthenticated peer {peer}; stealth-closing"),
                );
            }
            connection.close(0u32.into(), b"");
            return Ok(());
        }
    };

    let session = Arc::new(InboundSession {
        user,
        peer,
        listener,
        inbound,
        backend,
        traffic,
    });
    let _online = session.traffic.track_online_level(
        &session.user.user.email,
        session.peer.ip(),
        session.user.user.level,
    );

    let udp_sessions: Arc<Mutex<HashMap<u16, UdpSessionHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (closed_tx, closed_rx) = watch::channel(false);

    let bi_loop = {
        let connection = connection.clone();
        let session = session.clone();
        async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    stream = connection.accept_bi() => {
                        let (send, recv) = stream?;
                        let session = session.clone();
                        streams.spawn(async move {
                            if let Err(error) = handle_inbound_tcp(send, recv, &session).await {
                                crate::log::emit(
                                    crate::log::session_level(&error),
                                    "proxy/shadowquic/inbound",
                                    &format!("TCP stream closed: {error:#}"),
                                );
                            }
                        });
                    }
                    Some(_) = streams.join_next() => {}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let uni_loop = {
        let connection = connection.clone();
        let session = session.clone();
        let udp_sessions = udp_sessions.clone();
        let closed_rx = closed_rx.clone();
        async move {
            let mut uni_tasks = JoinSet::new();
            let mut last: Option<CachedUdpSession> = None;
            loop {
                while uni_tasks.len() >= MAX_INFLIGHT_UNI {
                    let _ = uni_tasks.join_next().await;
                }
                let mut recv = if uni_tasks.is_empty() {
                    connection.accept_uni().await?
                } else {
                    tokio::select! {
                        stream = connection.accept_uni() => stream?,
                        Some(_) = uni_tasks.join_next() => continue,
                    }
                };
                match try_read_uni_req(&mut recv) {
                    UniProbe::Ready(req) => {
                        handle_inbound_uni_req(
                            req,
                            &connection,
                            &session,
                            &udp_sessions,
                            &closed_rx,
                            Some(&mut last),
                        );
                    }
                    UniProbe::Closed => {}
                    UniProbe::NeedMore(prefix) => {
                        let connection = connection.clone();
                        let session = session.clone();
                        let udp_sessions = udp_sessions.clone();
                        let closed_rx = closed_rx.clone();
                        uni_tasks.spawn(async move {
                            let Ok(Ok(req)) =
                                timeout(Duration::from_secs(5), read_uni_req(&mut recv, prefix))
                                    .await
                            else {
                                return;
                            };
                            handle_inbound_uni_req(
                                req,
                                &connection,
                                &session,
                                &udp_sessions,
                                &closed_rx,
                                None,
                            );
                        });
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let dgram_loop = {
        let connection = connection.clone();
        let session = session.clone();
        let udp_sessions = udp_sessions.clone();
        let closed_rx = closed_rx.clone();
        async move {
            let mut last: Option<CachedUdpSession> = None;
            loop {
                let raw = connection.read_datagram().await?;
                let Ok((req, _)) = SQReq::decode_bytes(raw) else {
                    continue;
                };
                match req {
                    SQReq::UdpDatagram {
                        assoc_id,
                        target,
                        payload,
                    } => {
                        if let Some(cached) = &last
                            && cached.assoc_id == assoc_id
                        {
                            if let Some(tx) = cached.tx.upgrade() {
                                cached.activity.touch();
                                let _ = tx.try_send(UdpPacket {
                                    target,
                                    data: Vec::from(payload),
                                });
                                continue;
                            }
                            last = None;
                        }
                        if let Some(cached) = dispatch_inbound_udp(
                            &connection,
                            &session,
                            &udp_sessions,
                            &closed_rx,
                            assoc_id,
                            target,
                            payload,
                        ) {
                            last = Some(cached);
                        }
                    }
                    SQReq::KeepAlive | SQReq::AssocUdp { .. } | SQReq::ConnectTcp { .. } => {}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let result = tokio::select! {
        r = bi_loop => r,
        r = uni_loop => r,
        r = dgram_loop => r,
        _ = session.user.user.revoked() => Ok(()),
    };
    let _ = closed_tx.send(true);
    udp_sessions.lock().unwrap().clear();
    connection.close(0u32.into(), b"");
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::ApplicationClosed(_))
                    | Some(quinn::ConnectionError::TimedOut)
            ) =>
        {
            Ok(())
        }
        other => other,
    }
}

async fn handle_inbound_tcp(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    session: &InboundSession,
) -> Result<()> {
    let target = timeout(CONNECT_TIMEOUT, async {
        match SQReq::read_from(&mut recv).await? {
            SQReq::ConnectTcp { target } => Ok(target),
            other => bail!("expected ShadowQUIC ConnectTcp on bi-stream, got {other:?}"),
        }
    })
    .await??;

    let sniffing = &session.inbound.sniffing;
    let origin = if sniffing.enabled {
        crate::open_sniffed_tcp_level(
            &mut recv,
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
            session.user.user.level,
        )
        .await?
    } else {
        crate::open_metered_tcp_level(
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
            &Detected::default(),
            session.user.user.level,
        )
        .await?
    };

    let idle = origin.meter().policy().conn_idle_timeout();
    let (mut origin_read, mut origin_write) = origin.into_split();
    let progress = crate::half_close::Progress::default();
    let up = async {
        let mut reader = progress.reader(&mut recv);
        crate::half_close::copy(&mut reader, &mut origin_write).await?;
        let _ = origin_write.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        let mut reader = progress.reader(&mut origin_read);
        crate::half_close::copy(&mut reader, &mut send).await?;
        let _ = send.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let relay = crate::half_close::join(up, down, progress.clone());
    crate::half_close::until_idle(relay, progress.clone(), idle).await?;
    Ok(())
}

#[derive(Clone)]
struct UdpSessionHandle {
    tx: mpsc::Sender<UdpPacket>,
    activity: Arc<Activity>,
}

struct CachedUdpSession {
    assoc_id: u16,
    tx: mpsc::WeakSender<UdpPacket>,
    activity: Arc<Activity>,
}

/// Direct `udp::Replies` sink for a ShadowQUIC UDP association: encodes and
/// sends replies straight onto the QUIC connection with no channel hop.
pub(crate) struct Replies {
    connection: quinn::Connection,
    assoc_id: u16,
    over_stream: bool,
    max_size: usize,
    activity: Arc<Activity>,
}

impl Replies {
    pub(crate) async fn send(&self, pkt: UdpPacket) -> Result<(), ()> {
        self.activity.touch();
        if self.connection.close_reason().is_some() {
            return Err(());
        }
        let Ok(encoded) = encode_udp_datagram(self.assoc_id, &pkt.target, &pkt.data) else {
            return Ok(());
        };
        let dgram_limit = self
            .connection
            .max_datagram_size()
            .unwrap_or(self.max_size)
            .min(self.max_size);
        if self.over_stream || encoded.len() > dgram_limit {
            if let Ok(mut uni) = self.connection.open_uni().await {
                let _ = uni.write_all(&encoded).await;
                let _ = uni.finish();
            }
        } else {
            let _ = self.connection.send_datagram(encoded);
        }
        Ok(())
    }
}

fn handle_inbound_uni_req(
    req: SQReq,
    connection: &quinn::Connection,
    session: &Arc<InboundSession>,
    udp_sessions: &Arc<Mutex<HashMap<u16, UdpSessionHandle>>>,
    closed_rx: &watch::Receiver<bool>,
    mut last: Option<&mut Option<CachedUdpSession>>,
) {
    match req {
        SQReq::UdpDatagram {
            assoc_id,
            target,
            payload,
        } => {
            if let Some(last_slot) = last.as_deref_mut()
                && let Some(cached) = last_slot.as_ref()
                && cached.assoc_id == assoc_id
            {
                if let Some(tx) = cached.tx.upgrade() {
                    cached.activity.touch();
                    let _ = tx.try_send(UdpPacket {
                        target,
                        data: Vec::from(payload),
                    });
                    return;
                }
                *last_slot = None;
            }
            let cached = dispatch_inbound_udp(
                connection,
                session,
                udp_sessions,
                closed_rx,
                assoc_id,
                target,
                payload,
            );
            if let (Some(last_slot), Some(cached)) = (last, cached) {
                *last_slot = Some(cached);
            }
        }
        SQReq::AssocUdp { assoc_id } => {
            ensure_inbound_udp_assoc(connection, session, udp_sessions, closed_rx, assoc_id);
        }
        SQReq::KeepAlive | SQReq::ConnectTcp { .. } => {}
    }
}

fn ensure_inbound_udp_assoc(
    connection: &quinn::Connection,
    session: &Arc<InboundSession>,
    udp_sessions: &Arc<Mutex<HashMap<u16, UdpSessionHandle>>>,
    closed_rx: &watch::Receiver<bool>,
    assoc_id: u16,
) -> Option<UdpSessionHandle> {
    let mut map = udp_sessions.lock().unwrap();
    if let Some(existing) = map.get(&assoc_id) {
        return Some(existing.clone());
    }
    if map.len() >= MAX_UDP_SESSIONS {
        return None;
    }
    let (tx, rx) = mpsc::channel(64);
    let activity = Arc::new(Activity::new());
    let handle = UdpSessionHandle {
        tx: tx.clone(),
        activity: activity.clone(),
    };
    map.insert(assoc_id, handle.clone());
    let conn = connection.clone();
    let sess = session.clone();
    let map_weak: Weak<Mutex<HashMap<u16, UdpSessionHandle>>> = Arc::downgrade(udp_sessions);
    let closed = closed_rx.clone();
    let task_activity = activity.clone();
    tokio::spawn(async move {
        let _ =
            run_inbound_udp_assoc(conn, sess, assoc_id, rx, task_activity.clone(), closed).await;
        if let Some(map_ref) = map_weak.upgrade() {
            let mut map = map_ref.lock().unwrap();
            if map
                .get(&assoc_id)
                .is_some_and(|entry| Arc::ptr_eq(&entry.activity, &task_activity))
            {
                map.remove(&assoc_id);
            }
        }
    });
    Some(handle)
}

fn dispatch_inbound_udp(
    connection: &quinn::Connection,
    session: &Arc<InboundSession>,
    udp_sessions: &Arc<Mutex<HashMap<u16, UdpSessionHandle>>>,
    closed_rx: &watch::Receiver<bool>,
    assoc_id: u16,
    target: Target,
    data: Bytes,
) -> Option<CachedUdpSession> {
    let handle = ensure_inbound_udp_assoc(connection, session, udp_sessions, closed_rx, assoc_id)?;
    handle.activity.touch();
    let _ = handle.tx.try_send(UdpPacket {
        target,
        data: Vec::from(data),
    });
    Some(CachedUdpSession {
        assoc_id,
        tx: handle.tx.downgrade(),
        activity: handle.activity,
    })
}

async fn run_inbound_udp_assoc(
    connection: quinn::Connection,
    session: Arc<InboundSession>,
    assoc_id: u16,
    pkt_rx: mpsc::Receiver<UdpPacket>,
    activity: Arc<Activity>,
    mut closed: watch::Receiver<bool>,
) -> Result<()> {
    let ctx = ContextInfo {
        backend: &session.backend,
        traffic: session.traffic.clone(),
        flow: session.flow(),
        sniffing: &session.inbound.sniffing,
    };

    let idle = session.inbound.udp_idle;
    let replies = udp::Replies::ShadowQuic(Arc::new(Replies {
        connection,
        assoc_id,
        over_stream: session.inbound.over_stream,
        max_size: session.inbound.max_datagram_size,
        activity: activity.clone(),
    }));

    tokio::select! {
        _ = crate::udp::relay_packets(pkt_rx, replies, &ctx) => {}
        _ = until_idle(&activity, idle) => {}
        _ = closed.wait_for(|&c| c) => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ShadowQUIC Outbound Client
// ---------------------------------------------------------------------------

type UdpReply = (Target, Bytes);

/// Closes the QUIC connection unless disarmed: a failed or cancelled dial
/// must not leave the connection (and its UDP socket) alive until idle timeout.
struct CloseOnDrop(Option<quinn::Connection>);

impl CloseOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(quic) = self.0.take() {
            quic.close(0u32.into(), b"");
        }
    }
}

/// ShadowQUIC outbound client with connection pooling and network-change handling.
#[derive(Clone)]
pub struct ShadowQuicOutbound(Arc<OutboundShared>);

struct OutboundShared {
    config: ShadowQuicOutboundConfig,
    client_config: quinn::ClientConfig,
    connection: RwLock<Option<Arc<OutboundConnection>>>,
    dial_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
}

struct OutboundConnection {
    quic: quinn::Connection,
    endpoint: quic::RebindableEndpoint,
    generation: u64,
    over_stream: bool,
    sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpReply>>>>,
    next_assoc: AtomicU16,
}

impl ShadowQuicOutbound {
    pub fn new(config: ShadowQuicOutboundConfig) -> Result<Self> {
        config.target()?;
        ensure!(
            !config.username.is_empty(),
            "ShadowQUIC outbound username must not be empty"
        );
        // Build and cache the QUIC client config once instead of per dial.
        let client_config = build_client_config(&config)?;
        Ok(Self(Arc::new(OutboundShared {
            config,
            client_config,
            connection: RwLock::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
        })))
    }

    /// Rebinds the underlying UDP socket on network changes, or evicts the connection.
    pub fn on_network_changed(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = current.as_ref()
                && conn.quic.close_reason().is_none()
                && conn.endpoint.rebind().is_ok()
            {
                return;
            }
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"network changed");
        }
    }

    /// Closes and evicts the pooled QUIC connection.
    pub fn reset_connections(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"reset");
        }
    }

    async fn connection(&self, router: &Router) -> Result<Arc<OutboundConnection>> {
        // Fast path: non-blocking read lock for healthy pooled connections.
        let current_gen = self.0.generation.load(Ordering::Acquire);
        {
            let guard = self
                .0
                .connection
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = guard.as_ref()
                && conn.generation == current_gen
                && conn.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(conn));
            }
        }

        // Slow path: serialize reconnects so a burst of tunnels dials once.
        let _dialing = self.0.dial_lock.lock().await;
        let stale = {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current_gen = self.0.generation.load(Ordering::Acquire);
            if let Some(conn) = guard.as_ref()
                && conn.generation == current_gen
                && conn.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(conn));
            }
            guard.take()
        };
        if let Some(stale) = stale {
            stale.quic.close(0u32.into(), b"stale");
        }
        let dial_gen = self.0.generation.load(Ordering::Acquire);
        let conn = timeout(
            CONNECT_TIMEOUT,
            dial_outbound(
                &self.0.config,
                self.0.client_config.clone(),
                router,
                dial_gen,
            ),
        )
        .await
        .context("ShadowQUIC server did not answer")??;
        {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.0.generation.load(Ordering::Acquire) == dial_gen {
                *guard = Some(Arc::clone(&conn));
            }
        }
        Ok(conn)
    }

    /// Opens a proxied TCP stream to `target`.
    pub async fn tcp(&self, router: &Router, target: &Target) -> Result<ShadowQuicTcpStream> {
        let conn = self.connection(router).await?;
        let (mut send, recv) = conn.quic.open_bi().await?;
        let header = SQReq::ConnectTcp {
            target: target.clone(),
        }
        .encode()?;
        send.write_all(&header).await?;
        Ok(ShadowQuicTcpStream {
            send,
            recv,
            _connection: conn,
        })
    }

    /// Opens a proxied UDP association, returning a sender handle and a reply receiver.
    pub async fn udp(
        &self,
        router: &Router,
    ) -> Result<(ShadowQuicUdpSession, mpsc::Receiver<UdpReply>)> {
        let conn = self.connection(router).await?;
        let assoc_id = conn.next_assoc.fetch_add(1, Relaxed);

        // Announce UDP association on a unidirectional stream before registering
        // the session so errors or cancellations never leak an entry in `conn.sessions`.
        let assoc_frame = SQReq::AssocUdp { assoc_id }.encode()?;
        let mut uni = conn.quic.open_uni().await?;
        uni.write_all(&assoc_frame).await?;
        uni.finish()?;

        let (tx, rx) = mpsc::channel(64);
        conn.sessions.lock().unwrap().insert(assoc_id, tx);

        Ok((
            ShadowQuicUdpSession {
                connection: conn,
                assoc_id,
            },
            rx,
        ))
    }
}

fn handle_outbound_uni_req(
    req: SQReq,
    sessions_ref: &Mutex<HashMap<u16, mpsc::Sender<UdpReply>>>,
    mut last: Option<&mut Option<(u16, mpsc::WeakSender<UdpReply>)>>,
) {
    let SQReq::UdpDatagram {
        assoc_id,
        target,
        payload,
    } = req
    else {
        return;
    };
    if let Some(last_slot) = last.as_deref_mut()
        && let Some((id, tx)) = last_slot.as_ref()
        && *id == assoc_id
    {
        if let Some(tx) = tx.upgrade() {
            let _ = tx.try_send((target, payload));
            return;
        }
        *last_slot = None;
    }
    if let Some(tx) = sessions_ref.lock().unwrap().get(&assoc_id).cloned() {
        if let Some(last_slot) = last {
            *last_slot = Some((assoc_id, tx.downgrade()));
        }
        let _ = tx.try_send((target, payload));
    }
}

async fn dial_outbound(
    config: &ShadowQuicOutboundConfig,
    client_cfg: quinn::ClientConfig,
    router: &Router,
    generation: u64,
) -> Result<Arc<OutboundConnection>> {
    let target = config.target()?;
    let addresses = router.resolve_as(&target, config.strategy).await?;
    let address = *addresses
        .first()
        .context("no address for ShadowQUIC server")?;
    let mask = UdpMask::default();
    let sni = config.sni();

    let (quic, endpoint) =
        quic::connect_with_endpoint(address, sni, client_cfg, &mask, config.mark, &config.device)
            .await?;
    let mut guard = CloseOnDrop(Some(quic.clone()));

    // Send JLS-style session authentication frame on a unidirectional stream.
    let token = export_session_token(&quic, &config.username, &config.password, sni)?;
    let auth_bytes = SQAuth {
        username: config.username.clone(),
        token,
    }
    .encode()?;
    let mut auth_stream = quic.open_uni().await?;
    auth_stream.write_all(&auth_bytes).await?;
    auth_stream.finish()?;
    guard.disarm();

    let sessions: Arc<Mutex<HashMap<u16, mpsc::Sender<UdpReply>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Spawn keep-alive loop if configured.
    if config.keep_alive_secs > 0 {
        let ka_conn = quic.clone();
        let interval = Duration::from_secs(config.keep_alive_secs);
        tokio::spawn(async move {
            let ka = SQReq::KeepAlive.encode().expect("keep-alive encode");
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if ka_conn.close_reason().is_some() {
                    break;
                }
                let _ = ka_conn.send_datagram(ka.clone());
            }
        });
    }

    // Spawn UDP receive loops for both QUIC datagrams and unidirectional streams.
    {
        let rx_conn = quic.clone();
        let sessions_ref = sessions.clone();
        tokio::spawn(async move {
            let mut last: Option<(u16, mpsc::WeakSender<UdpReply>)> = None;
            while let Ok(raw) = rx_conn.read_datagram().await {
                let Ok((
                    SQReq::UdpDatagram {
                        assoc_id,
                        target,
                        payload,
                    },
                    _,
                )) = SQReq::decode_bytes(raw)
                else {
                    continue;
                };
                if let Some((id, tx)) = &last
                    && *id == assoc_id
                {
                    if let Some(tx) = tx.upgrade() {
                        let _ = tx.try_send((target, payload));
                        continue;
                    }
                    last = None;
                }
                if let Some(tx) = sessions_ref.lock().unwrap().get(&assoc_id).cloned() {
                    last = Some((assoc_id, tx.downgrade()));
                    let _ = tx.try_send((target, payload));
                }
            }
            sessions_ref.lock().unwrap().clear();
        });
    }
    {
        let rx_conn = quic.clone();
        let sessions_ref = sessions.clone();
        tokio::spawn(async move {
            let mut uni_tasks = JoinSet::new();
            let mut last: Option<(u16, mpsc::WeakSender<UdpReply>)> = None;
            loop {
                while uni_tasks.len() >= MAX_INFLIGHT_UNI {
                    let _ = uni_tasks.join_next().await;
                }
                let mut recv = if uni_tasks.is_empty() {
                    let Ok(stream) = rx_conn.accept_uni().await else {
                        break;
                    };
                    stream
                } else {
                    tokio::select! {
                        stream = rx_conn.accept_uni() => {
                            let Ok(recv) = stream else {
                                break;
                            };
                            recv
                        }
                        Some(_) = uni_tasks.join_next() => continue,
                    }
                };
                match try_read_uni_req(&mut recv) {
                    UniProbe::Ready(req) => {
                        handle_outbound_uni_req(req, &sessions_ref, Some(&mut last));
                    }
                    UniProbe::Closed => {}
                    UniProbe::NeedMore(prefix) => {
                        let sessions_ref = sessions_ref.clone();
                        uni_tasks.spawn(async move {
                            let Ok(Ok(req)) =
                                timeout(Duration::from_secs(5), read_uni_req(&mut recv, prefix))
                                    .await
                            else {
                                return;
                            };
                            handle_outbound_uni_req(req, &sessions_ref, None);
                        });
                    }
                }
            }
        });
    }

    Ok(Arc::new(OutboundConnection {
        quic,
        endpoint,
        generation,
        over_stream: config.over_stream,
        sessions,
        next_assoc: AtomicU16::new(1),
    }))
}

/// A proxied TCP stream over ShadowQUIC.
pub struct ShadowQuicTcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _connection: Arc<OutboundConnection>,
}

impl AsyncRead for ShadowQuicTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShadowQuicTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// A proxied UDP association over ShadowQUIC.
pub struct ShadowQuicUdpSession {
    connection: Arc<OutboundConnection>,
    assoc_id: u16,
}

impl ShadowQuicUdpSession {
    /// Sends a UDP datagram to `target` over QUIC datagram or unidirectional stream.
    pub async fn send(&self, target: &Target, payload: Bytes) -> Result<()> {
        let encoded = encode_udp_datagram(self.assoc_id, target, &payload)?;
        let dgram_limit = self.connection.quic.max_datagram_size().unwrap_or(1200);
        if self.connection.over_stream || encoded.len() > dgram_limit {
            let mut uni = self.connection.quic.open_uni().await?;
            uni.write_all(&encoded).await?;
            uni.finish()?;
        } else {
            self.connection.quic.send_datagram(encoded)?;
        }
        Ok(())
    }

    /// Returns the local association identifier.
    pub fn assoc_id(&self) -> u16 {
        self.assoc_id
    }
}

impl Drop for ShadowQuicUdpSession {
    fn drop(&mut self) {
        self.connection
            .sessions
            .lock()
            .unwrap()
            .remove(&self.assoc_id);
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn jls_auth_token_derivation_and_verification() {
        let secret = b"tls-1.3-exporter-secret-shadowquic";
        let t1 = derive_session_token(secret, "alice", "s3cr3t", "cdn.example.com");
        let t2 = derive_session_token(secret, "alice", "s3cr3t", "CDN.EXAMPLE.COM");
        let t_wrong_user = derive_session_token(secret, "bob", "s3cr3t", "cdn.example.com");
        let t_wrong_pass = derive_session_token(secret, "alice", "wrong", "cdn.example.com");
        let t_wrong_sni = derive_session_token(secret, "alice", "s3cr3t", "other.example.com");
        let t_wrong_secret =
            derive_session_token(b"different-secret", "alice", "s3cr3t", "cdn.example.com");

        assert!(verify_session_token(&t1, &t2));
        assert!(!verify_session_token(&t1, &t_wrong_user));
        assert!(!verify_session_token(&t1, &t_wrong_pass));
        assert!(!verify_session_token(&t1, &t_wrong_sni));
        assert!(!verify_session_token(&t1, &t_wrong_secret));
    }

    #[tokio::test]
    async fn sq_auth_frame_roundtrip() {
        let auth = SQAuth {
            username: "alice".to_owned(),
            token: [0x5A; AUTH_TOKEN_LEN],
        };
        let encoded = auth.encode().unwrap();
        let mut cursor = Cursor::new(encoded);
        let decoded = SQAuth::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, auth);
    }

    #[test]
    fn sq_req_tcp_and_control_wire_roundtrip() {
        let targets = vec![
            Target::socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)),
            Target::socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                8443,
            )),
            Target {
                host: Host::Name("example.com".to_owned()),
                port: 80,
            },
        ];

        for target in targets {
            let req = SQReq::ConnectTcp {
                target: target.clone(),
            };
            let encoded = req.encode().unwrap();
            assert_eq!(encoded.len(), 2 + encoded_target_len(&target));
            let (decoded, consumed) = SQReq::decode_slice(&encoded).unwrap();
            assert_eq!(consumed, encoded.len());
            assert_eq!(decoded, req);
        }

        let assoc = SQReq::AssocUdp { assoc_id: 42 };
        let encoded = assoc.encode().unwrap();
        let (decoded, consumed) = SQReq::decode_slice(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, assoc);

        let ka = SQReq::KeepAlive;
        let encoded = ka.encode().unwrap();
        let (decoded, consumed) = SQReq::decode_slice(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, ka);
    }

    #[tokio::test]
    async fn sq_req_udp_datagram_framing_roundtrip() {
        let req = SQReq::UdpDatagram {
            assoc_id: 7,
            target: Target {
                host: Host::Name("dns.google".to_owned()),
                port: 53,
            },
            payload: Bytes::from_static(b"\x12\x34dns-query"),
        };
        let encoded = req.encode().unwrap();
        let (decoded_slice, consumed) = SQReq::decode_slice(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded_slice, req);

        let mut cursor = Cursor::new(encoded);
        let decoded_async = SQReq::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded_async, req);
    }

    #[test]
    fn sq_req_rejects_invalid_version_and_truncation() {
        assert!(SQReq::decode_slice(&[]).is_err());
        assert!(SQReq::decode_slice(&[VERSION]).is_err());
        assert!(SQReq::decode_slice(&[0x99, CMD_KEEP_ALIVE]).is_err());
        assert!(SQReq::decode_slice(&[VERSION, 0xFE]).is_err());
        assert!(SQReq::decode_slice(&[VERSION, CMD_ASSOC_UDP, 0x00]).is_err());
        assert!(SQReq::decode_slice(&[VERSION, CMD_CONNECT_TCP, ATYP_IPV4, 1, 2]).is_err());
    }

    #[test]
    fn config_serde_defaults() {
        let out: ShadowQuicOutboundConfig = serde_json::from_value(serde_json::json!({
            "server": "sq.example.com",
            "port": 443,
            "username": "alice",
            "password": "secret"
        }))
        .unwrap();
        assert_eq!(out.congestion_control, CongestionControl::Bbr);
        assert!(out.zero_rtt);
        assert!(!out.over_stream);
        assert_eq!(out.alpn, vec!["h3"]);
        assert_eq!(out.keep_alive_secs, 15);
        assert_eq!(out.max_idle_time_secs, 30);
        assert_eq!(out.sni(), "sq.example.com");

        let out_custom: ShadowQuicOutboundConfig = serde_json::from_value(serde_json::json!({
            "server": "1.2.3.4",
            "port": 8443,
            "username": "bob",
            "password": "pw",
            "serverName": "camouflage.example.org",
            "congestionControl": "cubic",
            "zeroRtt": false,
            "overStream": true
        }))
        .unwrap();
        assert_eq!(out_custom.sni(), "camouflage.example.org");
        assert_eq!(out_custom.congestion_control, CongestionControl::Cubic);
        assert!(!out_custom.zero_rtt);
        assert!(out_custom.over_stream);

        let user: ShadowQuicUser = serde_json::from_value(serde_json::json!({
            "username": "alice",
            "password": "secret"
        }))
        .unwrap();
        assert_eq!(user.email, "");
    }
}
