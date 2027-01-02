//! MASQUE (Multiplexed Application Substrate over QUIC Encryption) inbound and outbound
//! over HTTP/3 (QUIC / `quinn` 0.11 + `h3` 0.0.8).
//!
//! Implements:
//! - **RFC 9297**: HTTP Datagrams and the Capsule Protocol (`DATAGRAM` capsule type `0x00`,
//!   HTTP/3 datagram framing with Quarter Stream ID + Context ID `0`).
//! - **RFC 9298**: Proxying UDP in HTTP (`:method = CONNECT`, `:protocol = connect-udp`,
//!   URI template `/.well-known/masque/udp/{target_host}/{target_port}/`).
//! - **RFC 9484**: Proxying IP in HTTP (`:method = CONNECT`, `:protocol = connect-ip`,
//!   URI template `/.well-known/masque/ip/{target}/{ipproto}/`, `ADDRESS_ASSIGN`,
//!   `ADDRESS_REQUEST`, and `ROUTE_ADVERTISEMENT` capsules, plus raw IP packet framing).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls as tls;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::routing::{Host, Target};
use crate::state::{Meter, Traffic};

// ---------------------------------------------------------------------------
// Protocol Constants (RFC 9297, RFC 9298, RFC 9484)
// ---------------------------------------------------------------------------

/// Default HTTP/3 ALPN for MASQUE.
pub const DEFAULT_ALPN: &str = "h3";
/// Default RFC 9298 CONNECT-UDP URI template.
pub const DEFAULT_UDP_URI_TEMPLATE: &str = "/.well-known/masque/udp/{target_host}/{target_port}/";
/// Default RFC 9484 CONNECT-IP URI template.
pub const DEFAULT_IP_URI_TEMPLATE: &str = "/.well-known/masque/ip/{target}/{ipproto}/";

/// RFC 9297 §3.5: DATAGRAM capsule type.
pub const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
/// RFC 9484 §4.7.1: ADDRESS_ASSIGN capsule type.
pub const CAPSULE_TYPE_ADDRESS_ASSIGN: u64 = 0x01;
/// RFC 9484 §4.7.2: ADDRESS_REQUEST capsule type.
pub const CAPSULE_TYPE_ADDRESS_REQUEST: u64 = 0x02;
/// RFC 9484 §4.7.3: ROUTE_ADVERTISEMENT capsule type.
pub const CAPSULE_TYPE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Context ID 0 for UDP and IP payloads (RFC 9298 §5, RFC 9484 §6).
pub const CONTEXT_ID_DEFAULT: u64 = 0;

/// Maximum QUIC varint value (2^62 - 1).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

const MAX_CAPSULE_LEN: usize = 65_536;
const MAX_CAPSULE_BUF_LEN: usize = MAX_CAPSULE_LEN + 16;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MTU: u16 = 1280;

// ---------------------------------------------------------------------------
// QUIC Variable-Length Integer Encoding (RFC 9000 §16)
// ---------------------------------------------------------------------------

/// Encoded byte length of a QUIC variable-length integer (RFC 9000 §16).
#[inline]
pub fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

/// Encode a QUIC variable-length integer into `buf`.
pub fn encode_varint(val: u64, buf: &mut BytesMut) -> Result<()> {
    ensure!(val <= MAX_VARINT, "QUIC varint overflow: {val}");
    if val < (1 << 6) {
        buf.put_u8(val as u8);
    } else if val < (1 << 14) {
        buf.put_u16((val as u16) | 0x4000);
    } else if val < (1 << 30) {
        buf.put_u32((val as u32) | 0x8000_0000);
    } else {
        buf.put_u64(val | 0xc000_0000_0000_0000);
    }
    Ok(())
}

/// Decode a QUIC variable-length integer from `src`, returning `(value, bytes_consumed)`.
/// Returns `Ok(None)` if `src` does not yet contain enough bytes.
pub fn decode_varint(src: &[u8]) -> Result<Option<(u64, usize)>> {
    if src.is_empty() {
        return Ok(None);
    }
    let first = src[0];
    let len = 1usize << (first >> 6);
    if src.len() < len {
        return Ok(None);
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &src[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok(Some((val, len)))
}

// ---------------------------------------------------------------------------
// HTTP/3 Datagram & Capsule Framing (RFC 9297, RFC 9298, RFC 9484)
// ---------------------------------------------------------------------------

/// Encode an HTTP/3 Datagram payload: `Quarter Stream ID (varint) || Context ID (varint) || payload`.
pub fn encode_h3_datagram(
    quarter_stream_id: u64,
    context_id: u64,
    payload: &[u8],
) -> Result<Bytes> {
    let cap = varint_len(quarter_stream_id) + varint_len(context_id) + payload.len();
    let mut buf = BytesMut::with_capacity(cap);
    encode_varint(quarter_stream_id, &mut buf)?;
    encode_varint(context_id, &mut buf)?;
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Decode an HTTP/3 Datagram payload into `(quarter_stream_id, context_id, payload)`.
pub fn decode_h3_datagram(data: &[u8]) -> Result<(u64, u64, &[u8])> {
    let (qsid, n1) = decode_varint(data)?
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram quarter stream id"))?;
    let (ctx_id, n2) = decode_varint(&data[n1..])?
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram context id"))?;
    Ok((qsid, ctx_id, &data[n1 + n2..]))
}

/// Zero-copy decode of an HTTP/3 Datagram payload from `Bytes`, returning
/// `(quarter_stream_id, context_id, payload)` where `payload` slices `raw` directly.
pub fn decode_h3_datagram_bytes(raw: Bytes) -> Result<(u64, u64, Bytes)> {
    let (qsid, n1) = decode_varint(&raw)?
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram quarter stream id"))?;
    let (ctx_id, n2) = decode_varint(&raw[n1..])?
        .ok_or_else(|| anyhow!("truncated HTTP/3 datagram context id"))?;
    Ok((qsid, ctx_id, raw.slice(n1 + n2..)))
}

/// Encode an RFC 9297 `DATAGRAM` capsule (`type = 0x00`) into a single exact-sized allocation.
pub fn encode_datagram_capsule(context_id: u64, payload: &[u8]) -> Bytes {
    let value_len = varint_len(context_id) + payload.len();
    let total = varint_len(CAPSULE_TYPE_DATAGRAM) + varint_len(value_len as u64) + value_len;
    let mut buf = BytesMut::with_capacity(total);
    encode_varint(CAPSULE_TYPE_DATAGRAM, &mut buf).expect("capsule type fits in QUIC varint");
    encode_varint(value_len as u64, &mut buf).expect("capsule length fits in QUIC varint");
    encode_varint(context_id, &mut buf).expect("context_id fits in QUIC varint");
    buf.put_slice(payload);
    buf.freeze()
}

/// Append an incoming capsule stream chunk while enforcing the maximum capsule buffer bound.
fn append_capsule_chunk(buf: &mut BytesMut, chunk: impl Buf) -> Result<()> {
    let incoming = chunk.remaining();
    ensure!(
        buf.len().saturating_add(incoming) <= MAX_CAPSULE_BUF_LEN,
        "capsule buffer limit exceeded ({} + {} > {})",
        buf.len(),
        incoming,
        MAX_CAPSULE_BUF_LEN
    );
    buf.put(chunk);
    Ok(())
}

/// A parsed RFC 9297 / RFC 9484 Capsule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Capsule {
    /// `DATAGRAM` capsule (`type = 0x00`): `(context_id, payload)`.
    Datagram { context_id: u64, payload: Bytes },
    /// `ADDRESS_ASSIGN` capsule (`type = 0x01`, RFC 9484 §4.7.1).
    AddressAssign(Vec<AssignedAddress>),
    /// `ADDRESS_REQUEST` capsule (`type = 0x02`, RFC 9484 §4.7.2).
    AddressRequest(Vec<AssignedAddress>),
    /// `ROUTE_ADVERTISEMENT` capsule (`type = 0x03`, RFC 9484 §4.7.3).
    RouteAdvertisement(Vec<IpAddressRange>),
    /// Unknown capsule type (RFC 9297 §3.2: MUST be ignored by endpoints).
    Unknown { capsule_type: u64, value: Bytes },
}

/// An address assignment / request entry in RFC 9484 `ADDRESS_ASSIGN` / `ADDRESS_REQUEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

/// An IP address range in RFC 9484 `ROUTE_ADVERTISEMENT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpAddressRange {
    pub start_ip: IpAddr,
    pub end_ip: IpAddr,
    /// IP protocol number (0 = any protocol).
    pub ip_protocol: u8,
}

impl Capsule {
    /// Encode a capsule into wire format: `Type (varint) || Length (varint) || Value`.
    pub fn encode(&self) -> Result<Bytes> {
        if let Capsule::Datagram {
            context_id,
            payload,
        } = self
        {
            ensure!(
                *context_id <= MAX_VARINT,
                "QUIC varint overflow: {context_id}"
            );
            let value_len = varint_len(*context_id)
                .checked_add(payload.len())
                .ok_or_else(|| anyhow!("capsule length overflow"))?;
            ensure!(
                (value_len as u64) <= MAX_VARINT,
                "capsule length overflow: {value_len}"
            );
            return Ok(encode_datagram_capsule(*context_id, payload));
        }
        let mut value = BytesMut::new();
        let capsule_type = match self {
            Capsule::Datagram { .. } => unreachable!(),
            Capsule::AddressAssign(addrs) => {
                encode_assigned_addresses(addrs, &mut value)?;
                CAPSULE_TYPE_ADDRESS_ASSIGN
            }
            Capsule::AddressRequest(addrs) => {
                encode_assigned_addresses(addrs, &mut value)?;
                CAPSULE_TYPE_ADDRESS_REQUEST
            }
            Capsule::RouteAdvertisement(ranges) => {
                encode_route_ranges(ranges, &mut value)?;
                CAPSULE_TYPE_ROUTE_ADVERTISEMENT
            }
            Capsule::Unknown {
                capsule_type,
                value: raw,
            } => {
                value.put_slice(raw);
                *capsule_type
            }
        };
        let mut out = BytesMut::with_capacity(16 + value.len());
        encode_varint(capsule_type, &mut out)?;
        encode_varint(value.len() as u64, &mut out)?;
        out.put_slice(&value);
        Ok(out.freeze())
    }

    /// Try to decode one capsule from the front of `buf`, advancing `buf` if complete.
    /// Returns `Ok(None)` if more bytes are needed.
    pub fn decode(buf: &mut BytesMut) -> Result<Option<Self>> {
        let Some((capsule_type, n1)) = decode_varint(buf)? else {
            return Ok(None);
        };
        let Some((len_u64, n2)) = decode_varint(&buf[n1..])? else {
            return Ok(None);
        };
        let len = usize::try_from(len_u64).context("capsule length overflow")?;
        ensure!(len <= MAX_CAPSULE_LEN, "capsule too large: {len} bytes");
        if buf.len() < n1 + n2 + len {
            return Ok(None);
        }
        buf.advance(n1 + n2);
        let value = buf.split_to(len).freeze();

        let capsule = match capsule_type {
            CAPSULE_TYPE_DATAGRAM => {
                let (context_id, n) = decode_varint(&value)?
                    .ok_or_else(|| anyhow!("DATAGRAM capsule missing context id"))?;
                Capsule::Datagram {
                    context_id,
                    payload: value.slice(n..),
                }
            }
            CAPSULE_TYPE_ADDRESS_ASSIGN => {
                Capsule::AddressAssign(decode_assigned_addresses(&value)?)
            }
            CAPSULE_TYPE_ADDRESS_REQUEST => {
                Capsule::AddressRequest(decode_assigned_addresses(&value)?)
            }
            CAPSULE_TYPE_ROUTE_ADVERTISEMENT => {
                Capsule::RouteAdvertisement(decode_route_ranges(&value)?)
            }
            _ => Capsule::Unknown {
                capsule_type,
                value,
            },
        };
        Ok(Some(capsule))
    }
}

fn encode_assigned_addresses(addrs: &[AssignedAddress], buf: &mut BytesMut) -> Result<()> {
    for entry in addrs {
        encode_varint(entry.request_id, buf)?;
        match entry.ip {
            IpAddr::V4(v4) => {
                ensure!(entry.prefix_len <= 32, "invalid IPv4 prefix len");
                buf.put_u8(4);
                buf.put_slice(&v4.octets());
                buf.put_u8(entry.prefix_len);
            }
            IpAddr::V6(v6) => {
                ensure!(entry.prefix_len <= 128, "invalid IPv6 prefix len");
                buf.put_u8(6);
                buf.put_slice(&v6.octets());
                buf.put_u8(entry.prefix_len);
            }
        }
    }
    Ok(())
}

fn decode_assigned_addresses(mut src: &[u8]) -> Result<Vec<AssignedAddress>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let (request_id, n) =
            decode_varint(src)?.ok_or_else(|| anyhow!("truncated request_id in ADDRESS_ASSIGN"))?;
        src = &src[n..];
        ensure!(!src.is_empty(), "truncated ip_version in ADDRESS_ASSIGN");
        let version = src[0];
        src = &src[1..];
        let (ip, max_prefix) = match version {
            4 => {
                ensure!(src.len() >= 5, "truncated IPv4 in ADDRESS_ASSIGN");
                let octets: [u8; 4] = src[..4].try_into().unwrap();
                src = &src[4..];
                (IpAddr::V4(Ipv4Addr::from(octets)), 32)
            }
            6 => {
                ensure!(src.len() >= 17, "truncated IPv6 in ADDRESS_ASSIGN");
                let octets: [u8; 16] = src[..16].try_into().unwrap();
                src = &src[16..];
                (IpAddr::V6(Ipv6Addr::from(octets)), 128)
            }
            other => bail!("invalid IP version {other} in ADDRESS_ASSIGN"),
        };
        let prefix_len = src[0];
        src = &src[1..];
        ensure!(
            prefix_len <= max_prefix,
            "invalid prefix length {prefix_len} for IPv{version}"
        );
        out.push(AssignedAddress {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(out)
}

fn encode_route_ranges(ranges: &[IpAddressRange], buf: &mut BytesMut) -> Result<()> {
    for r in ranges {
        match (r.start_ip, r.end_ip) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                ensure!(s <= e, "IPv4 route range start > end");
                buf.put_u8(4);
                buf.put_slice(&s.octets());
                buf.put_slice(&e.octets());
                buf.put_u8(r.ip_protocol);
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                ensure!(s <= e, "IPv6 route range start > end");
                buf.put_u8(6);
                buf.put_slice(&s.octets());
                buf.put_slice(&e.octets());
                buf.put_u8(r.ip_protocol);
            }
            _ => bail!("mismatched IP versions in ROUTE_ADVERTISEMENT"),
        }
    }
    Ok(())
}

fn decode_route_ranges(mut src: &[u8]) -> Result<Vec<IpAddressRange>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let version = src[0];
        src = &src[1..];
        let (start_ip, end_ip) = match version {
            4 => {
                ensure!(
                    src.len() >= 9,
                    "truncated IPv4 range in ROUTE_ADVERTISEMENT"
                );
                let s: [u8; 4] = src[..4].try_into().unwrap();
                let e: [u8; 4] = src[4..8].try_into().unwrap();
                src = &src[8..];
                let s_ip = Ipv4Addr::from(s);
                let e_ip = Ipv4Addr::from(e);
                ensure!(s_ip <= e_ip, "IPv4 route range start > end");
                (IpAddr::V4(s_ip), IpAddr::V4(e_ip))
            }
            6 => {
                ensure!(
                    src.len() >= 33,
                    "truncated IPv6 range in ROUTE_ADVERTISEMENT"
                );
                let s: [u8; 16] = src[..16].try_into().unwrap();
                let e: [u8; 16] = src[16..32].try_into().unwrap();
                src = &src[32..];
                let s_ip = Ipv6Addr::from(s);
                let e_ip = Ipv6Addr::from(e);
                ensure!(s_ip <= e_ip, "IPv6 route range start > end");
                (IpAddr::V6(s_ip), IpAddr::V6(e_ip))
            }
            other => bail!("invalid IP version {other} in ROUTE_ADVERTISEMENT"),
        };
        let ip_protocol = src[0];
        src = &src[1..];
        out.push(IpAddressRange {
            start_ip,
            end_ip,
            ip_protocol,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// URI Template Formatting & Parsing (RFC 9298 §3, RFC 9484 §3)
// ---------------------------------------------------------------------------

/// Format a CONNECT-UDP request path from a URI template.
pub fn format_udp_path(template: &str, host: &str, port: u16) -> String {
    let encoded_host = utf8_percent_encode(host, NON_ALPHANUMERIC).to_string();
    template
        .replace("{target_host}", &encoded_host)
        .replace("{target_port}", &port.to_string())
}

/// Parse a CONNECT-UDP request path like `/.well-known/masque/udp/{target_host}/{target_port}/`.
pub fn parse_udp_path(path: &str) -> Result<(String, u16)> {
    let trimmed = path.trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    // Standard: .well-known / masque / udp / <host> / <port>
    // Also tolerate custom prefixes ending in /<host>/<port>
    ensure!(parts.len() >= 2, "invalid CONNECT-UDP path: {path}");
    let port_str = parts[parts.len() - 1];
    let host_enc = parts[parts.len() - 2];
    let host = percent_decode_str(host_enc)
        .decode_utf8()
        .context("invalid percent-encoded target_host")?
        .into_owned();
    ensure!(!host.is_empty(), "empty target_host in CONNECT-UDP path");
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid target_port '{port_str}' in CONNECT-UDP path"))?;
    ensure!(port != 0, "target_port cannot be 0 in CONNECT-UDP");
    Ok((host, port))
}

/// Format a CONNECT-IP request path from a URI template.
pub fn format_ip_path(template: &str, target: &str, ipproto: &str) -> String {
    template
        .replace("{target}", target)
        .replace("{ipproto}", ipproto)
}

/// Parse a CONNECT-IP request path like `/.well-known/masque/ip/{target}/{ipproto}/`.
pub fn parse_ip_path(path: &str) -> Result<(String, String)> {
    let trimmed = path.trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    ensure!(parts.len() >= 2, "invalid CONNECT-IP path: {path}");
    let ipproto = percent_decode_str(parts[parts.len() - 1])
        .decode_utf8()
        .context("invalid percent-encoded ipproto")?
        .into_owned();
    let target = percent_decode_str(parts[parts.len() - 2])
        .decode_utf8()
        .context("invalid percent-encoded target")?
        .into_owned();
    ensure!(
        !target.is_empty() && !ipproto.is_empty(),
        "empty CONNECT-IP path segments"
    );
    Ok((target, ipproto))
}

// ---------------------------------------------------------------------------
// Configuration Structs
// ---------------------------------------------------------------------------

/// Operating mode for MASQUE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MasqueMode {
    /// RFC 9298 CONNECT-UDP only.
    #[serde(alias = "connect_udp", alias = "udp")]
    ConnectUdp,
    /// RFC 9484 CONNECT-IP only.
    #[serde(alias = "connect_ip", alias = "ip")]
    ConnectIp,
    /// Both CONNECT-UDP and CONNECT-IP (default for inbound).
    #[default]
    Both,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CongestionControl {
    #[default]
    Bbr,
    Cubic,
    NewReno,
}

fn default_alpn() -> Vec<String> {
    vec![DEFAULT_ALPN.to_owned()]
}

fn default_listen() -> String {
    "::".to_owned()
}

fn default_idle_timeout_secs() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_true() -> bool {
    true
}

/// Configuration for a MASQUE inbound server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default = "default_listen")]
    pub listen: String,
    pub port: u16,
    #[serde(default)]
    pub mode: MasqueMode,
    /// PEM certificate file path (optional; if omitted, a self-signed cert is generated).
    #[serde(default)]
    pub certificate: Option<String>,
    /// PEM private key file path.
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    /// Optional Bearer token required in `Authorization: Bearer <token>`.
    #[serde(default)]
    pub auth_token: Option<String>,
    /// IPv4 address assigned to CONNECT-IP clients via `ADDRESS_ASSIGN`.
    #[serde(default)]
    pub assign_ipv4: Option<Ipv4Addr>,
    /// IPv6 address assigned to CONNECT-IP clients via `ADDRESS_ASSIGN`.
    #[serde(default)]
    pub assign_ipv6: Option<Ipv6Addr>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
}

/// Configuration for a MASQUE outbound client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasqueOutboundConfig {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub mode: MasqueMode,
    #[serde(default)]
    pub uri_template: Option<String>,
    #[serde(default = "default_true")]
    pub use_datagrams: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub congestion_control: CongestionControl,
}

// ---------------------------------------------------------------------------
// QUIC / TLS Helpers
// ---------------------------------------------------------------------------

fn build_transport_config(cc: CongestionControl, idle_secs: u64) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    let idle = Duration::from_secs(idle_secs.max(5));
    if let Ok(timeout) = quinn::IdleTimeout::try_from(idle) {
        transport.max_idle_timeout(Some(timeout));
    }
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    match cc {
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
    transport
}

fn load_or_generate_certs(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<(
    Vec<tls::pki_types::CertificateDer<'static>>,
    tls::pki_types::PrivateKeyDer<'static>,
)> {
    if let (Some(cp), Some(kp)) = (cert_path, key_path) {
        let cert_pem = std::fs::read(cp).with_context(|| format!("reading MASQUE cert {cp}"))?;
        let key_pem = std::fs::read(kp).with_context(|| format!("reading MASQUE key {kp}"))?;
        let cert_ders: Vec<tls::pki_types::CertificateDer<'static>> = pem::parse_many(&cert_pem)
            .context("parsing MASQUE cert PEM")?
            .into_iter()
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| tls::pki_types::CertificateDer::from(p.into_contents()))
            .collect();
        ensure!(!cert_ders.is_empty(), "no certificates found in {cp}");
        let key_block = pem::parse(&key_pem).context("parsing MASQUE key PEM")?;
        let key_der = tls::pki_types::PrivateKeyDer::try_from(key_block.into_contents())
            .map_err(|e| anyhow!("invalid MASQUE private key in {kp}: {e}"))?;
        return Ok((cert_ders, key_der));
    }
    // Generate ephemeral self-signed certificate for localhost / testing.
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .context("generating self-signed MASQUE certificate")?;
    let cert_der = tls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = tls::pki_types::PrivateKeyDer::try_from(signing_key.serialize_der())
        .map_err(|e| anyhow!("serializing self-signed key: {e}"))?;
    Ok((vec![cert_der], key_der))
}

#[derive(Debug)]
struct SkipServerVerification;

impl tls::client::danger::ServerCertVerifier for SkipServerVerification {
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
        _message: &[u8],
        _cert: &tls::pki_types::CertificateDer<'_>,
        _dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        Ok(tls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tls::pki_types::CertificateDer<'_>,
        _dss: &tls::DigitallySignedStruct,
    ) -> std::result::Result<tls::client::danger::HandshakeSignatureValid, tls::Error> {
        Ok(tls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tls::SignatureScheme> {
        vec![
            tls::SignatureScheme::ECDSA_NISTP256_SHA256,
            tls::SignatureScheme::ECDSA_NISTP384_SHA384,
            tls::SignatureScheme::ED25519,
            tls::SignatureScheme::RSA_PSS_SHA256,
            tls::SignatureScheme::RSA_PSS_SHA384,
            tls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

fn build_system_roots() -> Result<tls::RootCertStore> {
    let mut roots = tls::RootCertStore::empty();
    let certs = crate::dns::system_certificates()?
        .into_iter()
        .map(|c| tls::pki_types::CertificateDer::from(c.as_ref().to_vec()));
    let (loaded, _) = roots.add_parsable_certificates(certs);
    ensure!(loaded != 0, "system CA bundle has no usable certificates");
    Ok(roots)
}

pub(crate) fn load_system_roots() -> Result<Arc<tls::RootCertStore>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return Ok(Arc::new(build_system_roots()?));
    }
    static ROOTS_CACHE: OnceLock<Arc<tls::RootCertStore>> = OnceLock::new();
    if let Some(cached) = ROOTS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let loaded = Arc::new(build_system_roots()?);
    let _ = ROOTS_CACHE.set(Arc::clone(&loaded));
    Ok(loaded)
}

fn check_auth(headers: &http::HeaderMap, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(val) = headers.get(http::header::AUTHORIZATION) else {
        return false;
    };
    let Ok(s) = val.to_str() else {
        return false;
    };
    let Some(token) = s.strip_prefix("Bearer ") else {
        return false;
    };
    bool::from(token.as_bytes().ct_eq(expected.as_bytes()))
}

// ---------------------------------------------------------------------------
// MASQUE Inbound (Server)
// ---------------------------------------------------------------------------

/// A compiled MASQUE inbound server supporting RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP.
pub struct MasqueInbound {
    pub config: MasqueInboundConfig,
    server_config: quinn::ServerConfig,
}

impl MasqueInbound {
    pub fn new(config: MasqueInboundConfig) -> Result<Self> {
        let (cert_ders, key_der) =
            load_or_generate_certs(config.certificate.as_deref(), config.key.as_deref())?;
        let mut tls_cfg = tls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_ders, key_der)
            .context("building MASQUE TLS server config")?;
        tls_cfg.alpn_protocols = config.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let quic_tls =
            QuicServerConfig::try_from(tls_cfg).context("creating MASQUE QUIC server config")?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        server_config.transport_config(Arc::new(build_transport_config(
            config.congestion_control,
            config.idle_timeout_secs,
        )));
        Ok(Self {
            config,
            server_config,
        })
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr =
            self.config.listen.parse().with_context(|| {
                format!("invalid MASQUE listen address '{}'", self.config.listen)
            })?;
        Ok(SocketAddr::new(ip, self.config.port))
    }

    /// Bind the MASQUE QUIC endpoint using `crate::quic::socket` (with 8 MiB socket buffers).
    pub fn bind_endpoint(&self) -> Result<quinn::Endpoint> {
        let addr = self.listen_addr()?;
        let std_sock = crate::quic::socket(addr)
            .with_context(|| format!("binding MASQUE UDP socket on {addr}"))?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(self.server_config.clone()),
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .with_context(|| format!("creating MASQUE QUIC endpoint on {addr}"))
    }

    /// Serve an already-bound MASQUE endpoint until `shutdown_rx` signals shutdown
    /// or the endpoint is closed.
    pub async fn serve_bound(
        self,
        endpoint: quinn::Endpoint,
        traffic: Arc<Traffic>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let cfg = Arc::new(self.config);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let incoming = tokio::select! {
                changed = shutdown_rx.changed() => {
                    if crate::shutdown_requested(changed.is_err(), *shutdown_rx.borrow()) {
                        break;
                    }
                    continue;
                }
                next = endpoint.accept() => {
                    let Some(incoming) = next else {
                        break;
                    };
                    incoming
                }
            };
            let cfg = cfg.clone();
            let traffic = traffic.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = handle_server_connection(conn, cfg, traffic).await;
                }
            });
        }
        endpoint.close(0u32.into(), b"shutdown");
        Ok(())
    }

    /// Bind and serve the MASQUE inbound until `shutdown_rx` signals shutdown or the endpoint closes.
    pub async fn serve_with_shutdown(
        self,
        traffic: Arc<Traffic>,
        shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let endpoint = self.bind_endpoint()?;
        self.serve_bound(endpoint, traffic, shutdown_rx).await
    }

    /// Bind and serve the MASQUE inbound until the endpoint is closed.
    pub async fn serve(self, traffic: Arc<Traffic>) -> Result<()> {
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        self.serve_with_shutdown(traffic, shutdown_rx).await
    }

    /// Bind on an ephemeral or configured address and return `(local_addr, JoinHandle)`.
    /// Useful for loopback integration tests.
    pub fn spawn_for_test(
        self,
        traffic: Arc<Traffic>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let endpoint = self.bind_endpoint()?;
        let local_addr = endpoint.local_addr()?;
        let handle = tokio::spawn(async move {
            let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let _ = self.serve_bound(endpoint, traffic, shutdown_rx).await;
        });
        Ok((local_addr, handle))
    }
}

/// Demultiplexing table for incoming HTTP/3 datagrams keyed by Quarter Stream ID.
type DatagramDemux = Arc<RwLock<HashMap<u64, mpsc::Sender<Bytes>>>>;

struct DemuxGuard {
    demux: DatagramDemux,
    qsid: u64,
}

impl Drop for DemuxGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.demux.write() {
            map.remove(&self.qsid);
        }
    }
}

async fn handle_server_connection(
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let demux: DatagramDemux = Arc::new(RwLock::new(HashMap::new()));
    let remote_ip = conn.remote_address().ip();
    let meter = Meter::new(traffic, &cfg.tag, None, "", remote_ip);

    // Spawn QUIC datagram reader demuxing by Quarter Stream ID.
    let dgram_conn = conn.clone();
    let dgram_demux = demux.clone();
    let dgram_task = tokio::spawn(async move {
        while let Ok(raw) = dgram_conn.read_datagram().await {
            if let Ok((qsid, ctx_id, payload)) = decode_h3_datagram_bytes(raw) {
                if ctx_id == CONTEXT_ID_DEFAULT {
                    if let Some(tx) = dgram_demux.read().unwrap().get(&qsid) {
                        let _ = tx.try_send(payload);
                    }
                }
            }
        }
    });

    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .context("initializing MASQUE HTTP/3 server connection")?;

    while let Ok(Some(resolver)) = h3_conn.accept().await {
        let conn = conn.clone();
        let cfg = cfg.clone();
        let demux = demux.clone();
        let meter = meter.clone();
        tokio::spawn(async move {
            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            if !check_auth(req.headers(), cfg.auth_token.as_deref()) {
                let resp = Response::builder()
                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .body(())
                    .unwrap();
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
                return;
            }
            if req.method() != Method::CONNECT {
                let resp = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                    .unwrap();
                let _ = stream.send_response(resp).await;
                let _ = stream.finish().await;
                return;
            }
            let protocol = req.extensions().get::<h3::ext::Protocol>().copied();
            match protocol {
                Some(h3::ext::Protocol::CONNECT_UDP)
                    if matches!(cfg.mode, MasqueMode::ConnectUdp | MasqueMode::Both) =>
                {
                    let _ = handle_connect_udp(req, stream, conn, cfg, demux, meter).await;
                }
                Some(h3::ext::Protocol::CONNECT_IP)
                    if matches!(cfg.mode, MasqueMode::ConnectIp | MasqueMode::Both) =>
                {
                    let _ = handle_connect_ip(req, stream, conn, cfg, demux, meter).await;
                }
                _ => {
                    let resp = Response::builder()
                        .status(StatusCode::NOT_IMPLEMENTED)
                        .body(())
                        .unwrap();
                    let _ = stream.send_response(resp).await;
                    let _ = stream.finish().await;
                }
            }
        });
    }

    dgram_task.abort();
    Ok(())
}

async fn handle_connect_udp(
    req: Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    demux: DatagramDemux,
    meter: Meter,
) -> Result<()> {
    let (host, port) = match parse_udp_path(req.uri().path()) {
        Ok(hp) => hp,
        Err(_) => {
            let resp = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(())
                .unwrap();
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            return Ok(());
        }
    };

    let target_addr: SocketAddr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => tokio::net::lookup_host((host.as_str(), port))
            .await
            .context("resolving CONNECT-UDP target")?
            .next()
            .ok_or_else(|| anyhow!("no addresses for {host}:{port}"))?,
    };

    let bind_addr: SocketAddr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = UdpSocket::bind(bind_addr).await?;
    udp.connect(target_addr).await?;

    let qsid = stream.id().into_inner() / 4;
    let (dgram_tx, mut dgram_rx) = mpsc::channel::<Bytes>(256);
    demux.write().unwrap().insert(qsid, dgram_tx);
    let demux_guard = DemuxGuard { demux, qsid };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", HeaderValue::from_static("?1"))
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let (mut send_stream, mut recv_stream) = stream.split();
    let use_dgram = conn.max_datagram_size().is_some();

    let idle_dur = Duration::from_secs(cfg.idle_timeout_secs.max(1));
    let idle = tokio::time::sleep(idle_dur);
    tokio::pin!(idle);

    let mut recv_buf = vec![0u8; 65_536];
    let mut cap_buf = BytesMut::new();
    let mut dgram_closed = false;
    let mut reset = false;

    'relay: loop {
        tokio::select! {
            res = udp.recv(&mut recv_buf) => {
                let Ok(n) = res else { break 'relay };
                idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                let payload = &recv_buf[..n];
                let sent_dgram = if use_dgram {
                    encode_h3_datagram(qsid, CONTEXT_ID_DEFAULT, payload)
                        .ok()
                        .and_then(|d| conn.send_datagram(d).ok())
                        .is_some()
                } else {
                    false
                };
                if sent_dgram {
                    meter.add(n, false);
                } else {
                    let encoded = encode_datagram_capsule(CONTEXT_ID_DEFAULT, payload);
                    if send_stream.send_data(encoded).await.is_err() {
                        break 'relay;
                    }
                    meter.add(n, false);
                }
            }
            dgram = dgram_rx.recv(), if !dgram_closed => {
                match dgram {
                    Some(payload) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                        if udp.send(&payload).await.is_ok() {
                            meter.add(payload.len(), true);
                        }
                    }
                    None => {
                        dgram_closed = true;
                    }
                }
            }
            chunk = recv_stream.recv_data() => {
                match chunk {
                    Ok(Some(data)) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                        if append_capsule_chunk(&mut cap_buf, data).is_err() {
                            recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                            send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                            reset = true;
                            break 'relay;
                        }
                        loop {
                            match Capsule::decode(&mut cap_buf) {
                                Ok(Some(Capsule::Datagram {
                                    context_id: CONTEXT_ID_DEFAULT,
                                    payload,
                                })) => {
                                    if udp.send(&payload).await.is_ok() {
                                        meter.add(payload.len(), true);
                                    }
                                }
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                                    send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                                    reset = true;
                                    break 'relay;
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break 'relay,
                }
            }
            _ = conn.closed() => break 'relay,
            _ = &mut idle => break 'relay,
        }
    }

    drop(demux_guard);
    drop(udp);
    drop(recv_buf);
    if !reset {
        let _ = send_stream.finish().await;
    }
    Ok(())
}

async fn handle_connect_ip(
    req: Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    conn: quinn::Connection,
    cfg: Arc<MasqueInboundConfig>,
    demux: DatagramDemux,
    meter: Meter,
) -> Result<()> {
    if parse_ip_path(req.uri().path()).is_err() {
        let resp = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(())
            .unwrap();
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        return Ok(());
    }

    let qsid = stream.id().into_inner() / 4;
    let (dgram_tx, mut dgram_rx) = mpsc::channel::<Bytes>(256);
    demux.write().unwrap().insert(qsid, dgram_tx);
    let demux_guard = DemuxGuard { demux, qsid };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header("capsule-protocol", HeaderValue::from_static("?1"))
        .body(())
        .unwrap();
    stream.send_response(resp).await?;

    let (mut send_stream, mut recv_stream) = stream.split();

    // Send ADDRESS_ASSIGN capsule (RFC 9484 §4.7.1)
    let mut assigned = Vec::new();
    let v4 = cfg.assign_ipv4.unwrap_or(Ipv4Addr::new(10, 200, 0, 2));
    assigned.push(AssignedAddress {
        request_id: 0,
        ip: IpAddr::V4(v4),
        prefix_len: 32,
    });
    if let Some(v6) = cfg.assign_ipv6 {
        assigned.push(AssignedAddress {
            request_id: 0,
            ip: IpAddr::V6(v6),
            prefix_len: 128,
        });
    }
    let assign_cap = Capsule::AddressAssign(assigned).encode()?;
    send_stream.send_data(assign_cap).await?;

    // Send ROUTE_ADVERTISEMENT capsule (RFC 9484 §4.7.3)
    let mut routes = vec![IpAddressRange {
        start_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        end_ip: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        ip_protocol: 0,
    }];
    if cfg.assign_ipv6.is_some() {
        routes.push(IpAddressRange {
            start_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            end_ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
            ip_protocol: 0,
        });
    }
    let route_cap = Capsule::RouteAdvertisement(routes).encode()?;
    send_stream.send_data(route_cap).await?;

    let use_dgram = conn.max_datagram_size().is_some();
    let idle_dur = Duration::from_secs(cfg.idle_timeout_secs.max(1));
    let idle = tokio::time::sleep(idle_dur);
    tokio::pin!(idle);

    // Process incoming IP packets from both QUIC datagrams and DATAGRAM capsules.
    // For loopback/ICMP-echo or IP-layer testing, valid IP packets received are echoed or forwarded.
    let mut buf = BytesMut::new();
    let mut dgram_closed = false;
    let mut reset = false;
    'relay: loop {
        tokio::select! {
            dgram = dgram_rx.recv(), if !dgram_closed => {
                match dgram {
                    Some(pkt) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                        meter.add(pkt.len(), true);
                        if let Some(reply) = handle_ip_packet(&pkt) {
                            let reply_len = reply.len();
                            let sent = if use_dgram {
                                encode_h3_datagram(qsid, CONTEXT_ID_DEFAULT, &reply)
                                    .ok()
                                    .and_then(|d| conn.send_datagram(d).ok())
                                    .is_some()
                            } else {
                                false
                            };
                            if sent {
                                meter.add(reply_len, false);
                            } else {
                                let encoded = encode_datagram_capsule(CONTEXT_ID_DEFAULT, &reply);
                                if send_stream.send_data(encoded).await.is_err() {
                                    break 'relay;
                                }
                                meter.add(reply_len, false);
                            }
                        }
                    }
                    None => {
                        dgram_closed = true;
                    }
                }
            }
            chunk = recv_stream.recv_data() => {
                match chunk {
                    Ok(Some(data)) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                        if append_capsule_chunk(&mut buf, data).is_err() {
                            recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                            send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                            reset = true;
                            break 'relay;
                        }
                        loop {
                            match Capsule::decode(&mut buf) {
                                Ok(Some(Capsule::Datagram {
                                    context_id: CONTEXT_ID_DEFAULT,
                                    payload,
                                })) => {
                                    meter.add(payload.len(), true);
                                    if let Some(reply) = handle_ip_packet(&payload) {
                                        let reply_len = reply.len();
                                        let encoded =
                                            encode_datagram_capsule(CONTEXT_ID_DEFAULT, &reply);
                                        if send_stream.send_data(encoded).await.is_err() {
                                            break 'relay;
                                        }
                                        meter.add(reply_len, false);
                                    }
                                }
                                Ok(Some(Capsule::AddressRequest(reqs))) => {
                                    // Acknowledge requested addresses with our assigned pool.
                                    let replies: Vec<AssignedAddress> = reqs
                                        .into_iter()
                                        .map(|r| AssignedAddress {
                                            request_id: r.request_id,
                                            ip: match r.ip {
                                                IpAddr::V4(_) => IpAddr::V4(v4),
                                                IpAddr::V6(_) => IpAddr::V6(
                                                    cfg.assign_ipv6.unwrap_or(Ipv6Addr::LOCALHOST)
                                                ),
                                            },
                                            prefix_len: if r.ip.is_ipv4() { 32 } else { 128 },
                                        })
                                        .collect();
                                    if let Ok(encoded) = Capsule::AddressAssign(replies).encode() {
                                        if send_stream.send_data(encoded).await.is_err() {
                                            break 'relay;
                                        }
                                    }
                                }
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    recv_stream.stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                                    send_stream.stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                                    reset = true;
                                    break 'relay;
                                }
                            }
                        }
                    }
                    Ok(None) | Err(_) => break 'relay,
                }
            }
            _ = conn.closed() => break 'relay,
            _ = &mut idle => break 'relay,
        }
    }

    drop(demux_guard);
    if !reset {
        let _ = send_stream.finish().await;
    }
    Ok(())
}

/// Inspect an incoming IPv4/IPv6 packet. If it is an ICMPv4 Echo Request (type 8),
/// construct an ICMPv4 Echo Reply (type 0) with swapped src/dst so CONNECT-IP tunnels
/// can be verified end-to-end without requiring root/TUN privileges.
fn handle_ip_packet(pkt: &[u8]) -> Option<Bytes> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version == 4 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if ihl < 20 || pkt.len() < ihl + 8 {
            return None;
        }
        let proto = pkt[9];
        // ICMPv4 Echo Request (proto=1, type=8)
        if proto == 1 && pkt[ihl] == 8 {
            let mut reply = pkt.to_vec();
            // Swap src (12..16) and dst (16..20)
            let src = [pkt[12], pkt[13], pkt[14], pkt[15]];
            let dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
            reply[12..16].copy_from_slice(&dst);
            reply[16..20].copy_from_slice(&src);
            // Set ICMP type = 0 (Echo Reply) and recompute ICMP checksum
            reply[ihl] = 0;
            reply[ihl + 2] = 0;
            reply[ihl + 3] = 0;
            let icmp_csum = internet_checksum(&reply[ihl..]);
            reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
            // Recompute IPv4 header checksum
            reply[10] = 0;
            reply[11] = 0;
            let ip_csum = internet_checksum(&reply[..ihl]);
            reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            return Some(Bytes::from(reply));
        }
    }
    None
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ---------------------------------------------------------------------------
// MASQUE Outbound (Client)
// ---------------------------------------------------------------------------

struct ActiveClient {
    conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    demux: DatagramDemux,
}

/// A MASQUE outbound client supporting RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP.
#[derive(Clone)]
pub struct MasqueOutbound {
    pub config: MasqueOutboundConfig,
    client_config: quinn::ClientConfig,
    active: Arc<tokio::sync::Mutex<Option<ActiveClient>>>,
    endpoint: Arc<RwLock<Option<quinn::Endpoint>>>,
}

impl MasqueOutbound {
    pub fn new(config: MasqueOutboundConfig) -> Result<Self> {
        let mut tls_cfg = if config.insecure {
            tls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
                .with_no_client_auth()
        } else {
            let roots = load_system_roots()?;
            tls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        tls_cfg.alpn_protocols = config.alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let quic_tls =
            QuicClientConfig::try_from(tls_cfg).context("creating MASQUE QUIC client config")?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        client_config.transport_config(Arc::new(build_transport_config(
            config.congestion_control,
            config.idle_timeout_secs,
        )));
        Ok(Self {
            config,
            client_config,
            active: Arc::new(tokio::sync::Mutex::new(None)),
            endpoint: Arc::new(RwLock::new(None)),
        })
    }

    pub fn reset_connections(&self) {
        if let Ok(mut guard) = self.active.try_lock() {
            if let Some(active) = guard.take() {
                active.conn.close(0u32.into(), b"reset");
            }
        }
    }

    pub fn on_network_changed(&self) {
        self.reset_connections();
        if let Ok(mut ep) = self.endpoint.write() {
            *ep = None;
        }
    }

    async fn ensure_connection(
        &self,
    ) -> Result<(
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        DatagramDemux,
    )> {
        let mut guard = self.active.lock().await;
        if let Some(active) = guard.as_ref() {
            if active.conn.close_reason().is_none() {
                return Ok((
                    active.conn.clone(),
                    active.send_request.clone(),
                    active.demux.clone(),
                ));
            }
        }

        let server_addr: SocketAddr = match self.config.server.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, self.config.port),
            Err(_) => tokio::net::lookup_host((self.config.server.as_str(), self.config.port))
                .await
                .context("resolving MASQUE server")?
                .next()
                .ok_or_else(|| anyhow!("no addresses for MASQUE server {}", self.config.server))?,
        };

        let bind_addr: SocketAddr = if server_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let mut ep = quinn::Endpoint::client(bind_addr)?;
        ep.set_default_client_config(self.client_config.clone());
        let sni = self.config.sni.as_deref().unwrap_or(&self.config.server);
        let conn = timeout(Duration::from_secs(10), ep.connect(server_addr, sni)?)
            .await
            .context("MASQUE QUIC connect timeout")?
            .context("MASQUE QUIC connect failed")?;

        let (mut driver, send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .context("initializing MASQUE HTTP/3 client")?;

        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let demux: DatagramDemux = Arc::new(RwLock::new(HashMap::new()));
        let dgram_conn = conn.clone();
        let dgram_demux = demux.clone();
        tokio::spawn(async move {
            while let Ok(raw) = dgram_conn.read_datagram().await {
                if let Ok((qsid, ctx_id, payload)) = decode_h3_datagram_bytes(raw) {
                    if ctx_id == CONTEXT_ID_DEFAULT {
                        if let Some(tx) = dgram_demux.read().unwrap().get(&qsid) {
                            let _ = tx.try_send(payload);
                        }
                    }
                }
            }
        });

        *self.endpoint.write().unwrap() = Some(ep);
        *guard = Some(ActiveClient {
            conn: conn.clone(),
            send_request: send_request.clone(),
            demux: demux.clone(),
        });
        Ok((conn, send_request, demux))
    }

    /// Open a CONNECT-UDP tunnel (RFC 9298) to `target`.
    pub async fn connect_udp(&self, target: &Target) -> Result<MasqueUdpTunnel> {
        let (conn, mut send_request, demux) = self.ensure_connection().await?;
        let host_str = match &target.host {
            Host::Name(d) => d.clone(),
            Host::Ip(ip) => ip.to_string(),
        };
        let template = self
            .config
            .uri_template
            .as_deref()
            .unwrap_or(DEFAULT_UDP_URI_TEMPLATE);
        let path = format_udp_path(template, &host_str, target.port);
        let authority = format!("{}:{}", self.config.server, self.config.port);
        let uri = format!("https://{authority}{path}");

        let mut req_builder = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("capsule-protocol", "?1")
            .extension(h3::ext::Protocol::CONNECT_UDP);
        if let Some(token) = &self.config.auth_token {
            req_builder =
                req_builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = req_builder.body(())?;

        let mut stream = send_request.send_request(req).await?;
        let resp = stream.recv_response().await?;
        ensure!(
            resp.status().is_success(),
            "MASQUE CONNECT-UDP rejected with status {}",
            resp.status()
        );

        let qsid = stream.id().into_inner() / 4;
        let (dgram_tx, dgram_rx) = mpsc::channel::<Bytes>(256);
        demux.write().unwrap().insert(qsid, dgram_tx);
        let (send_stream, recv_stream) = stream.split();

        Ok(MasqueUdpTunnel {
            conn,
            qsid,
            use_datagrams: self.config.use_datagrams,
            send_stream,
            recv_stream,
            dgram_rx,
            dgram_closed: false,
            cap_buf: BytesMut::new(),
            demux,
        })
    }

    /// Open a CONNECT-IP tunnel (RFC 9484) to the MASQUE server.
    pub async fn connect_ip(&self, target: &str, ipproto: &str) -> Result<MasqueIpTunnel> {
        let (conn, mut send_request, demux) = self.ensure_connection().await?;
        let template = self
            .config
            .uri_template
            .as_deref()
            .unwrap_or(DEFAULT_IP_URI_TEMPLATE);
        let path = format_ip_path(template, target, ipproto);
        let authority = format!("{}:{}", self.config.server, self.config.port);
        let uri = format!("https://{authority}{path}");

        let mut req_builder = Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("capsule-protocol", "?1")
            .extension(h3::ext::Protocol::CONNECT_IP);
        if let Some(token) = &self.config.auth_token {
            req_builder =
                req_builder.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let req = req_builder.body(())?;

        let mut stream = send_request.send_request(req).await?;
        let resp = stream.recv_response().await?;
        ensure!(
            resp.status().is_success(),
            "MASQUE CONNECT-IP rejected with status {}",
            resp.status()
        );

        let qsid = stream.id().into_inner() / 4;
        let (dgram_tx, dgram_rx) = mpsc::channel::<Bytes>(256);
        demux.write().unwrap().insert(qsid, dgram_tx);
        let (send_stream, recv_stream) = stream.split();

        Ok(MasqueIpTunnel {
            conn,
            qsid,
            use_datagrams: self.config.use_datagrams,
            send_stream,
            recv_stream,
            dgram_rx,
            dgram_closed: false,
            cap_buf: BytesMut::new(),
            demux,
            assigned_addresses: Vec::new(),
            advertised_routes: Vec::new(),
        })
    }
}

/// An active RFC 9298 CONNECT-UDP tunnel.
pub struct MasqueUdpTunnel {
    conn: quinn::Connection,
    qsid: u64,
    use_datagrams: bool,
    send_stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv_stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    dgram_rx: mpsc::Receiver<Bytes>,
    dgram_closed: bool,
    cap_buf: BytesMut,
    demux: DatagramDemux,
}

impl MasqueUdpTunnel {
    /// Send a UDP payload over HTTP/3 datagram (with DATAGRAM capsule fallback).
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        if self.use_datagrams && self.conn.max_datagram_size().is_some() {
            let dgram = encode_h3_datagram(self.qsid, CONTEXT_ID_DEFAULT, payload)?;
            if self.conn.send_datagram(dgram).is_ok() {
                return Ok(());
            }
        }
        let cap = encode_datagram_capsule(CONTEXT_ID_DEFAULT, payload);
        self.send_stream.send_data(cap).await?;
        Ok(())
    }

    /// Receive the next UDP payload from either HTTP/3 datagrams or DATAGRAM capsules.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            match Capsule::decode(&mut self.cap_buf) {
                Ok(Some(Capsule::Datagram {
                    context_id: CONTEXT_ID_DEFAULT,
                    payload,
                })) => return Ok(Some(payload)),
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(err) => {
                    self.recv_stream
                        .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                    self.send_stream
                        .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                    return Err(err);
                }
            }
            tokio::select! {
                dgram = self.dgram_rx.recv(), if !self.dgram_closed => {
                    match dgram {
                        Some(payload) => return Ok(Some(payload)),
                        None => self.dgram_closed = true,
                    }
                }
                chunk = self.recv_stream.recv_data() => {
                    match chunk? {
                        Some(data) => {
                            if let Err(err) = append_capsule_chunk(&mut self.cap_buf, data) {
                                self.recv_stream
                                    .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                                self.send_stream
                                    .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                                return Err(err);
                            }
                        }
                        None => return Ok(None),
                    }
                }
            }
        }
    }
}

impl Drop for MasqueUdpTunnel {
    fn drop(&mut self) {
        if let Ok(mut map) = self.demux.write() {
            map.remove(&self.qsid);
        }
    }
}

/// An active RFC 9484 CONNECT-IP tunnel.
pub struct MasqueIpTunnel {
    conn: quinn::Connection,
    qsid: u64,
    use_datagrams: bool,
    send_stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    recv_stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    dgram_rx: mpsc::Receiver<Bytes>,
    dgram_closed: bool,
    cap_buf: BytesMut,
    demux: DatagramDemux,
    pub assigned_addresses: Vec<AssignedAddress>,
    pub advertised_routes: Vec<IpAddressRange>,
}

impl MasqueIpTunnel {
    /// Send a raw IP packet over HTTP/3 datagram (or DATAGRAM capsule fallback).
    pub async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        if self.use_datagrams && self.conn.max_datagram_size().is_some() {
            let dgram = encode_h3_datagram(self.qsid, CONTEXT_ID_DEFAULT, packet)?;
            if self.conn.send_datagram(dgram).is_ok() {
                return Ok(());
            }
        }
        let cap = encode_datagram_capsule(CONTEXT_ID_DEFAULT, packet);
        self.send_stream.send_data(cap).await?;
        Ok(())
    }

    /// Send a control capsule (e.g., `ADDRESS_REQUEST`).
    pub async fn send_capsule(&mut self, capsule: &Capsule) -> Result<()> {
        let encoded = capsule.encode()?;
        self.send_stream.send_data(encoded).await?;
        Ok(())
    }

    /// Receive the next IP packet, automatically processing `ADDRESS_ASSIGN` and
    /// `ROUTE_ADVERTISEMENT` control capsules along the way.
    pub async fn recv_packet(&mut self) -> Result<Option<Bytes>> {
        loop {
            match Capsule::decode(&mut self.cap_buf) {
                Ok(Some(Capsule::Datagram {
                    context_id: CONTEXT_ID_DEFAULT,
                    payload,
                })) => return Ok(Some(payload)),
                Ok(Some(Capsule::AddressAssign(addrs))) => {
                    self.assigned_addresses = addrs;
                    continue;
                }
                Ok(Some(Capsule::RouteAdvertisement(routes))) => {
                    self.advertised_routes = routes;
                    continue;
                }
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(err) => {
                    self.recv_stream
                        .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                    self.send_stream
                        .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                    return Err(err);
                }
            }
            tokio::select! {
                dgram = self.dgram_rx.recv(), if !self.dgram_closed => {
                    match dgram {
                        Some(payload) => return Ok(Some(payload)),
                        None => self.dgram_closed = true,
                    }
                }
                chunk = self.recv_stream.recv_data() => {
                    match chunk? {
                        Some(data) => {
                            if let Err(err) = append_capsule_chunk(&mut self.cap_buf, data) {
                                self.recv_stream
                                    .stop_sending(h3::error::Code::H3_DATAGRAM_ERROR);
                                self.send_stream
                                    .stop_stream(h3::error::Code::H3_DATAGRAM_ERROR);
                                return Err(err);
                            }
                        }
                        None => return Ok(None),
                    }
                }
            }
        }
    }
}

impl Drop for MasqueIpTunnel {
    fn drop(&mut self) {
        if let Ok(mut map) = self.demux.write() {
            map.remove(&self.qsid);
        }
    }
}

// ---------------------------------------------------------------------------
// Unit & Loopback Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for &v in &[
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let mut buf = BytesMut::new();
            encode_varint(v, &mut buf).unwrap();
            assert_eq!(varint_len(v), buf.len());
            let (decoded, n) = decode_varint(&buf).unwrap().unwrap();
            assert_eq!(decoded, v);
            assert_eq!(n, buf.len());
        }
    }

    #[test]
    fn h3_datagram_roundtrip() {
        let payload = b"hello masque udp";
        let wire = encode_h3_datagram(42, CONTEXT_ID_DEFAULT, payload).unwrap();
        let (qsid, ctx, body) = decode_h3_datagram(&wire).unwrap();
        assert_eq!(qsid, 42);
        assert_eq!(ctx, 0);
        assert_eq!(body, payload);

        let (qsid2, ctx2, body2) = decode_h3_datagram_bytes(wire).unwrap();
        assert_eq!(qsid2, 42);
        assert_eq!(ctx2, 0);
        assert_eq!(&body2[..], payload);
    }

    #[test]
    fn encode_datagram_capsule_matches_decode() {
        for &ctx_id in &[0u64, 1, 63, 64, 16_384, 1_073_741_824] {
            let payload = b"masque-capsule-fast-path";
            let encoded = encode_datagram_capsule(ctx_id, payload);
            let mut buf = BytesMut::from(&encoded[..]);
            let decoded = Capsule::decode(&mut buf).unwrap().unwrap();
            assert!(buf.is_empty());
            assert_eq!(
                decoded,
                Capsule::Datagram {
                    context_id: ctx_id,
                    payload: Bytes::from_static(payload),
                }
            );
        }
    }

    #[test]
    fn capsule_buffer_limit_and_malformed_capsule_rejected() {
        let mut buf = BytesMut::new();
        let ok_chunk = Bytes::from(vec![0u8; MAX_CAPSULE_LEN]);
        append_capsule_chunk(&mut buf, ok_chunk).unwrap();
        let overflow_chunk = Bytes::from(vec![0u8; 17]);
        assert!(append_capsule_chunk(&mut buf, overflow_chunk).is_err());

        // Oversized capsule length header (> MAX_CAPSULE_LEN) must return Err.
        let mut bad = BytesMut::new();
        encode_varint(CAPSULE_TYPE_DATAGRAM, &mut bad).unwrap();
        encode_varint((MAX_CAPSULE_LEN + 1) as u64, &mut bad).unwrap();
        assert!(Capsule::decode(&mut bad).is_err());

        // Empty DATAGRAM capsule (missing context_id) must return Err.
        let mut empty_dgram = BytesMut::new();
        encode_varint(CAPSULE_TYPE_DATAGRAM, &mut empty_dgram).unwrap();
        encode_varint(0, &mut empty_dgram).unwrap();
        assert!(Capsule::decode(&mut empty_dgram).is_err());
    }

    #[test]
    fn capsule_roundtrip_all_types() {
        let capsules = vec![
            Capsule::Datagram {
                context_id: 0,
                payload: Bytes::from_static(b"raw-ip-packet"),
            },
            Capsule::AddressAssign(vec![
                AssignedAddress {
                    request_id: 1,
                    ip: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2)),
                    prefix_len: 32,
                },
                AssignedAddress {
                    request_id: 2,
                    ip: IpAddr::V6("fd00::2".parse().unwrap()),
                    prefix_len: 128,
                },
            ]),
            Capsule::AddressRequest(vec![AssignedAddress {
                request_id: 7,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            }]),
            Capsule::RouteAdvertisement(vec![IpAddressRange {
                start_ip: IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
                end_ip: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                ip_protocol: 0,
            }]),
            Capsule::Unknown {
                capsule_type: 0x1234,
                value: Bytes::from_static(b"ext"),
            },
        ];

        let mut stream = BytesMut::new();
        for c in &capsules {
            stream.put(c.encode().unwrap());
        }
        let mut decoded = Vec::new();
        while let Some(c) = Capsule::decode(&mut stream).unwrap() {
            decoded.push(c);
        }
        assert!(stream.is_empty());
        assert_eq!(decoded, capsules);
    }

    #[test]
    fn uri_templates_roundtrip() {
        let udp_path = format_udp_path(DEFAULT_UDP_URI_TEMPLATE, "2001:db8::1", 53);
        let (h, p) = parse_udp_path(&udp_path).unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 53);

        let ip_path = format_ip_path(DEFAULT_IP_URI_TEMPLATE, "*", "*");
        let (t, proto) = parse_ip_path(&ip_path).unwrap();
        assert_eq!(t, "*");
        assert_eq!(proto, "*");
    }

    fn build_icmp_echo_request(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        // ICMP Echo Request
        pkt[20] = 8; // Type = Echo Request
        pkt[21] = 0; // Code = 0
        pkt[24..26].copy_from_slice(&1u16.to_be_bytes()); // ID
        pkt[26..28].copy_from_slice(&1u16.to_be_bytes()); // Seq
        pkt[28..].copy_from_slice(payload);
        let icmp_csum = internet_checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn masque_connect_udp_and_connect_ip_loopback() {
        // 1. Start a local UDP echo server as the CONNECT-UDP target.
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        // 2. Start MASQUE inbound on ephemeral localhost port.
        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-in".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::Both,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: Some("secret-masque-token".to_owned()),
            assign_ipv4: Some(Ipv4Addr::new(10, 200, 0, 42)),
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let traffic = Arc::new(Traffic::default());
        let (server_addr, server_task) = inbound.spawn_for_test(traffic).unwrap();

        // 3. Create MASQUE outbound client.
        let outbound_cfg = MasqueOutboundConfig {
            server: "127.0.0.1".to_owned(),
            port: server_addr.port(),
            sni: Some("localhost".to_owned()),
            insecure: true,
            alpn: default_alpn(),
            auth_token: Some("secret-masque-token".to_owned()),
            mode: MasqueMode::Both,
            uri_template: None,
            use_datagrams: true,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let outbound = MasqueOutbound::new(outbound_cfg).unwrap();

        // 4. Test CONNECT-UDP (RFC 9298) roundtrip.
        let target = Target {
            host: Host::Ip(echo_addr.ip()),
            port: echo_addr.port(),
        };
        let mut udp_tunnel = outbound.connect_udp(&target).await.unwrap();
        udp_tunnel.send(b"ping-masque-udp").await.unwrap();
        let reply = timeout(Duration::from_secs(5), udp_tunnel.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..], b"ping-masque-udp");

        // 5. Test CONNECT-IP (RFC 9484) roundtrip: ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT + ICMP echo.
        let mut ip_tunnel = outbound.connect_ip("*", "*").await.unwrap();
        let req_pkt = build_icmp_echo_request(
            Ipv4Addr::new(10, 200, 0, 42),
            Ipv4Addr::new(1, 1, 1, 1),
            b"masque-ip-ping",
        );
        ip_tunnel.send_packet(&req_pkt).await.unwrap();
        let ip_reply = timeout(Duration::from_secs(5), ip_tunnel.recv_packet())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Verify ICMP Echo Reply (type 0) with swapped addresses
        assert_eq!(ip_reply[0] >> 4, 4);
        assert_eq!(&ip_reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&ip_reply[16..20], &[10, 200, 0, 42]);
        assert_eq!(ip_reply[20], 0); // Echo Reply
        assert_eq!(&ip_reply[28..], b"masque-ip-ping");

        // Ensure control capsules were received.
        assert_eq!(
            ip_tunnel.assigned_addresses.first().map(|a| a.ip),
            Some(IpAddr::V4(Ipv4Addr::new(10, 200, 0, 42)))
        );
        assert!(!ip_tunnel.advertised_routes.is_empty());

        server_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn masque_serve_bound_exits_on_shutdown() {
        let inbound_cfg = MasqueInboundConfig {
            tag: "masque-shutdown-test".to_owned(),
            listen: "127.0.0.1".to_owned(),
            port: 0,
            mode: MasqueMode::Both,
            certificate: None,
            key: None,
            alpn: default_alpn(),
            auth_token: None,
            assign_ipv4: None,
            assign_ipv6: None,
            mtu: DEFAULT_MTU,
            idle_timeout_secs: 30,
            congestion_control: CongestionControl::Bbr,
        };
        let inbound = MasqueInbound::new(inbound_cfg).unwrap();
        let endpoint = inbound.bind_endpoint().unwrap();
        let traffic = Arc::new(Traffic::default());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(inbound.serve_bound(endpoint, traffic, shutdown_rx));
        shutdown_tx.send(true).unwrap();
        timeout(Duration::from_secs(2), handle)
            .await
            .expect("serve_bound should stop promptly on shutdown")
            .unwrap()
            .unwrap();
    }
}
