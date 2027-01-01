// SPDX-License-Identifier: MPL-2.0
//! TCP Brutal configuration, `_BrutalBwExchange:0` wire protocol, and Linux
//! `TCP_BRUTAL_PARAMS` socket control matching `Jolymmiles/Xray-core`.

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::routing::{Host, Target};

pub(crate) const MIN_SPEED_BPS: u64 = 65_536;
const BRUTAL_DOMAIN: &str = "_BrutalBwExchange";
const MAX_DIAGNOSTIC_LEN: usize = 65_535;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BrutalOpts {
    pub enabled: bool,
    pub up: String,
    pub down: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BrutalConfig {
    pub send_bps: u64,
    pub recv_bps: u64,
}

impl BrutalOpts {
    pub(crate) fn compile(self) -> Result<Option<BrutalConfig>> {
        if !self.enabled {
            return Ok(None);
        }
        let send_bps = parse_rate(&self.up)
            .with_context(|| format!("invalid brutal up rate {:?}", self.up))?;
        let recv_bps = parse_rate(&self.down)
            .with_context(|| format!("invalid brutal down rate {:?}", self.down))?;
        ensure!(
            send_bps >= MIN_SPEED_BPS,
            "brutal up rate {send_bps} B/s is below minimum {MIN_SPEED_BPS} B/s"
        );
        ensure!(
            recv_bps >= MIN_SPEED_BPS,
            "brutal down rate {recv_bps} B/s is below minimum {MIN_SPEED_BPS} B/s"
        );
        Ok(Some(BrutalConfig { send_bps, recv_bps }))
    }
}

pub(crate) fn parse_rate(value: &str) -> Result<u64> {
    if value.is_empty() {
        return Ok(0);
    }
    ensure!(
        value.trim() == value,
        "brutal rate must not have leading or trailing whitespace"
    );

    let digit_end = value.bytes().take_while(|b| b.is_ascii_digit()).count();
    ensure!(digit_end > 0, "brutal rate must start with digits");

    let num: u64 = value[..digit_end]
        .parse()
        .context("brutal rate integer overflow")?;
    let unit = value[digit_end..].trim_start();

    let bps = match unit {
        "" | "Mbps" => num.checked_mul(125_000),
        "bps" => Some(num / 8),
        "Bps" => Some(num),
        "Kbps" => num.checked_mul(125),
        "KBps" => num.checked_mul(1_000),
        "MBps" => num.checked_mul(1_000_000),
        "Gbps" => num.checked_mul(125_000_000),
        "GBps" => num.checked_mul(1_000_000_000),
        "Tbps" => num.checked_mul(125_000_000_000),
        "TBps" => num.checked_mul(1_000_000_000_000),
        _ => bail!("unknown brutal rate unit {unit:?}"),
    };

    bps.context("brutal rate overflow")
}

pub(super) fn is_brutal_dest(target: &Target) -> bool {
    target.port == 0
        && matches!(&target.host, Host::Name(name) if name.eq_ignore_ascii_case(BRUTAL_DOMAIN))
}

pub(super) fn brutal_target() -> Target {
    Target {
        host: Host::Name(BRUTAL_DOMAIN.into()),
        port: 0,
    }
}

async fn read_uvarint(stream: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let mut val = 0u64;
    for i in 0..10u32 {
        let b = stream.read_u8().await?;
        if i == 9 && b > 1 {
            bail!("uvarint overflow");
        }
        val |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(val);
        }
    }
    bail!("uvarint overflow")
}

fn encode_uvarint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

async fn read_uvarint_string(
    stream: &mut (impl AsyncRead + Unpin),
    max_len: usize,
) -> Result<String> {
    let len = read_uvarint(stream).await?;
    ensure!(
        len <= max_len as u64,
        "diagnostic length {len} exceeds maximum {max_len}"
    );
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    String::from_utf8(buf).context("invalid UTF-8 in diagnostic message")
}

async fn write_brutal_failure(stream: &mut (impl AsyncWrite + Unpin), msg: &str) -> Result<()> {
    let len = encode_uvarint(msg.len() as u64);
    let mut buf = Vec::with_capacity(1 + len.len() + msg.len());
    buf.push(0u8);
    buf.extend_from_slice(&len);
    buf.extend_from_slice(msg.as_bytes());
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

pub(super) async fn client_exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    cfg: BrutalConfig,
    fd: Option<super::CarrierSocket>,
) -> Result<u64> {
    stream.write_all(&cfg.recv_bps.to_be_bytes()).await?;
    stream.flush().await?;

    match stream.read_u8().await? {
        0 => {}
        1 => {
            let msg = read_uvarint_string(stream, MAX_DIAGNOSTIC_LEN).await?;
            bail!("SMUX brutal stream rejected: {msg}");
        }
        status => bail!("invalid SMUX stream status: {status}"),
    }

    let server_recv_bps = match stream.read_u8().await? {
        1 => {
            let mut buf = [0u8; 8];
            stream.read_exact(&mut buf).await?;
            u64::from_be_bytes(buf)
        }
        0 => {
            let msg = read_uvarint_string(stream, MAX_DIAGNOSTIC_LEN).await?;
            bail!("TCP Brutal rejected by server: {msg}");
        }
        status => bail!("invalid TCP Brutal status: {status}"),
    };

    let negotiated = cfg.send_bps.min(server_recv_bps);
    ensure!(
        negotiated >= MIN_SPEED_BPS,
        "negotiated TCP Brutal rate {negotiated} B/s is below minimum {MIN_SPEED_BPS} B/s"
    );

    let socket = fd.context("TCP Brutal unavailable on this transport")?;
    set_brutal_options(&socket, negotiated)?;

    Ok(negotiated)
}

pub(super) async fn server_exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    flags: u16,
    cfg: Option<BrutalConfig>,
    fd: Option<super::CarrierSocket>,
    negotiated_flag: &AtomicBool,
) -> Result<bool> {
    stream.write_all(&[0u8]).await?;
    stream.flush().await?;

    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await?;
    let client_recv_bps = u64::from_be_bytes(buf);

    if flags != 0 {
        write_brutal_failure(stream, "TCP Brutal requires TCP stream").await?;
        return Ok(false);
    }

    let Some(cfg) = cfg else {
        write_brutal_failure(stream, "TCP Brutal is not enabled").await?;
        return Ok(false);
    };

    if client_recv_bps < MIN_SPEED_BPS {
        write_brutal_failure(stream, "client receive rate below minimum").await?;
        return Ok(false);
    }

    if negotiated_flag.swap(true, Ordering::AcqRel) {
        write_brutal_failure(stream, "TCP Brutal already negotiated").await?;
        return Ok(false);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, fd);
        write_brutal_failure(stream, "TCP Brutal is only supported on Linux").await?;
        return Ok(false);
    }

    #[cfg(target_os = "linux")]
    {
        let Some(fd) = fd else {
            write_brutal_failure(stream, "TCP Brutal unavailable on this transport").await?;
            return Ok(false);
        };

        let rate = cfg.send_bps.min(client_recv_bps);
        if let Err(err) = set_brutal_options(&fd, rate) {
            crate::log::debug("smux", &format!("TCP Brutal unavailable: {err:#}"));
            write_brutal_failure(stream, "Brutal socket control failed").await?;
            return Ok(true);
        }

        let mut resp = [0u8; 9];
        resp[0] = 1u8;
        resp[1..9].copy_from_slice(&cfg.recv_bps.to_be_bytes());
        stream.write_all(&resp).await?;
        stream.flush().await?;
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn set_brutal_options(socket: &std::net::TcpStream, rate_bps: u64) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    const TCP_BRUTAL_PARAMS: libc::c_int = 23301;

    #[repr(C)]
    struct TcpBrutalParams {
        rate: u64,
        cwnd_gain: u32,
        _pad: u32,
    }

    const _: () = assert!(std::mem::size_of::<TcpBrutalParams>() == 16);

    fn is_brutal_congestion(fd: i32) -> bool {
        let mut buf = [0u8; 32];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return false;
        }
        let raw = &buf[..usize::min(len as usize, buf.len())];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        &raw[..end] == b"brutal"
    }

    let cc = b"brutal";
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            cc.as_ptr().cast(),
            cc.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt(TCP_CONGESTION, \"brutal\") failed");
    }

    let params = TcpBrutalParams {
        rate: rate_bps,
        cwnd_gain: 20,
        _pad: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            (&params as *const TcpBrutalParams).cast(),
            std::mem::size_of::<TcpBrutalParams>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt(TCP_BRUTAL_PARAMS) failed");
    }

    ensure!(is_brutal_congestion(fd), "TCP Brutal was not applied");
    crate::log::debug(
        "smux",
        &format!("TCP_CONGESTION=brutal rate={rate_bps} B/s gain=20"),
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn set_brutal_options(socket: &std::net::TcpStream, rate_bps: u64) -> Result<()> {
    let _ = (socket, rate_bps);
    bail!("TCP Brutal is only supported on Linux")
}
