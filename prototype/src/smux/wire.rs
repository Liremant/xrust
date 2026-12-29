// SPDX-License-Identifier: MPL-2.0
//! sing-mux outer records are big-endian. Only SMUX frame headers are little-endian.
use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::{Host, Target};
use crate::udp::Packet;

pub(super) const OPEN: u8 = 0;
pub(super) const FIN: u8 = 1;
pub(super) const DATA: u8 = 2;
const PING: u8 = 3;
pub(super) const PAD_RECORDS: usize = 16;

const DOMAIN: &str = "sp.mux.sing-box.arpa";
const PORT: u16 = 444;

pub(crate) fn sentinel(target: &Target) -> bool {
    target.port == PORT && matches!(&target.host, Host::Name(name) if name == DOMAIN)
}

pub(crate) fn carrier_target() -> Target {
    Target {
        host: Host::Name(DOMAIN.into()),
        port: PORT,
    }
}

pub(super) fn hello(pad: bool) -> Result<Vec<u8>> {
    if !pad {
        return Ok(vec![0, 0]);
    }
    let bytes = padding()?;
    let mut buf = vec![1, 0, 1];
    buf.extend((bytes.len() as u16).to_be_bytes());
    buf.extend(bytes);
    Ok(buf)
}

pub(super) async fn preface(r: &mut (impl AsyncRead + Unpin)) -> Result<bool> {
    let version = r.read_u8().await?;
    ensure!(r.read_u8().await? == 0, "unsupported sing-mux protocol");
    match version {
        0 => Ok(false),
        1 => match r.read_u8().await? {
            0 => Ok(false),
            1 => {
                let mut skip = vec![0; r.read_u16().await? as usize];
                r.read_exact(&mut skip).await?;
                Ok(true)
            }
            _ => bail!("invalid SMUX padding option"),
        },
        _ => bail!("unsupported sing-mux version"),
    }
}

pub(super) fn padding() -> Result<Vec<u8>> {
    let mut random = [0; 769];
    aws_lc_rs::rand::fill(&mut random).map_err(|_| anyhow::anyhow!("SMUX padding RNG failed"))?;
    let len = 256 + usize::from(u16::from_be_bytes([random[0], random[1]]) % 512);
    Ok(random[2..2 + len].to_vec())
}

pub(super) fn padded(payload: &[u8]) -> Result<Vec<u8>> {
    let pad = padding()?;
    let mut buf = Vec::with_capacity(4 + payload.len() + pad.len());
    buf.extend(u16::try_from(payload.len())?.to_be_bytes());
    buf.extend((pad.len() as u16).to_be_bytes());
    buf.extend(payload);
    buf.extend(pad);
    Ok(buf)
}

pub(super) fn encode(cmd: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend([1, cmd]);
    buf.extend((payload.len() as u16).to_le_bytes());
    buf.extend(id.to_le_bytes());
    buf.extend(payload);
    buf
}

pub(super) struct Frames<R> {
    input: R,
    remaining: usize,
    record: std::io::Cursor<Vec<u8>>,
}

impl<R: AsyncRead + Unpin> Frames<R> {
    pub(super) fn new(input: R, padding: bool) -> Self {
        Self {
            input,
            remaining: if padding { PAD_RECORDS } else { 0 },
            record: Default::default(),
        }
    }

    // Padding records can split a header, or contain several complete frames.
    async fn exact(&mut self, mut dst: &mut [u8]) -> Result<()> {
        while !dst.is_empty() {
            let n = self.record.read(dst).await?;
            dst = &mut dst[n..];
            if dst.is_empty() {
                break;
            }
            if self.remaining == 0 {
                self.input.read_exact(dst).await?;
                break;
            }
            let size = self.input.read_u16().await? as usize;
            let pad = self.input.read_u16().await? as usize;
            let mut record = vec![0; size + pad];
            self.input.read_exact(&mut record).await?;
            record.truncate(size);
            self.record = std::io::Cursor::new(record);
            self.remaining -= 1;
        }
        Ok(())
    }

    pub(super) async fn next(&mut self) -> Result<(u8, u32, Vec<u8>)> {
        let mut h = [0; 8];
        self.exact(&mut h).await?;
        let cmd = h[1];
        let size = u16::from_le_bytes([h[2], h[3]]) as usize;
        let id = u32::from_le_bytes(h[4..].try_into().unwrap());
        ensure!(
            h[0] == 1 && cmd <= PING && (cmd == DATA || size == 0) && (cmd == PING) == (id == 0),
            "invalid SMUX header"
        );
        let mut data = vec![0; size];
        self.exact(&mut data).await?;
        Ok((cmd, id, data))
    }
}

async fn destination(r: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
    let target = read_socks_target(r).await?;
    ensure!(
        target.port != 0 && !sentinel(&target),
        "reserved SMUX destination"
    );
    Ok(target)
}

pub(super) async fn request(r: &mut (impl AsyncRead + Unpin)) -> Result<(u16, Target)> {
    let flags = r.read_u16().await?;
    ensure!(matches!(flags, 0 | 1 | 3), "invalid SMUX flags");
    Ok((flags, destination(r).await?))
}

pub(crate) async fn packet(
    r: &mut (impl AsyncRead + Unpin),
    fixed: Option<&Target>,
) -> Result<Packet> {
    let target = match fixed {
        Some(t) => t.clone(),
        None => destination(r).await?,
    };
    let mut data = vec![0; r.read_u16().await? as usize];
    r.read_exact(&mut data).await?;
    Ok(Packet { target, data })
}

pub(crate) fn datagram(target: Option<&Target>, data: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(data.len() + 24);
    if let Some(target) = target {
        put_socks_target(&mut buf, target)?;
    }
    buf.extend(u16::try_from(data.len())?.to_be_bytes());
    buf.extend(data);
    Ok(buf)
}
