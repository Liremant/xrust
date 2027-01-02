// SPDX-License-Identifier: MPL-2.0
//! sing-mux outer records are big-endian. Only SMUX frame headers are little-endian.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::{Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::{Host, Target};
use crate::udp::Packet;

pub(super) const PROTO_SMUX: u8 = 0;
pub(super) const PROTO_H2MUX: u8 = 2;

pub(super) const OPEN: u8 = 0;
pub(super) const FIN: u8 = 1;
pub(super) const DATA: u8 = 2;
const PING: u8 = 3;
pub(super) const HALF_CLOSE: u8 = 4;
pub(super) const FEATURE_LOGICAL_HALF_CLOSE: u32 = 1 << 0;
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
    hello_proto(PROTO_SMUX, pad)
}

pub(super) fn hello_proto(proto: u8, pad: bool) -> Result<Vec<u8>> {
    if !pad {
        return Ok(vec![0, proto]);
    }
    let mut pad_bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut pad_bytes)
        .map_err(|_| anyhow::anyhow!("SMUX padding RNG failed"))?;
    let mut buf = Vec::with_capacity(5 + pad_bytes.len());
    buf.extend([1, proto, 1, 0, 32]);
    buf.extend(pad_bytes);
    Ok(buf)
}

pub(super) fn hello_v2(pad: bool, features: u32, nonce: [u8; 16]) -> Result<Vec<u8>> {
    let flags = u8::from(pad);
    let pad_len: u16 = if pad { 32 } else { 0 };
    let mut buf = Vec::with_capacity(26 + usize::from(pad_len));
    buf.extend([2, PROTO_SMUX, flags, 0]);
    buf.extend(features.to_be_bytes());
    buf.extend(nonce);
    buf.extend(pad_len.to_be_bytes());
    if pad {
        let mut pad_bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut pad_bytes)
            .map_err(|_| anyhow::anyhow!("SMUX padding RNG failed"))?;
        buf.extend(pad_bytes);
    }
    Ok(buf)
}

pub(super) struct Preface {
    pub protocol: u8,
    pub padding: bool,
    pub v2_response: Option<[u8; 24]>,
    pub logical_half_close: bool,
}

pub(super) async fn preface(r: &mut (impl AsyncRead + Unpin)) -> Result<Preface> {
    let version = r.read_u8().await?;
    let proto = r.read_u8().await?;
    match version {
        0 => {
            ensure!(
                matches!(proto, PROTO_SMUX | PROTO_H2MUX),
                "unsupported sing-mux protocol"
            );
            Ok(Preface {
                protocol: proto,
                padding: false,
                v2_response: None,
                logical_half_close: false,
            })
        }
        1 => {
            ensure!(
                matches!(proto, PROTO_SMUX | PROTO_H2MUX),
                "unsupported sing-mux protocol"
            );
            let padding = match r.read_u8().await? {
                0 => false,
                1 => {
                    let mut skip = vec![0; r.read_u16().await? as usize];
                    r.read_exact(&mut skip).await?;
                    true
                }
                _ => bail!("invalid SMUX padding option"),
            };
            Ok(Preface {
                protocol: proto,
                padding,
                v2_response: None,
                logical_half_close: false,
            })
        }
        2 => {
            ensure!(
                proto == PROTO_SMUX,
                "carrier negotiation is only supported for SMUX"
            );
            let mut rest = [0u8; 24];
            r.read_exact(&mut rest).await?;
            let flags = rest[0];
            let reserved = rest[1];
            let features = u32::from_be_bytes(rest[2..6].try_into().unwrap());
            let nonce: [u8; 16] = rest[6..22].try_into().unwrap();
            let pad_len = u16::from_be_bytes([rest[22], rest[23]]);
            ensure!(
                flags & !1 == 0 && reserved == 0 && features != 0,
                "invalid sing-mux v2 preface"
            );
            let padding = (flags & 1) != 0;
            ensure!(
                (!padding && pad_len == 0) || (padding && pad_len != 0),
                "invalid sing-mux v2 padding length"
            );
            if pad_len > 0 {
                let mut skip = vec![0u8; usize::from(pad_len)];
                r.read_exact(&mut skip).await?;
            }
            let selected = features & FEATURE_LOGICAL_HALF_CLOSE;
            let status = if selected != 0 { 0u8 } else { 1u8 };
            let mut v2_response = [0u8; 24];
            v2_response[0] = 2;
            v2_response[1] = status;
            v2_response[4..8].copy_from_slice(&selected.to_be_bytes());
            v2_response[8..24].copy_from_slice(&nonce);
            Ok(Preface {
                protocol: proto,
                padding,
                v2_response: Some(v2_response),
                logical_half_close: (selected & FEATURE_LOGICAL_HALF_CLOSE) != 0,
            })
        }
        _ => bail!("unsupported sing-mux version"),
    }
}

pub(super) async fn read_v2_response(
    r: &mut (impl AsyncRead + Unpin),
    expected_nonce: [u8; 16],
    offered: u32,
) -> Result<u32> {
    let mut buf = [0u8; 24];
    r.read_exact(&mut buf).await?;
    ensure!(buf[0] == 2, "invalid sing-mux v2 response version");
    ensure!(
        buf[2..4] == [0, 0],
        "invalid sing-mux v2 response reserved bytes"
    );
    ensure!(
        buf[8..24] == expected_nonce,
        "sing-mux v2 response nonce mismatch"
    );
    ensure!(buf[1] == 0, "sing-mux v2 negotiation rejected");
    let selected = u32::from_be_bytes(buf[4..8].try_into().unwrap());
    ensure!(
        selected != 0
            && (selected & !offered) == 0
            && (selected & !FEATURE_LOGICAL_HALF_CLOSE) == 0,
        "invalid sing-mux v2 negotiated features"
    );
    Ok(selected)
}

enum PadReadState {
    Header {
        buf: [u8; 4],
        pos: usize,
    },
    Body {
        buf: Vec<u8>,
        pos: usize,
        payload_len: usize,
    },
}

pub(super) struct PaddedIo<S> {
    io: S,
    read_remaining: usize,
    read_state: PadReadState,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_remaining: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> PaddedIo<S> {
    pub(super) fn new(io: S) -> Self {
        Self {
            io,
            read_remaining: PAD_RECORDS,
            read_state: PadReadState::Header {
                buf: [0; 4],
                pos: 0,
            },
            read_buf: Vec::new(),
            read_pos: 0,
            write_remaining: PAD_RECORDS,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let n =
                ready!(Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_remaining == 0 {
                return Pin::new(&mut this.io).poll_read(cx, buf);
            }
            match &mut this.read_state {
                PadReadState::Header { buf: hdr, pos } => {
                    while *pos < 4 {
                        let mut rb = ReadBuf::new(&mut hdr[*pos..]);
                        ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return if *pos == 0 {
                                Poll::Ready(Ok(()))
                            } else {
                                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                            };
                        }
                        *pos += n;
                    }
                    let size = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                    let pad = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                    this.read_state = PadReadState::Body {
                        buf: vec![0; size + pad],
                        pos: 0,
                        payload_len: size,
                    };
                }
                PadReadState::Body {
                    buf: body,
                    pos,
                    payload_len,
                } => {
                    while *pos < body.len() {
                        let mut rb = ReadBuf::new(&mut body[*pos..]);
                        ready!(Pin::new(&mut this.io).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *pos += n;
                    }
                    let mut payload = std::mem::take(body);
                    payload.truncate(*payload_len);
                    this.read_buf = payload;
                    this.read_pos = 0;
                    this.read_remaining -= 1;
                    this.read_state = PadReadState::Header {
                        buf: [0; 4],
                        pos: 0,
                    };
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_flush_write_buf(cx))?;
        if this.write_remaining == 0 {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(usize::from(u16::MAX));
        this.write_buf = padded(&buf[..n]).map_err(io::Error::other)?;
        this.write_pos = 0;
        this.write_remaining -= 1;
        let _ = this.poll_flush_write_buf(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_write_buf(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_write_buf(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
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

const READ_BUF_CAP: usize = 128 * 1024;
const READ_MIN_SPARE: usize = 16 * 1024 + 8;

pub(super) struct Frames<R> {
    input: R,
    buf: BytesMut,
    remaining: usize,
    record: BytesMut,
}

impl<R: AsyncRead + Unpin> Frames<R> {
    pub(super) fn new(input: R, padding: bool) -> Self {
        Self {
            input,
            buf: BytesMut::new(),
            remaining: if padding { PAD_RECORDS } else { 0 },
            record: BytesMut::new(),
        }
    }

    async fn fill_buf(&mut self, min_needed: usize) -> Result<()> {
        let target_spare = min_needed.max(READ_MIN_SPARE);
        if self.buf.capacity() - self.buf.len() < target_spare {
            let reserve = target_spare.max(READ_BUF_CAP.saturating_sub(self.buf.len()));
            self.buf.reserve(reserve);
        }
        let n = self.input.read_buf(&mut self.buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        Ok(())
    }

    async fn ensure_buf(&mut self, need: usize) -> Result<()> {
        while self.buf.len() < need {
            self.fill_buf(need - self.buf.len()).await?;
        }
        Ok(())
    }

    // Padding records can split a header, or contain several complete frames.
    async fn ensure_padded(&mut self, need: usize) -> Result<()> {
        while self.record.len() < need {
            if self.remaining == 0 {
                let missing = need - self.record.len();
                self.ensure_buf(missing).await?;
                self.record.extend_from_slice(&self.buf.split_to(missing));
                break;
            }
            self.ensure_buf(4).await?;
            let size = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            let pad = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            let total = 4 + size + pad;
            self.ensure_buf(total).await?;
            self.buf.advance(4);
            self.record.extend_from_slice(&self.buf[..size]);
            self.buf.advance(size + pad);
            self.remaining -= 1;
        }
        Ok(())
    }

    pub(super) async fn next_bytes(&mut self) -> Result<(u8, u32, Bytes)> {
        if self.remaining == 0 && self.record.is_empty() {
            if self.buf.is_empty() && self.buf.capacity() > 2 * READ_BUF_CAP {
                self.buf = BytesMut::new();
            }
            self.ensure_buf(8).await?;
            let h = &self.buf[..8];
            let cmd = h[1];
            let size = u16::from_le_bytes([h[2], h[3]]) as usize;
            let id = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
            ensure!(
                h[0] == 1
                    && cmd <= HALF_CLOSE
                    && (cmd == DATA || size == 0)
                    && (cmd == PING) == (id == 0),
                "invalid SMUX header"
            );
            let total = 8 + size;
            self.ensure_buf(total).await?;
            self.buf.advance(8);
            let data = if size == 0 {
                Bytes::new()
            } else {
                self.buf.split_to(size).freeze()
            };
            return Ok((cmd, id, data));
        }

        self.ensure_padded(8).await?;
        let h = &self.record[..8];
        let cmd = h[1];
        let size = u16::from_le_bytes([h[2], h[3]]) as usize;
        let id = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        ensure!(
            h[0] == 1
                && cmd <= HALF_CLOSE
                && (cmd == DATA || size == 0)
                && (cmd == PING) == (id == 0),
            "invalid SMUX header"
        );
        self.record.advance(8);
        let data = if size == 0 {
            Bytes::new()
        } else if self.remaining == 0 && self.record.is_empty() {
            self.ensure_buf(size).await?;
            self.buf.split_to(size).freeze()
        } else {
            self.ensure_padded(size).await?;
            self.record.split_to(size).freeze()
        };
        if self.remaining == 0 && self.record.is_empty() && self.record.capacity() > 0 {
            self.record = BytesMut::new();
        }
        Ok((cmd, id, data))
    }

    #[cfg(test)]
    pub(super) async fn next(&mut self) -> Result<(u8, u32, Vec<u8>)> {
        let (cmd, id, data) = self.next_bytes().await?;
        Ok((cmd, id, data.to_vec()))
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
    let target = read_socks_target(r).await?;
    ensure!(
        (target.port != 0 || super::brutal::is_brutal_dest(&target)) && !sentinel(&target),
        "reserved SMUX destination"
    );
    Ok((flags, target))
}

const PACKET_SLAB_CAP: usize = 64 * 1024;

pub(super) async fn packet_with_slab(
    r: &mut (impl AsyncRead + Unpin),
    fixed: Option<&Target>,
    slab: &mut BytesMut,
) -> Result<Packet> {
    let target = match fixed {
        Some(t) => t.clone(),
        None => destination(r).await?,
    };
    let len = usize::from(r.read_u16().await?);
    let data = if len == 0 {
        Bytes::new()
    } else {
        slab.clear();
        if slab.capacity() < len {
            slab.reserve(len.max(PACKET_SLAB_CAP));
        }
        let mut remaining = len;
        while remaining > 0 {
            let n = r.read_buf(&mut (&mut *slab).limit(remaining)).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early eof reading SMUX UDP packet payload",
                )
                .into());
            }
            remaining -= n;
        }
        slab.split_to(len).freeze()
    };
    Ok(Packet { target, data })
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
    Ok(Packet {
        target,
        data: Bytes::from(data),
    })
}

pub(crate) fn datagram_into(target: Option<&Target>, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len = u16::try_from(data.len())?;
    out.clear();
    out.reserve(data.len() + 24);
    if let Some(target) = target {
        put_socks_target(out, target)?;
    }
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn datagram(target: Option<&Target>, data: &[u8]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    datagram_into(target, data, &mut buf)?;
    Ok(buf)
}
