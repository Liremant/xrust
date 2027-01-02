//! Userspace TCP/UDP IPv4/IPv6 network stack for WireGuard using `smoltcp`.
//!
//! Works completely in userspace without root or `CAP_NET_ADMIN`.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

pub const TCP_SOCKET_BUF: usize = 256 * 1024;
pub const TCP_CHANNEL_CAP: usize = 64;
pub const TCP_RX_SLAB_CAP: usize = 128 * 1024;
const TCP_RX_CHUNK_MAX: usize = 32 * 1024;
/// How long a dropped stream may keep draining unsent data before the socket is reset.
const CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a closing bridge should keep the socket alive to deliver unsent data
/// (graceful FIN) instead of aborting with RST.
pub(crate) fn close_should_drain(
    state: TcpState,
    pending_write: bool,
    send_queue: usize,
    deadline_live: bool,
) -> bool {
    deadline_live
        && matches!(
            state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck
        )
        && (pending_write || send_queue > 0)
}

/// Converts a `std::time::Instant` relative to `epoch` into a `smoltcp::time::Instant`.
pub fn smol_instant(epoch: Instant, now: Instant) -> SmolInstant {
    let micros = now.saturating_duration_since(epoch).as_micros();
    SmolInstant::from_micros(micros.min(i64::MAX as u128) as i64)
}

pub fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4)),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from(v6)),
    }
}

pub fn to_smol_endpoint(addr: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(to_smol_ip(addr.ip()), addr.port())
}

/// Channel-backed L3 (`Medium::Ip`) device for `smoltcp`.
pub struct ChannelDevice {
    mtu: usize,
    pub rx_queue: VecDeque<(Vec<u8>, usize)>,
    pub tx_queue: VecDeque<Vec<u8>>,
    rx_free: Vec<Vec<u8>>,
    tx_free: Vec<Vec<u8>>,
}

const CHANNEL_POOL_CAP: usize = 64;
const CHANNEL_POOL_MAX_BUF: usize = 65_536;

impl ChannelDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            rx_free: Vec::with_capacity(CHANNEL_POOL_CAP),
            tx_free: Vec::with_capacity(CHANNEL_POOL_CAP),
        }
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        self.rx_queue.push_back((pkt, 0));
    }

    /// Pushes an RX packet buffer whose L3 IP header begins at `offset` bytes
    /// (avoiding O(N) `drain(..offset)` shifts for framed devices like macOS/iOS `utun`).
    pub fn push_rx_with_offset(&mut self, pkt: Vec<u8>, offset: usize) {
        self.rx_queue.push_back((pkt, offset));
    }

    pub fn push_rx_slice(&mut self, pkt: &[u8]) {
        let mut buf = self
            .rx_free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(pkt.len()));
        buf.clear();
        buf.extend_from_slice(pkt);
        self.rx_queue.push_back((buf, 0));
    }

    /// Pops a previously consumed RX buffer from the RX recycling pool, if available.
    pub fn take_rx_buf(&mut self) -> Option<Vec<u8>> {
        self.rx_free.pop()
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    /// Returns a TX buffer to the TX recycling pool so `ChannelTxToken::consume`
    /// can reuse its allocation.
    pub fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.tx_free.len() < CHANNEL_POOL_CAP && buf.capacity() <= CHANNEL_POOL_MAX_BUF {
            buf.clear();
            self.tx_free.push(buf);
        }
    }
}

pub struct ChannelRxToken<'a> {
    buf: Option<Vec<u8>>,
    offset: usize,
    rx_free: &'a mut Vec<Vec<u8>>,
}

impl<'a> ChannelRxToken<'a> {
    fn recycle_buf(&mut self) {
        if let Some(mut buf) = self.buf.take() {
            if self.rx_free.len() < CHANNEL_POOL_CAP && buf.capacity() <= CHANNEL_POOL_MAX_BUF {
                buf.clear();
                self.rx_free.push(buf);
            }
        }
    }
}

impl<'a> Drop for ChannelRxToken<'a> {
    fn drop(&mut self) {
        self.recycle_buf();
    }
}

impl<'a> RxToken for ChannelRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let offset = self.offset;
        let result = {
            let slice = self.buf.as_deref().unwrap_or(&[]);
            let start = offset.min(slice.len());
            f(&slice[start..])
        };
        self.recycle_buf();
        result
    }
}

pub struct ChannelTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_free: &'a mut Vec<Vec<u8>>,
}

impl<'a> TxToken for ChannelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.tx_free.pop().unwrap_or_default();
        buf.clear();
        buf.resize(len, 0);
        let result = f(&mut buf);
        self.tx_queue.push_back(buf);
        result
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken<'a>;
    type TxToken<'a> = ChannelTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (pkt, offset) = self.rx_queue.pop_front()?;
        Some((
            ChannelRxToken {
                buf: Some(pkt),
                offset,
                rx_free: &mut self.rx_free,
            },
            ChannelTxToken {
                tx_queue: &mut self.tx_queue,
                tx_free: &mut self.tx_free,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken {
            tx_queue: &mut self.tx_queue,
            tx_free: &mut self.tx_free,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

/// Creates a `smoltcp` L3 `Interface` configured with `local_addrs` and default routes.
/// When `any_ip` is true (inbound server mode), the interface accepts packets destined to any IP.
pub fn build_interface(
    device: &mut ChannelDevice,
    local_addrs: &[IpAddr],
    any_ip: bool,
    now: SmolInstant,
) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    // Seeds TCP ISNs / ephemeral ports: use the CSPRNG, not the clock.
    let mut seed = [0u8; 8];
    config.random_seed = match aws_lc_rs::rand::fill(&mut seed) {
        Ok(()) => u64::from_le_bytes(seed),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x5747_5852),
    };
    let mut iface = Interface::new(config, device, now);
    iface.set_any_ip(any_ip);
    iface.update_ip_addrs(|addrs| {
        for &ip in local_addrs {
            let cidr = match ip {
                IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(v4), 32),
                IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(v6), 128),
            };
            let _ = addrs.push(cidr);
        }
    });
    // Default routes so smoltcp transmits packets to any remote IPv4/IPv6 destination.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
    iface
}

pub enum WriteOp {
    Data(Bytes),
    Shutdown,
    Close,
}

type PermitFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<WriteOp>, mpsc::error::SendError<()>>> + Send>,
>;

struct CloseGuard {
    tx: mpsc::Sender<WriteOp>,
    wake: Arc<Notify>,
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        let _ = self.tx.try_send(WriteOp::Close);
        self.wake.notify_one();
    }
}

/// Owned read half of a [`WgTcpStream`] (lock-free, no `BiLock`).
pub struct WgTcpReadHalf {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    wake: Arc<Notify>,
    rx_stalled: Arc<AtomicBool>,
    _close: Arc<CloseGuard>,
}

/// Owned write half of a [`WgTcpStream`] (lock-free, no `BiLock`).
pub struct WgTcpWriteHalf {
    tx: mpsc::Sender<WriteOp>,
    pending_permit: Option<PermitFuture>,
    wake: Arc<Notify>,
    shutdown_sent: bool,
    close: Arc<CloseGuard>,
}

impl WgTcpWriteHalf {
    fn poll_reserve_owned(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<mpsc::OwnedPermit<WriteOp>>> {
        if let Some(fut) = self.pending_permit.as_mut() {
            return match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    self.pending_permit = None;
                    Poll::Ready(Ok(permit))
                }
                Poll::Ready(Err(_)) => {
                    self.pending_permit = None;
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    )))
                }
                Poll::Pending => Poll::Pending,
            };
        }
        let mut fut: PermitFuture = Box::pin(self.tx.clone().reserve_owned());
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => Poll::Ready(Ok(permit)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "WireGuard TCP stream closed",
            ))),
            Poll::Pending => {
                self.pending_permit = Some(fut);
                Poll::Pending
            }
        }
    }
}

impl Drop for WgTcpWriteHalf {
    fn drop(&mut self) {
        // If the read half is still alive and the caller dropped the write half
        // without calling shutdown(), send a half-close FIN instead of aborting reads.
        // Once the last half drops, `CloseGuard::drop` sends `WriteOp::Close`.
        if !self.shutdown_sent && Arc::strong_count(&self.close) > 1 {
            let _ = self.tx.try_send(WriteOp::Shutdown);
            self.wake.notify_one();
        }
    }
}

impl AsyncRead for WgTcpReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk.slice(n..);
                }
                if self.rx_stalled.load(Ordering::SeqCst)
                    && self.rx_stalled.swap(false, Ordering::AcqRel)
                {
                    self.wake.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Cap chunk size so a single write does not monopolize the channel.
        let n = buf.len().min(32 * 1024);
        // Fast path: reserve channel capacity BEFORE allocating/copying `Bytes`
        // so backpressure never allocates and drops 32 KiB chunks or boxes a future.
        if self.pending_permit.is_none() {
            match self.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(WriteOp::Data(Bytes::copy_from_slice(&buf[..n])));
                    self.wake.notify_one();
                    return Poll::Ready(Ok(n));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(())) => {}
            }
        }
        match self.poll_reserve_owned(cx) {
            Poll::Ready(Ok(permit)) => {
                permit.send(WriteOp::Data(Bytes::copy_from_slice(&buf[..n])));
                self.wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        if this.pending_permit.is_none() {
            match this.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(WriteOp::Shutdown);
                    this.wake.notify_one();
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(())) => {}
            }
        }
        match this.poll_reserve_owned(cx) {
            Poll::Ready(Ok(permit)) => {
                permit.send(WriteOp::Shutdown);
                this.wake.notify_one();
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Async TCP stream bridged to a `smoltcp::socket::tcp::Socket` owned by the WG actor.
pub struct WgTcpStream {
    read: WgTcpReadHalf,
    write: WgTcpWriteHalf,
}

impl WgTcpStream {
    #[allow(dead_code)]
    pub fn pair(wake: Arc<Notify>) -> (Self, mpsc::Sender<Bytes>, mpsc::Receiver<WriteOp>) {
        let (stream, to_app, from_app, _rx_stalled) = Self::pair_bridged(wake);
        (stream, to_app, from_app)
    }

    pub fn pair_bridged(
        wake: Arc<Notify>,
    ) -> (
        Self,
        mpsc::Sender<Bytes>,
        mpsc::Receiver<WriteOp>,
        Arc<AtomicBool>,
    ) {
        let (to_app_tx, to_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let (from_app_tx, from_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let rx_stalled = Arc::new(AtomicBool::new(false));
        let close = Arc::new(CloseGuard {
            tx: from_app_tx.clone(),
            wake: wake.clone(),
        });
        let read = WgTcpReadHalf {
            rx: to_app_rx,
            read_buf: Bytes::new(),
            wake: wake.clone(),
            rx_stalled: rx_stalled.clone(),
            _close: close.clone(),
        };
        let write = WgTcpWriteHalf {
            tx: from_app_tx,
            pending_permit: None,
            wake,
            shutdown_sent: false,
            close,
        };
        (Self { read, write }, to_app_tx, from_app_rx, rx_stalled)
    }

    /// Splits this stream into independent owned read and write halves without `BiLock`.
    pub fn into_split(self) -> (WgTcpReadHalf, WgTcpWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// Result of pumping a [`TcpBridge`] once.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PumpOutcome {
    /// True if the socket is finished and should be removed from `SocketSet`.
    pub closed: bool,
    /// True if the bridge mutated `smoltcp` socket state (sent data, received data,
    /// initiated FIN/RST) so another `iface.poll` may emit packets.
    pub progressed: bool,
}

/// Actor-side bridge state for a single `smoltcp` TCP socket.
pub struct TcpBridge {
    pub handle: SocketHandle,
    pub to_app: Option<mpsc::Sender<Bytes>>,
    pub from_app: mpsc::Receiver<WriteOp>,
    pub pending_write: Bytes,
    pub app_shutdown: bool,
    pub app_closed: bool,
    pub connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    rx_stalled: Arc<AtomicBool>,
    close_deadline: Option<Instant>,
}

impl TcpBridge {
    #[allow(dead_code)]
    pub fn new(
        handle: SocketHandle,
        to_app: mpsc::Sender<Bytes>,
        from_app: mpsc::Receiver<WriteOp>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    ) -> Self {
        Self::new_with_stall(
            handle,
            to_app,
            from_app,
            connect_tx,
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub fn new_with_stall(
        handle: SocketHandle,
        to_app: mpsc::Sender<Bytes>,
        from_app: mpsc::Receiver<WriteOp>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
        rx_stalled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            handle,
            to_app: Some(to_app),
            from_app,
            pending_write: Bytes::new(),
            app_shutdown: false,
            app_closed: false,
            connect_tx,
            rx_stalled,
            close_deadline: None,
        }
    }

    /// Pumps data between `WgTcpStream` channels and the `smoltcp` TCP socket,
    /// carving RX chunks from the actor's reusable `rx_slab`.
    pub fn pump(&mut self, sockets: &mut SocketSet<'_>, rx_slab: &mut BytesMut) -> PumpOutcome {
        let sock = sockets.get_mut::<tcp::Socket>(self.handle);
        let state = sock.state();
        let mut progressed = false;

        // Notify pending outbound dialer on connect or failure.
        if let Some(tx) = self.connect_tx.take() {
            match state {
                TcpState::Established | TcpState::CloseWait => {
                    let _ = tx.send(Ok(()));
                }
                TcpState::Closed | TcpState::TimeWait => {
                    let _ = tx.send(Err(anyhow::anyhow!("WireGuard TCP connection refused")));
                    return PumpOutcome {
                        closed: true,
                        progressed: false,
                    };
                }
                _ => {
                    self.connect_tx = Some(tx);
                }
            }
        }

        // 1. Drain writes from app -> smoltcp.
        while !self.app_closed {
            if !self.pending_write.is_empty() {
                if sock.can_send() {
                    match sock.send_slice(&self.pending_write) {
                        Ok(0) => break,
                        Ok(n) => {
                            self.pending_write.advance(n);
                            progressed = true;
                            continue;
                        }
                        Err(_) => {
                            self.app_closed = true;
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            match self.from_app.try_recv() {
                Ok(WriteOp::Data(bytes)) => {
                    self.pending_write = bytes;
                }
                Ok(WriteOp::Shutdown) => {
                    self.app_shutdown = true;
                    break;
                }
                Ok(WriteOp::Close) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.app_closed = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }

        if self.app_closed {
            let now = Instant::now();
            let deadline = *self.close_deadline.get_or_insert(now + CLOSE_DRAIN_TIMEOUT);
            // Flush what the app already handed over before it closed.
            while !self.pending_write.is_empty() && sock.can_send() {
                match sock.send_slice(&self.pending_write) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        self.pending_write.advance(n);
                        progressed = true;
                    }
                }
            }
            if close_should_drain(
                sock.state(),
                !self.pending_write.is_empty(),
                sock.send_queue(),
                now < deadline,
            ) {
                // Graceful close: keep delivering the tail, then FIN; no RST truncation.
                if self.pending_write.is_empty() && sock.may_send() {
                    sock.close();
                    progressed = true;
                }
                self.to_app = None;
                return PumpOutcome {
                    closed: false,
                    progressed,
                };
            }
            if sock.state() != TcpState::Closed {
                sock.abort();
                progressed = true;
            }
            self.to_app = None;
            return PumpOutcome {
                closed: true,
                progressed,
            };
        }

        if self.app_shutdown && self.pending_write.is_empty() && sock.may_send() {
            sock.close();
            progressed = true;
        }

        // 2. Drain reads from smoltcp -> app.
        if let Some(to_app) = &self.to_app {
            let mut drop_to_app = false;
            while sock.can_recv() {
                let permit = match to_app.try_reserve() {
                    Ok(p) => p,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        // Signal the reader to wake us once it frees a channel slot.
                        self.rx_stalled.store(true, Ordering::SeqCst);
                        // Re-check to close the race where the reader drained a slot just
                        // before our store and saw `rx_stalled == false`.
                        match to_app.try_reserve() {
                            Ok(p) => {
                                self.rx_stalled.store(false, Ordering::Relaxed);
                                p
                            }
                            Err(mpsc::error::TrySendError::Full(())) => break,
                            Err(mpsc::error::TrySendError::Closed(())) => {
                                self.rx_stalled.store(false, Ordering::Relaxed);
                                drop_to_app = true;
                                break;
                            }
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        drop_to_app = true;
                        break;
                    }
                };
                rx_slab.clear();
                if rx_slab.capacity() < TCP_RX_CHUNK_MAX {
                    rx_slab.reserve(TCP_RX_SLAB_CAP);
                }
                let res = sock.recv(|data| {
                    let take = data.len().min(TCP_RX_CHUNK_MAX);
                    rx_slab.extend_from_slice(&data[..take]);
                    (take, ())
                });
                if res.is_err() || rx_slab.is_empty() {
                    rx_slab.clear();
                    break;
                }
                permit.send(rx_slab.split().freeze());
                progressed = true;
            }
            if drop_to_app {
                self.to_app = None;
            } else if matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            ) && !sock.can_recv()
            {
                // If peer closed its write side (after handshake) and no more data is buffered, signal EOF to app.
                self.to_app = None;
            }
        }

        // Reclaim closed sockets once the app has been notified.
        if sock.state() == TcpState::Closed {
            self.to_app = None;
            return PumpOutcome {
                closed: true,
                progressed,
            };
        }
        PumpOutcome {
            closed: false,
            progressed,
        }
    }
}

/// Creates a new `smoltcp` TCP socket with our standard buffer sizes and idle timeouts.
pub fn new_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    sock
}

// ---------------------------------------------------------------------------
// Minimal IPv4/IPv6 + TCP-SYN / UDP packet inspection & UDP construction
// ---------------------------------------------------------------------------

pub struct ParsedIp<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: &'a [u8],
}

pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIp<'_>> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some(ParsedIp {
                src,
                dst,
                proto: pkt[9],
                payload: &pkt[ihl..total_len],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let src_bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(ParsedIp {
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                proto: pkt[6],
                payload: &pkt[40..40 + payload_len],
            })
        }
        _ => None,
    }
}

pub fn packet_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    parse_ip_packet(pkt).map(|p| p.dst)
}

pub fn packet_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    parse_ip_packet(pkt).map(|p| p.src)
}

/// IPv4 packet with MF set or a non-zero fragment offset (not reassembled here).
fn is_ipv4_fragment(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && pkt[0] >> 4 == 4 && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0
}

/// If `pkt` is an IPv4/IPv6 TCP SYN packet (SYN=1, ACK=0) with a valid header and
/// checksum, returns `Some((src, dst))`. Corrupt SYNs would otherwise leave a stuck
/// listening socket behind (smoltcp drops them on checksum failure).
pub fn parse_tcp_syn(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 6 || ip.payload.len() < 20 || is_ipv4_fragment(pkt) {
        return None;
    }
    // Check SYN (0x02) set, ACK (0x10) clear BEFORE verifying the TCP checksum
    // so non-SYN packets (~99.9% of TCP traffic) skip software checksum verification.
    if (ip.payload[13] & 0x12) != 0x02 {
        return None;
    }
    let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload).ok()?;
    if !tcp.verify_checksum(&to_smol_ip(ip.src), &to_smol_ip(ip.dst)) {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
    ))
}

/// Zero-copy IPv4/IPv6 UDP packet parser borrowing the payload slice from `pkt`.
pub fn parse_udp_packet_ref(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 17 || ip.payload.len() < 8 || is_ipv4_fragment(pkt) {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    let udp_len = usize::from(u16::from_be_bytes([ip.payload[4], ip.payload[5]]));
    if udp_len < 8 || udp_len > ip.payload.len() {
        return None;
    }
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
        &ip.payload[8..udp_len],
    ))
}

/// If `pkt` is an IPv4/IPv6 UDP packet, returns `Some((src, dst, udp_payload))`.
pub fn parse_udp_packet(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    let (src, dst, payload) = parse_udp_packet_ref(pkt)?;
    Some((src, dst, payload.to_vec()))
}

fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums into `out`,
/// reusing its allocation. Returns `true` on success.
pub fn build_udp_packet_into(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Some(udp_len) = 8usize.checked_add(payload.len()) else {
        return false;
    };
    if udp_len > u16::MAX as usize {
        return false;
    }
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let Some(total_len) = 20usize.checked_add(udp_len) else {
                return false;
            };
            if total_len > u16::MAX as usize {
                return false;
            }
            let mut hdr = [0u8; 28];
            // IPv4 header
            hdr[0] = 0x45;
            hdr[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            hdr[6] = 0x40; // Don't Fragment
            hdr[8] = 64; // TTL
            hdr[9] = 17; // UDP
            hdr[12..16].copy_from_slice(&src_v4.octets());
            hdr[16..20].copy_from_slice(&dst_v4.octets());
            let ip_cksum = finish_checksum(checksum_sum(&hdr[..20]));
            hdr[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            // UDP header
            hdr[20..22].copy_from_slice(&src.port().to_be_bytes());
            hdr[22..24].copy_from_slice(&dst.port().to_be_bytes());
            hdr[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());

            out.clear();
            out.reserve(total_len);
            out.extend_from_slice(&hdr);
            out.extend_from_slice(payload);

            // UDP checksum with IPv4 pseudo-header
            let mut sum = checksum_sum(&src_v4.octets());
            sum += checksum_sum(&dst_v4.octets());
            sum += 17u32;
            sum += udp_len as u32;
            sum += checksum_sum(&out[20..]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            out[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
            true
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let Some(total_len) = 40usize.checked_add(udp_len) else {
                return false;
            };
            let mut hdr = [0u8; 48];
            // IPv6 header
            hdr[0] = 0x60;
            hdr[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            hdr[6] = 17; // Next Header = UDP
            hdr[7] = 64; // Hop Limit
            hdr[8..24].copy_from_slice(&src_v6.octets());
            hdr[24..40].copy_from_slice(&dst_v6.octets());

            // UDP header
            hdr[40..42].copy_from_slice(&src.port().to_be_bytes());
            hdr[42..44].copy_from_slice(&dst.port().to_be_bytes());
            hdr[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());

            out.clear();
            out.reserve(total_len);
            out.extend_from_slice(&hdr);
            out.extend_from_slice(payload);

            // UDP checksum with IPv6 pseudo-header
            let mut sum = checksum_sum(&src_v6.octets());
            sum += checksum_sum(&dst_v6.octets());
            sum += udp_len as u32;
            sum += 17u32;
            sum += checksum_sum(&out[40..]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            out[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
            true
        }
        _ => false,
    }
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums.
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut pkt = Vec::new();
    if build_udp_packet_into(src, dst, payload, &mut pkt) {
        Some(pkt)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn new_tcp_socket_sets_timeout_and_keep_alive() {
        let sock = new_tcp_socket();
        assert_eq!(sock.timeout(), Some(smoltcp::time::Duration::from_secs(60)));
        assert_eq!(
            sock.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(30))
        );
    }

    #[test]
    fn channel_device_recycles_rx_and_tx_and_respects_offset() {
        let mut dev = ChannelDevice::new(1500);
        let mut framed = vec![0x00, 0x00, 0x00, 0x02];
        framed.extend_from_slice(b"hello-ip");
        let cap = framed.capacity();
        dev.push_rx_with_offset(framed, 4);

        let (rx, tx) = dev.receive(SmolInstant::from_millis(0)).unwrap();
        rx.consume(|slice| {
            assert_eq!(slice, b"hello-ip");
        });
        tx.consume(5, |buf| buf.copy_from_slice(b"reply"));

        // Consumed RX buffer was returned to rx_free with preserved capacity.
        let reused = dev.take_rx_buf().expect("rx buffer recycled to rx_free");
        assert!(reused.capacity() >= cap);

        // Popped TX buffer returns to tx_free on recycle().
        let sent = dev.pop_tx().unwrap();
        assert_eq!(sent.as_slice(), b"reply");
        dev.recycle(sent);
        assert_eq!(dev.tx_free.len(), 1);
    }

    #[test]
    fn build_udp_packet_into_and_parse_ref_v4_and_v6() {
        let mut buf = Vec::new();
        let src4: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst4: SocketAddr = "10.0.0.1:53".parse().unwrap();
        assert!(build_udp_packet_into(src4, dst4, b"dns-v4", &mut buf));
        let (s, d, p) = parse_udp_packet_ref(&buf).unwrap();
        assert_eq!((s, d, p), (src4, dst4, &b"dns-v4"[..]));

        let src6: SocketAddr = "[fd00::2]:23456".parse().unwrap();
        let dst6: SocketAddr = "[fd00::1]:443".parse().unwrap();
        assert!(build_udp_packet_into(src6, dst6, b"quic-v6", &mut buf));
        let (s, d, p) = parse_udp_packet_ref(&buf).unwrap();
        assert_eq!((s, d, p), (src6, dst6, &b"quic-v6"[..]));
    }

    #[test]
    fn parse_tcp_syn_fast_rejects_non_syn_without_checksum() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[32] = 5 << 4;
        pkt[33] = 0x10; // ACK (not SYN)
        assert!(parse_tcp_syn(&pkt).is_none());
        pkt[33] = 0x12; // SYN+ACK (not bare SYN)
        assert!(parse_tcp_syn(&pkt).is_none());
    }

    #[tokio::test]
    async fn wg_tcp_stream_into_split_backpressure_and_rx_stalled_gating() {
        let wake = Arc::new(Notify::new());
        let (stream, to_app, mut from_app, rx_stalled) = WgTcpStream::pair_bridged(wake.clone());
        let (mut read, mut write) = stream.into_split();

        // Fill `from_app` channel to capacity; next write must return Pending cleanly
        // (reserve-before-copy) and complete once drained.
        for i in 0..TCP_CHANNEL_CAP {
            write.write_all(&[i as u8]).await.unwrap();
        }
        let write_fut = write.write_all(b"after-backpressure");
        tokio::pin!(write_fut);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut write_fut)
                .await
                .is_err(),
            "write must wait when channel is full"
        );
        // Drain one item so the pending reserve wakes and completes.
        assert!(matches!(from_app.recv().await, Some(WriteOp::Data(_))));
        write_fut.await.unwrap();
        for _ in 1..TCP_CHANNEL_CAP {
            assert!(matches!(from_app.recv().await, Some(WriteOp::Data(_))));
        }
        match from_app.recv().await {
            Some(WriteOp::Data(b)) => assert_eq!(&b[..], b"after-backpressure"),
            _ => panic!("expected Data after backpressure"),
        }

        // Shutdown sends WriteOp::Shutdown without closing reads.
        write.shutdown().await.unwrap();
        assert!(matches!(from_app.recv().await, Some(WriteOp::Shutdown)));
        drop(write);

        // rx_stalled gating: reading while rx_stalled==true clears flag and wakes actor.
        to_app.send(Bytes::from_static(b"hello")).await.unwrap();
        rx_stalled.store(true, Ordering::SeqCst);
        let mut out = [0u8; 5];
        read.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        assert!(!rx_stalled.load(Ordering::SeqCst));
        // Notify was triggered once; awaiting notified() completes immediately.
        tokio::time::timeout(std::time::Duration::from_millis(50), wake.notified())
            .await
            .expect("reader must wake actor when rx_stalled was true");

        // Dropping the last half triggers WriteOp::Close.
        drop(read);
        assert!(matches!(from_app.recv().await, Some(WriteOp::Close)));
    }

    #[tokio::test]
    async fn tcp_bridge_pump_reuses_rx_slab_across_chunks() {
        let epoch = Instant::now();
        let mut dev_a = ChannelDevice::new(1500);
        let mut dev_b = ChannelDevice::new(1500);
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
        let mut iface_a = build_interface(&mut dev_a, &[ip_a], false, smol_instant(epoch, epoch));
        let mut iface_b = build_interface(&mut dev_b, &[ip_b], false, smol_instant(epoch, epoch));
        let mut sockets_a = SocketSet::new(Vec::new());
        let mut sockets_b = SocketSet::new(Vec::new());

        let mut server = new_tcp_socket();
        server
            .listen(to_smol_endpoint(SocketAddr::new(ip_b, 8080)))
            .unwrap();
        let server_h = sockets_b.add(server);

        let mut client = new_tcp_socket();
        client
            .connect(
                iface_a.context(),
                to_smol_endpoint(SocketAddr::new(ip_b, 8080)),
                to_smol_endpoint(SocketAddr::new(ip_a, 40000)),
            )
            .unwrap();
        let client_h = sockets_a.add(client);

        let wake = Arc::new(Notify::new());
        let (mut stream, to_app, from_app, rx_stalled) = WgTcpStream::pair_bridged(wake);
        let mut bridge = TcpBridge::new_with_stall(server_h, to_app, from_app, None, rx_stalled);
        let mut rx_slab = BytesMut::with_capacity(TCP_RX_SLAB_CAP);

        let payload = vec![0x5au8; 80 * 1024];
        let mut sent = 0usize;
        let mut received = Vec::new();
        for step in 0..200 {
            let now = smol_instant(epoch, epoch + std::time::Duration::from_millis(step));
            iface_a.poll(now, &mut dev_a, &mut sockets_a);
            while let Some(p) = dev_a.pop_tx() {
                dev_b.push_rx(p);
            }
            iface_b.poll(now, &mut dev_b, &mut sockets_b);
            while let Some(p) = dev_b.pop_tx() {
                dev_a.push_rx(p);
            }
            let c = sockets_a.get_mut::<tcp::Socket>(client_h);
            if sent < payload.len() && c.can_send() {
                sent += c.send_slice(&payload[sent..]).unwrap();
            }
            let _ = bridge.pump(&mut sockets_b, &mut rx_slab);
            let mut tmp = [0u8; 8192];
            while let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_millis(1), stream.read(&mut tmp))
                    .await
            {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received, payload);
        assert!(rx_slab.is_empty());
    }
}
