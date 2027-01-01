// SPDX-License-Identifier: MPL-2.0
//! One reader and FIFO writer per carrier. A full inbox can briefly delay the reader.
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, PollSender};
use uuid::Uuid;

use super::brutal::BrutalConfig;
use super::wire::{DATA, FIN, Frames, HALF_CLOSE, OPEN, PAD_RECORDS, encode, padded};
use crate::mux;

pub(super) const LIMIT: usize = 64;
const WINDOW: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const CREDIT_TIMEOUT: Duration = Duration::from_millis(125);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

type Chunk = (std::io::Cursor<Vec<u8>>, OwnedSemaphorePermit);

enum OverflowItem {
    Data(Vec<u8>),
    Fin,
    HalfClose,
}

struct Inbox {
    sender: Option<mpsc::Sender<Chunk>>,
    window: Arc<Semaphore>,
    fin: CancellationToken,
    peer_half_closed: Arc<AtomicBool>,
    abort: CancellationToken,
    overflow: Option<mpsc::Sender<OverflowItem>>,
}

pub(super) struct Session {
    streams: Mutex<HashMap<u32, Inbox>>,
    output: mpsc::Sender<Vec<u8>>,
    pub(super) closed: CancellationToken,
    activity: crate::udp::Activity,
    logical_half_close: bool,
}

pub(super) struct Stream {
    session: Arc<Session>,
    id: u32,
    input: mpsc::Receiver<Chunk>,
    current: Option<Chunk>,
    status: Option<Pin<Box<tokio::time::Sleep>>>,
    output: PollSender<Vec<u8>>,
    close: Option<mpsc::OwnedPermit<Vec<u8>>>,
    write_closed: bool,
    pub(super) fin: CancellationToken,
    peer_half_closed: Arc<AtomicBool>,
    abort: CancellationToken,
}

impl Stream {
    fn finish(&mut self) {
        if let Some(slot) = self.close.take() {
            slot.send(encode(FIN, self.id, &[]));
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
        self.session.streams.lock().unwrap().remove(&self.id);
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // A peer may not send status until the application writes. Never
        // wait for it in open(), or let the status leak into the payload.
        if let Some(deadline) = &mut self.status {
            if deadline.as_mut().poll(cx).is_ready() {
                self.finish();
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            let Some((mut bytes, permit)) = ready!(self.input.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            };
            // Nonempty by deliver(). Decline errors without reading, allocating
            // or logging any untrusted length-prefixed diagnostics.
            if bytes.get_ref()[0] != 0 {
                self.finish();
                return Poll::Ready(Err(io::Error::other("SMUX stream rejected")));
            }
            self.status = None;
            if bytes.get_ref().len() > 1 {
                bytes.set_position(1);
                self.current = Some((bytes, permit));
            }
        }
        if self.current.is_none() {
            self.current = ready!(self.input.poll_recv(cx));
        }
        if let Some((cursor, _)) = &mut self.current {
            ready!(Pin::new(&mut *cursor).poll_read(cx, buf))?;
            if cursor.position() == cursor.get_ref().len() as u64 {
                self.current = None;
            }
        } else if !self.fin.is_cancelled() && !self.peer_half_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed
            || self.close.is_none()
            || self.fin.is_cancelled()
            || self.abort.is_cancelled()
            || self.session.closed.is_cancelled()
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.output.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let n = buf.len().min(CHUNK);
        let frame = encode(DATA, self.id, &buf[..n]);
        self.output
            .send_item(frame)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.session.logical_half_close {
            if !self.write_closed {
                if self.close.is_none()
                    || self.fin.is_cancelled()
                    || self.abort.is_cancelled()
                    || self.session.closed.is_cancelled()
                {
                    self.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
                if ready!(self.output.poll_reserve(cx)).is_ok() {
                    let frame = encode(HALF_CLOSE, self.id, &[]);
                    let _ = self.output.send_item(frame);
                }
                self.write_closed = true;
            }
            return Poll::Ready(Ok(()));
        }
        self.write_closed = true;
        self.finish();
        Poll::Ready(Ok(()))
    }
}

// Erase the recursive server -> backend -> SMUX client future at the
// per-stream boundary. Children are owned by the reader, never detached.
fn handle<'a>(
    stream: Stream,
    context: &'a mux::Context,
    first: &'a Semaphore,
    brutal: Option<BrutalConfig>,
    fd: Option<super::CarrierSocket>,
    brutal_done: &'a AtomicBool,
    carrier_close: &'a CancellationToken,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let abort = stream.abort.clone();
        let fin = stream.fin.clone();
        tokio::select! {
            _ = super::serve_stream_io(
                stream,
                Some(fin.clone()),
                context,
                first,
                brutal,
                fd,
                brutal_done,
                carrier_close,
            ) => (),
            _ = abort.cancelled() => (),
            // Let a request immediately followed by FIN drain to its backend.
            _ = async { fin.cancelled().await; tokio::time::sleep(WRITE_TIMEOUT).await } => (),
        }
    })
}

impl Session {
    pub(super) fn new() -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        Self::new_with_options(false)
    }

    pub(super) fn new_with_options(
        logical_half_close: bool,
    ) -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        let (output, queue) = mpsc::channel(256);
        (
            Arc::new(Self {
                streams: Mutex::default(),
                output,
                closed: CancellationToken::new(),
                activity: crate::udp::Activity::new(),
                logical_half_close,
            }),
            queue,
        )
    }

    // Reserve room for FIN before admission. Even a dropped stream always puts
    // its close behind all accepted writes, without spawning a cleanup task.
    pub(super) fn admit(self: &Arc<Self>, id: u32) -> Result<Option<Stream>> {
        let mut streams = self.streams.lock().unwrap();
        if streams.contains_key(&id) {
            return Ok(None);
        }
        ensure!(
            streams.len() < LIMIT && !self.closed.is_cancelled(),
            "SMUX carrier full or closed"
        );
        let close = self
            .output
            .clone()
            .try_reserve_owned()
            .map_err(|_| anyhow::anyhow!("SMUX writer busy"))?;
        let (sender, input) = mpsc::channel(128);
        let fin = CancellationToken::new();
        let peer_half_closed = Arc::new(AtomicBool::new(false));
        let abort = CancellationToken::new();
        streams.insert(
            id,
            Inbox {
                sender: Some(sender),
                window: Arc::new(Semaphore::new(WINDOW)),
                fin: fin.clone(),
                peer_half_closed: peer_half_closed.clone(),
                abort: abort.clone(),
                overflow: None,
            },
        );
        Ok(Some(Stream {
            session: self.clone(),
            id,
            input,
            current: None,
            status: None,
            output: PollSender::new(self.output.clone()),
            close: Some(close),
            write_closed: false,
            fin,
            peer_half_closed,
            abort,
        }))
    }

    pub(super) fn count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub(super) fn open(self: &Arc<Self>, id: u32, request: &[u8]) -> Result<Stream> {
        let mut stream = self.open_raw(id, request)?;
        stream.status = Some(Box::pin(tokio::time::sleep(super::HANDSHAKE)));
        Ok(stream)
    }

    pub(super) fn open_raw(self: &Arc<Self>, id: u32, request: &[u8]) -> Result<Stream> {
        let stream = self
            .admit(id)?
            .ok_or_else(|| anyhow::anyhow!("duplicate SMUX id"))?;
        let mut frames = encode(OPEN, id, &[]);
        frames.extend(encode(DATA, id, request));
        self.output
            .try_send(frames)
            .map_err(|_| anyhow::anyhow!("SMUX writer busy"))?;
        Ok(stream)
    }

    fn spawn_overflow_grace(
        self: &Arc<Self>,
        id: u32,
        sender: mpsc::Sender<Chunk>,
        window: Arc<Semaphore>,
        mut ov_rx: mpsc::Receiver<OverflowItem>,
    ) {
        let session = self.clone();
        tokio::spawn(async move {
            while let Some(item) = ov_rx.recv().await {
                match item {
                    OverflowItem::Data(data) => {
                        let credit_window = window.clone();
                        let enqueue = async {
                            let credit = credit_window
                                .acquire_many_owned(data.len() as u32)
                                .await
                                .ok()?;
                            sender.send((io::Cursor::new(data), credit)).await.ok()
                        };
                        if !matches!(timeout(CREDIT_TIMEOUT, enqueue).await, Ok(Some(()))) {
                            if let Some(stream) = session
                                .streams
                                .lock()
                                .unwrap()
                                .get_mut(&id)
                                .filter(|s| Arc::ptr_eq(&s.window, &window))
                            {
                                stream.abort.cancel();
                                stream.sender = None;
                                stream.overflow = None;
                            }
                            return;
                        }
                    }
                    OverflowItem::Fin => {
                        if let Some(stream) = session
                            .streams
                            .lock()
                            .unwrap()
                            .get_mut(&id)
                            .filter(|s| Arc::ptr_eq(&s.window, &window))
                        {
                            stream.fin.cancel();
                            stream.sender = None;
                            stream.overflow = None;
                        }
                        return;
                    }
                    OverflowItem::HalfClose => {
                        if let Some(stream) = session
                            .streams
                            .lock()
                            .unwrap()
                            .get_mut(&id)
                            .filter(|s| Arc::ptr_eq(&s.window, &window))
                        {
                            stream.peer_half_closed.store(true, Ordering::Release);
                            stream.sender = None;
                            stream.overflow = None;
                        }
                        return;
                    }
                }
                let mut streams = session.streams.lock().unwrap();
                if ov_rx.is_empty() {
                    if let Some(stream) = streams
                        .get_mut(&id)
                        .filter(|s| Arc::ptr_eq(&s.window, &window))
                    {
                        stream.overflow = None;
                    }
                    return;
                }
            }
        });
    }

    async fn deliver(self: &Arc<Self>, id: u32, cmd: u8, data: Vec<u8>) {
        let mut item = match cmd {
            FIN => OverflowItem::Fin,
            HALF_CLOSE => OverflowItem::HalfClose,
            _ if data.is_empty() => return,
            _ => OverflowItem::Data(data),
        };
        let mut retries = 4;
        let (sender, window, data) = loop {
            {
                let mut streams = self.streams.lock().unwrap();
                let single = streams.len() == 1;
                let Some(stream) = streams.get_mut(&id) else {
                    return;
                };
                let Some(sender) = &stream.sender else { return };
                if let Some(tx) = &stream.overflow {
                    // The worker clears its queue under this same lock. Never retry
                    // on a stale sender after the worker decided the queue was empty.
                    match tx.try_send(item) {
                        Ok(()) => return,
                        Err(mpsc::error::TrySendError::Full(pending)) if retries > 0 => {
                            item = pending;
                            retries -= 1;
                        }
                        Err(_) => {
                            stream.abort.cancel();
                            stream.sender = None;
                            stream.overflow = None;
                            return;
                        }
                    }
                } else {
                    let data = match item {
                        OverflowItem::Fin => {
                            stream.fin.cancel();
                            stream.sender = None;
                            return;
                        }
                        OverflowItem::HalfClose => {
                            stream.peer_half_closed.store(true, Ordering::Release);
                            stream.sender = None;
                            return;
                        }
                        OverflowItem::Data(data) => data,
                    };
                    if let Ok(permit) = sender.try_reserve()
                        && let Ok(credit) = stream
                            .window
                            .clone()
                            .try_acquire_many_owned(data.len() as u32)
                    {
                        permit.send((io::Cursor::new(data), credit));
                        return;
                    }
                    // No siblings can be starved: apply TCP backpressure instead
                    // of aborting a healthy bulk transfer after four scheduler yields.
                    if single {
                        break (sender.clone(), stream.window.clone(), data);
                    }
                    let (tx, rx) = mpsc::channel(1);
                    let _ = tx.try_send(OverflowItem::Data(data));
                    stream.overflow = Some(tx);
                    self.spawn_overflow_grace(id, sender.clone(), stream.window.clone(), rx);
                    return;
                }
            }
            tokio::task::yield_now().await;
        };
        let enqueue = async {
            let credit = window
                .clone()
                .acquire_many_owned(data.len() as u32)
                .await
                .ok()?;
            sender.send((io::Cursor::new(data), credit)).await.ok()
        };
        if !matches!(timeout(CREDIT_TIMEOUT, enqueue).await, Ok(Some(())))
            && let Some(stream) = self.streams.lock().unwrap().get_mut(&id)
            && Arc::ptr_eq(&stream.window, &window)
        {
            stream.abort.cancel();
            stream.sender = None;
        }
    }

    async fn read(
        self: &Arc<Self>,
        mut frames: Frames<impl AsyncRead + Unpin>,
        server: Option<&mux::Context>,
        brutal: Option<BrutalConfig>,
        fd: Option<super::CarrierSocket>,
    ) -> Result<()> {
        let first = Semaphore::new(1);
        let brutal_done = AtomicBool::new(false);
        let mut children = FuturesUnordered::<BoxFuture<'_, ()>>::new();
        loop {
            // Keep both the partial read and credit wait pinned while polling
            // the handlers that can release credit.
            let mut next = std::pin::pin!(async {
                let (cmd, id, data) = frames.next().await?;
                self.activity.touch();
                if cmd == HALF_CLOSE {
                    ensure!(
                        self.logical_half_close,
                        "smux half-close frame received without negotiation"
                    );
                    ensure!(id != 0 && data.is_empty(), "invalid SMUX half-close frame");
                }
                if cmd != OPEN {
                    self.deliver(id, cmd, data).await;
                }
                Ok::<_, anyhow::Error>((cmd, id))
            });
            let (cmd, id) = loop {
                tokio::select! {
                    result = &mut next => break result?,
                    _ = children.next(), if !children.is_empty() => (),
                }
            };
            if cmd != OPEN {
                continue;
            }
            ensure!(
                (id % 2 == 1) == server.is_some(),
                "wrong SMUX opener parity"
            );
            if let Some(context) = server {
                match self.admit(id) {
                    Ok(Some(stream)) => {
                        children.push(handle(
                            stream,
                            context,
                            &first,
                            brutal,
                            fd.clone(),
                            &brutal_done,
                            &self.closed,
                        ));
                        continue;
                    }
                    Ok(None) => continue,
                    Err(_) => (),
                }
            }
            if self.output.try_send(encode(FIN, id, &[])).is_err() {
                bail!("SMUX control queue full");
            }
        }
    }

    pub(super) async fn run(
        self: &Arc<Self>,
        reader: impl AsyncRead + Unpin,
        writer: impl AsyncWrite + Unpin,
        queue: mpsc::Receiver<Vec<u8>>,
        padding: bool,
        server: Option<&mux::Context>,
        vision: Option<Uuid>,
    ) -> Result<()> {
        self.run_with_brutal(reader, writer, queue, padding, server, vision, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_with_brutal(
        self: &Arc<Self>,
        reader: impl AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
        mut queue: mpsc::Receiver<Vec<u8>>,
        padding: bool,
        server: Option<&mux::Context>,
        mut vision: Option<Uuid>,
        brutal: Option<BrutalConfig>,
        fd: Option<super::CarrierSocket>,
    ) -> Result<()> {
        let write = async {
            const MAX_BATCH: usize = 64 * 1024;
            let mut left = if padding { PAD_RECORDS } else { 0 };
            let mut batch = Vec::new();
            while let Some(mut buf) = queue.recv().await {
                if left > 0 {
                    buf = padded(&buf)?;
                    left -= 1;
                }
                if let Some(id) = vision.take() {
                    timeout(
                        WRITE_TIMEOUT,
                        crate::vless::vision_first(&mut writer, id, &buf),
                    )
                    .await??;
                    self.activity.touch();
                    continue;
                }
                batch.clear();
                batch.extend_from_slice(&buf);
                while batch.len() < MAX_BATCH {
                    match queue.try_recv() {
                        Ok(mut next) => {
                            if left > 0 {
                                next = padded(&next)?;
                                left -= 1;
                            }
                            batch.extend_from_slice(&next);
                        }
                        Err(_) => break,
                    }
                }
                timeout(WRITE_TIMEOUT, async {
                    writer.write_all(&batch).await?;
                    writer.flush().await?;
                    Ok::<_, anyhow::Error>(())
                })
                .await??;
                self.activity.touch();
            }
            Ok(())
        };
        let idle = server.map_or(Duration::from_secs(300), |ctx| {
            ctx.traffic.policy.conn_idle_timeout()
        });
        let result = tokio::select! {
            _ = crate::udp::until_idle(&self.activity, idle) => Ok(()),
            result = self.read(Frames::new(reader, padding), server, brutal, fd) => result,
            result = write => result,
            _ = self.closed.cancelled() => Ok(()),
        };
        self.closed.cancel();
        self.streams.lock().unwrap().clear();
        result
    }
}
