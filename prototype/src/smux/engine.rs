// SPDX-License-Identifier: MPL-2.0
//! One reader and FIFO writer per carrier. A full inbox can briefly delay the reader.
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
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

use super::wire::{DATA, FIN, Frames, OPEN, PAD_RECORDS, encode, padded};
use crate::mux;

pub(super) const LIMIT: usize = 64;
const WINDOW: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const CREDIT_TIMEOUT: Duration = Duration::from_millis(125);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

type Chunk = (std::io::Cursor<Vec<u8>>, OwnedSemaphorePermit);
struct Inbox {
    sender: Option<mpsc::Sender<Chunk>>,
    window: Arc<Semaphore>,
    fin: CancellationToken,
    abort: CancellationToken,
}

pub(super) struct Session {
    streams: Mutex<HashMap<u32, Inbox>>,
    output: mpsc::Sender<Vec<u8>>,
    pub(super) closed: CancellationToken,
    activity: crate::udp::Activity,
}

pub(super) struct Stream {
    session: Arc<Session>,
    id: u32,
    input: mpsc::Receiver<Chunk>,
    current: Option<Chunk>,
    status: Option<Pin<Box<tokio::time::Sleep>>>,
    output: PollSender<Vec<u8>>,
    close: Option<mpsc::OwnedPermit<Vec<u8>>>,
    pub(super) fin: CancellationToken,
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
        } else if !self.fin.is_cancelled() {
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
        if self.close.is_none()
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
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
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
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let abort = stream.abort.clone();
        let fin = stream.fin.clone();
        tokio::select! {
            _ = super::serve_stream(stream, context, first) => (),
            _ = abort.cancelled() => (),
            // Let a request immediately followed by FIN drain to its backend.
            _ = async { fin.cancelled().await; tokio::time::sleep(WRITE_TIMEOUT).await } => (),
        }
    })
}

impl Session {
    pub(super) fn new() -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        let (output, queue) = mpsc::channel(256);
        (
            Arc::new(Self {
                streams: Mutex::default(),
                output,
                closed: CancellationToken::new(),
                activity: crate::udp::Activity::new(),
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
        let abort = CancellationToken::new();
        streams.insert(
            id,
            Inbox {
                sender: Some(sender),
                window: Arc::new(Semaphore::new(WINDOW)),
                fin: fin.clone(),
                abort: abort.clone(),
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
            fin,
            abort,
        }))
    }

    pub(super) fn count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub(super) fn open(self: &Arc<Self>, id: u32, request: &[u8]) -> Result<Stream> {
        let mut stream = self
            .admit(id)?
            .ok_or_else(|| anyhow::anyhow!("duplicate SMUX id"))?;
        let mut frames = encode(OPEN, id, &[]);
        frames.extend(encode(DATA, id, request));
        self.output
            .try_send(frames)
            .map_err(|_| anyhow::anyhow!("SMUX writer busy"))?;
        stream.status = Some(Box::pin(tokio::time::sleep(super::HANDSHAKE)));
        Ok(stream)
    }

    async fn deliver(&self, id: u32, cmd: u8, data: Vec<u8>) {
        let (sender, window) = {
            let mut streams = self.streams.lock().unwrap();
            let Some(stream) = streams.get_mut(&id) else {
                return;
            };
            let Some(sender) = &stream.sender else { return };
            if cmd == FIN {
                stream.fin.cancel();
                stream.sender = None;
                return;
            }
            if data.is_empty() {
                return;
            }
            (sender.clone(), stream.window.clone())
        };

        // A ready carrier can fill the entire window in one Tokio turn.
        // Allow a short reader scheduling pause without increasing the window.
        // This wait also delays siblings, so it must stay bounded.
        let enqueue = async {
            let credit = window.acquire_many_owned(data.len() as u32).await.ok()?;
            sender.send((io::Cursor::new(data), credit)).await.ok()
        };
        if !matches!(timeout(CREDIT_TIMEOUT, enqueue).await, Ok(Some(())))
            && let Some(stream) = self.streams.lock().unwrap().get_mut(&id)
        {
            stream.abort.cancel();
            stream.sender = None;
        }
    }

    async fn read(
        self: &Arc<Self>,
        mut frames: Frames<impl AsyncRead + Unpin>,
        server: Option<&mux::Context>,
    ) -> Result<()> {
        let first = Semaphore::new(1);
        let mut children = FuturesUnordered::<BoxFuture<'_, ()>>::new();
        loop {
            // Keep both the partial read and credit wait pinned while polling
            // the handlers that can release credit.
            let mut next = std::pin::pin!(async {
                let (cmd, id, data) = frames.next().await?;
                self.activity.touch();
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
                        children.push(handle(stream, context, &first));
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
        mut writer: impl AsyncWrite + Unpin,
        mut queue: mpsc::Receiver<Vec<u8>>,
        padding: bool,
        server: Option<&mux::Context>,
        mut vision: Option<Uuid>,
    ) -> Result<()> {
        let write = async {
            let mut left = if padding { PAD_RECORDS } else { 0 };
            while let Some(mut buf) = queue.recv().await {
                if left > 0 {
                    buf = padded(&buf)?;
                    left -= 1;
                }
                timeout(WRITE_TIMEOUT, async {
                    if let Some(id) = vision.take() {
                        crate::vless::vision_first(&mut writer, id, &buf).await?;
                    } else {
                        writer.write_all(&buf).await?;
                        writer.flush().await?;
                    }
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
            result = self.read(Frames::new(reader, padding), server) => result,
            result = write => result,
            _ = self.closed.cancelled() => Ok(()),
        };
        self.closed.cancel();
        self.streams.lock().unwrap().clear();
        result
    }
}
