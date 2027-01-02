// SPDX-License-Identifier: MPL-2.0
//! H2MUX (HTTP/2 prior knowledge over sing-mux carrier) for server and client.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use anyhow::{Context as _, Result};
use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

pub(crate) const DEFAULT_MAX_READ_FRAME_SIZE: u32 = 1 << 20;
pub(crate) const MIN_MAX_READ_FRAME_SIZE: u32 = 16_384;
pub(crate) const MAX_MAX_READ_FRAME_SIZE: u32 = 16_777_215;
const MAX_CONCURRENT_STREAMS: u32 = 250;
const H2_CLIENT_INITIAL_WINDOW: u32 = 4 << 20;
// Keep server initial stream window below 512 KiB so slow/stalled readers
// still exert flow-control backpressure while 4x above RFC 7540's 64 KiB default.
const H2_SERVER_INITIAL_WINDOW: u32 = 4 << 20;
const H2_CONNECTION_WINDOW: u32 = 16 << 20;
const H2_CLIENT_MAX_FRAME_SIZE: u32 = 64 * 1024;

pub(super) struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

enum RecvState {
    Pending(h2::client::ResponseFuture),
    Ready(h2::RecvStream),
    Done,
}

pub(super) struct H2ReadHalf {
    recv: RecvState,
    buf: Bytes,
    status_pending: bool,
    _active: Option<Arc<ActiveGuard>>,
}

pub(super) struct H2WriteHalf {
    send: h2::SendStream<Bytes>,
    write_closed: bool,
    _active: Option<Arc<ActiveGuard>>,
}

impl AsyncRead for H2ReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.buf.is_empty() {
            let n = self.buf.len().min(dst.remaining());
            dst.put_slice(&self.buf[..n]);
            self.buf.advance(n);
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut self.recv {
                RecvState::Pending(fut) => match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        self.recv = RecvState::Done;
                        return Poll::Ready(Err(h2_err(err)));
                    }
                    Poll::Ready(Ok(resp)) => {
                        if resp.status() != http::StatusCode::OK {
                            let status = resp.status();
                            self.recv = RecvState::Done;
                            return Poll::Ready(Err(io::Error::other(format!(
                                "h2mux unexpected response status: {status}"
                            ))));
                        }
                        self.recv = RecvState::Ready(resp.into_body());
                    }
                },
                RecvState::Ready(stream) => match stream.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        self.recv = RecvState::Done;
                        if self.status_pending {
                            self.status_pending = false;
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        self.recv = RecvState::Done;
                        return Poll::Ready(Err(h2_err(err)));
                    }
                    Poll::Ready(Some(Ok(mut chunk))) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let _ = stream.flow_control().release_capacity(chunk.len());
                        if self.status_pending {
                            self.status_pending = false;
                            if chunk[0] != 0 {
                                self.recv = RecvState::Done;
                                return Poll::Ready(Err(io::Error::other("H2MUX stream rejected")));
                            }
                            chunk.advance(1);
                            if chunk.is_empty() {
                                continue;
                            }
                        }
                        let n = chunk.len().min(dst.remaining());
                        dst.put_slice(&chunk[..n]);
                        chunk.advance(n);
                        if !chunk.is_empty() {
                            self.buf = chunk;
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
                RecvState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for H2WriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2mux write closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.send.reserve_capacity(buf.len());
        match ready!(self.send.poll_capacity(cx)) {
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2mux send stream closed",
            ))),
            Some(Err(err)) => Poll::Ready(Err(h2_err(err))),
            Some(Ok(cap)) => {
                let n = cap.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(h2_err)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            self.send.send_data(Bytes::new(), true).map_err(h2_err)?;
        }
        Poll::Ready(Ok(()))
    }
}

struct H2Stream {
    read: H2ReadHalf,
    write: H2WriteHalf,
}

impl H2Stream {
    fn into_split(self) -> (H2ReadHalf, H2WriteHalf) {
        (self.read, self.write)
    }
}

pub(super) struct H2ServerStream(H2Stream);

impl H2ServerStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self(H2Stream {
            read: H2ReadHalf {
                recv: RecvState::Ready(recv),
                buf: Bytes::new(),
                status_pending: false,
                _active: None,
            },
            write: H2WriteHalf {
                send,
                write_closed: false,
                _active: None,
            },
        })
    }

    pub(super) fn into_split(self) -> (H2ReadHalf, H2WriteHalf) {
        self.0.into_split()
    }
}

impl AsyncRead for H2ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.write).poll_shutdown(cx)
    }
}

pub(super) struct H2ClientStream(H2Stream);

impl H2ClientStream {
    fn new(
        response: h2::client::ResponseFuture,
        send: h2::SendStream<Bytes>,
        active: ActiveGuard,
        status_pending: bool,
    ) -> Self {
        let active = Arc::new(active);
        Self(H2Stream {
            read: H2ReadHalf {
                recv: RecvState::Pending(response),
                buf: Bytes::new(),
                status_pending,
                _active: Some(Arc::clone(&active)),
            },
            write: H2WriteHalf {
                send,
                write_closed: false,
                _active: Some(active),
            },
        })
    }

    #[allow(dead_code)]
    pub(super) fn into_split(self) -> (H2ReadHalf, H2WriteHalf) {
        self.0.into_split()
    }
}

impl AsyncRead for H2ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0.write).poll_shutdown(cx)
    }
}

pub(super) async fn serve<S, F, Fut>(io: S, max_read_frame_size: u32, on_stream: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(H2ServerStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let frame_size = if max_read_frame_size == 0 {
        DEFAULT_MAX_READ_FRAME_SIZE
    } else {
        max_read_frame_size.clamp(MIN_MAX_READ_FRAME_SIZE, MAX_MAX_READ_FRAME_SIZE)
    };

    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(H2_SERVER_INITIAL_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_frame_size(frame_size)
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .initial_window_size(64 * 1024)
        .initial_connection_window_size(1 << 20);

    let mut conn = builder
        .handshake(io)
        .await
        .context("h2mux server handshake")?;
    // Scope handlers (and any duplicated carrier socket) to the server connection.
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        let res = tokio::select! {
            result = conn.accept() => match result { Some(res) => res, None => break },
            _ = handlers.join_next(), if !handlers.is_empty() => continue,
        };
        let (req, mut respond) = res.context("h2mux accept stream")?;
        if req.method() != http::Method::CONNECT {
            let resp = http::Response::builder()
                .status(http::StatusCode::METHOD_NOT_ALLOWED)
                .body(())
                .context("build 405 response")?;
            let _ = respond.send_response(resp, true);
            continue;
        }

        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .context("build 200 response")?;
        let send = respond
            .send_response(resp, false)
            .context("h2mux send 200 OK")?;
        let stream = H2ServerStream::new(req.into_body(), send);
        handlers.spawn(on_stream(stream));
    }

    Ok(())
}

pub(super) struct H2Carrier {
    send_request: h2::client::SendRequest<Bytes>,
    closed: CancellationToken,
    active: Arc<AtomicUsize>,
}

impl H2Carrier {
    pub(super) async fn connect<S>(io: S) -> Result<Arc<Self>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (send_request, mut conn) = h2::client::Builder::new()
            .initial_window_size(H2_CLIENT_INITIAL_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .max_frame_size(H2_CLIENT_MAX_FRAME_SIZE)
            .handshake::<_, Bytes>(io)
            .await
            .context("h2mux client handshake")?;
        let mut ping_pong = conn
            .ping_pong()
            .context("h2mux client ping_pong unavailable")?;

        let closed = CancellationToken::new();
        let closed_bg = closed.clone();
        let pending = closed.clone().drop_guard();
        tokio::spawn(async move {
            tokio::select! {
                _ = conn => {}
                _ = closed_bg.cancelled() => {}
            }
            closed_bg.cancel();
        });

        timeout(super::HANDSHAKE, ping_pong.ping(h2::Ping::opaque()))
            .await
            .context("h2mux ping timed out")?
            .context("h2mux ping failed")?;

        pending.disarm();
        Ok(Arc::new(Self {
            send_request,
            closed,
            active: Arc::new(AtomicUsize::new(0)),
        }))
    }

    pub(super) fn cancel_on_drop(&self) -> tokio_util::sync::DropGuard {
        self.closed.clone().drop_guard()
    }

    pub(super) fn close(&self) {
        self.closed.cancel();
    }

    pub(super) fn count(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    pub(super) fn acquire_slot(&self) -> ActiveGuard {
        ActiveGuard::new(Arc::clone(&self.active))
    }

    pub(super) async fn open(&self, request_bytes: &[u8]) -> Result<H2ClientStream> {
        self.open_inner(request_bytes, true, self.acquire_slot())
            .await
    }

    pub(super) async fn open_with_slot(
        &self,
        request_bytes: &[u8],
        active: ActiveGuard,
    ) -> Result<H2ClientStream> {
        self.open_inner(request_bytes, true, active).await
    }

    pub(super) async fn open_raw(&self, request_bytes: &[u8]) -> Result<H2ClientStream> {
        self.open_inner(request_bytes, false, self.acquire_slot())
            .await
    }

    async fn open_inner(
        &self,
        request_bytes: &[u8],
        status_pending: bool,
        active: ActiveGuard,
    ) -> Result<H2ClientStream> {
        let mut send_req = self
            .send_request
            .clone()
            .ready()
            .await
            .context("h2mux client not ready")?;
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(http::Uri::from_static("localhost"))
            .body(())
            .context("build CONNECT request")?;
        let (response_fut, mut send_stream) = send_req
            .send_request(req, false)
            .context("h2mux send CONNECT")?;

        write_all_h2(&mut send_stream, request_bytes).await?;
        Ok(H2ClientStream::new(
            response_fut,
            send_stream,
            active,
            status_pending,
        ))
    }
}

async fn write_all_h2(send: &mut h2::SendStream<Bytes>, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .context("h2mux send stream closed before request written")?
            .context("h2mux send stream capacity error")?;
        let n = cap.min(data.len());
        send.send_data(Bytes::copy_from_slice(&data[..n]), false)
            .context("h2mux send request bytes")?;
        data = &data[n..];
    }
    Ok(())
}

fn h2_err(err: h2::Error) -> io::Error {
    if err.is_io() {
        err.into_io()
            .unwrap_or_else(|| io::Error::other("h2 io error"))
    } else {
        io::Error::other(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::oneshot;

    struct DropNotifyStream<S> {
        inner: S,
        on_drop: Option<oneshot::Sender<()>>,
    }

    impl<S> DropNotifyStream<S> {
        fn new(inner: S, on_drop: oneshot::Sender<()>) -> Self {
            Self {
                inner,
                on_drop: Some(on_drop),
            }
        }
    }

    impl<S> Drop for DropNotifyStream<S> {
        fn drop(&mut self) {
            if let Some(tx) = self.on_drop.take() {
                let _ = tx.send(());
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for DropNotifyStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for DropNotifyStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn close_terminates_driver_while_peer_stays_open() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (drop_tx, drop_rx) = oneshot::channel();

        // Keep the server peer alive and accepting until the test ends.
        let server_task = tokio::spawn(async move {
            let _ = serve(server_io, 0, |_stream| async {
                std::future::pending::<()>().await;
            })
            .await;
        });

        let carrier = H2Carrier::connect(DropNotifyStream::new(client_io, drop_tx))
            .await
            .expect("h2mux client connect");
        assert!(!carrier.is_closed());

        carrier.close();
        assert!(carrier.is_closed());

        timeout(Duration::from_secs(1), drop_rx)
            .await
            .expect("h2mux driver task did not exit promptly after close()")
            .expect("drop notification channel unexpectedly closed");

        server_task.abort();
    }
}
