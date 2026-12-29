// SPDX-License-Identifier: MPL-2.0
//! VLESS command 1, sing-mux carrier v0/v1, SMUX v1 (not Mux.Cool).
mod client;
mod engine;
pub(crate) use client::{Client, Settings};
#[cfg(test)]
mod tests;
mod wire;

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::Backend;
use crate::routing::Target;
use crate::{half_close, mux, udp};
use engine::{Session, Stream};
pub(crate) use wire::{carrier_target, datagram, packet, sentinel};

const HANDSHAKE: Duration = Duration::from_secs(10);

pub(crate) async fn relay(
    mut reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin,
    context: mux::Context,
    vision: Option<Uuid>,
) -> Result<()> {
    let padding = timeout(HANDSHAKE, wire::preface(&mut reader)).await??;
    let (session, queue) = Session::new();
    session
        .run(reader, writer, queue, padding, Some(&context), vision)
        .await
}

async fn serve_stream(mut stream: Stream, ctx: &mux::Context, first: &Semaphore) -> Result<()> {
    let (flags, target) = match timeout(HANDSHAKE, wire::request(&mut stream)).await? {
        Ok(req) => req,
        Err(err) => {
            let _ = stream.write_all(b"\x01\x07invalid").await;
            return Err(err);
        }
    };
    // The carrier already owns one user slot. Count each additional live stream.
    let included = first.try_acquire().ok();
    let _extra = if included.is_none() {
        let key = if ctx.user.email.is_empty() {
            ctx.id.to_string()
        } else {
            ctx.user.email.clone()
        };
        let Some(slot) = ctx.traffic.user_limiter.acquire(&key) else {
            stream.write_all(b"\x01\x05limit").await?;
            return Ok(());
        };
        Some(slot)
    } else {
        None
    };
    if let Err(e) = stream.write_all(&[0]).await {
        ensure!(stream.fin.is_cancelled(), "SMUX response failed: {e}");
    }
    if flags == 0 {
        tcp(stream, ctx, &target).await
    } else {
        udp::USER_LEVEL
            .scope(
                ctx.user.level,
                packets(stream, ctx, (flags == 1).then_some(target)),
            )
            .await
    }
}

async fn tcp(mut stream: Stream, ctx: &mux::Context, target: &Target) -> Result<()> {
    let sniff = &ctx.inbound.sniffing;
    let origin = if matches!(ctx.backend.as_ref(), Backend::Native(_)) && sniff.enabled {
        crate::open_sniffed_tcp_level(
            &mut stream,
            &ctx.backend,
            target,
            sniff,
            ctx.flow(),
            ctx.traffic.clone(),
            ctx.user.level,
        )
        .await?
    } else {
        crate::open_metered_tcp_level(
            &ctx.backend,
            target,
            sniff,
            ctx.flow(),
            ctx.traffic.clone(),
            &Default::default(),
            ctx.user.level,
        )
        .await?
    };
    let idle = origin.meter().policy().conn_idle_timeout();
    let progress = half_close::Progress::default();
    let fin = stream.fin.clone();
    let (read, mut write) = tokio::io::split(stream);
    let (source, mut dest) = origin.into_split();
    let relay = async {
        let mut read = progress.reader(read);
        let mut source = progress.reader(source);
        // Legacy FIN is terminal, but it must not cancel an already buffered upload.
        let upload = async {
            half_close::copy(&mut read, &mut dest).await?;
            dest.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        tokio::pin!(upload);
        tokio::select! {
            result = &mut upload => result,
            result = half_close::copy(&mut source,&mut write) => {
                if fin.is_cancelled() { upload.await } else { result?; Ok(()) }
            }
        }
    };
    half_close::until_idle(relay, progress.clone(), idle).await
}

async fn packets(stream: Stream, ctx: &mux::Context, fixed: Option<Target>) -> Result<()> {
    let info = udp::ContextInfo {
        backend: &ctx.backend,
        traffic: ctx.traffic.clone(),
        flow: ctx.flow(),
        sniffing: &ctx.inbound.sniffing,
    };
    let fin = stream.fin.clone();
    let (mut read, mut write) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(16);
    let (replies, mut down) = mpsc::channel::<udp::Packet>(16);
    let activity = udp::Activity::new();
    let upload = async {
        while let Ok(packet) = wire::packet(&mut read, fixed.as_ref()).await {
            activity.touch();
            if tx.send(packet).await.is_err() {
                break;
            }
        }
        drop(tx);
    };
    let relay = async {
        let (_, result) = tokio::join!(upload, udp::relay_packets(rx, replies, &info));
        result
    };
    let download = async {
        while let Some(packet) = down.recv().await {
            activity.touch();
            write
                .write_all(&wire::datagram(
                    fixed.is_none().then_some(&packet.target),
                    &packet.data,
                )?)
                .await
                .context("SMUX UDP reply")?;
        }
        Ok(())
    };
    tokio::pin!(relay);
    tokio::select! {
        result = &mut relay => result,
        result = download => if fin.is_cancelled() { relay.await } else { result },
        _ = udp::until_idle(&activity, Duration::from_secs(120)) => Ok(()),
    }
}
