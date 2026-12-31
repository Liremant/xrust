// SPDX-License-Identifier: MPL-2.0
use std::sync::{Arc, Mutex};

use anyhow::{Result, ensure};
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::{HANDSHAKE, Session, Stream, engine, wire};
use crate::backend::Tunnel;
use crate::egress::put_socks_target;
use crate::routing::Target;

const MAX_CARRIERS: usize = 8;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Settings {
    enabled: bool,
    protocol: String,
    padding: bool,
    only_tcp: bool,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    logical_half_close: String,
}

impl Settings {
    pub(crate) fn compile(self) -> Result<Option<Arc<Client>>> {
        ensure!(
            matches!(self.protocol.as_str(), "" | "smux"),
            "smux.protocol must be smux"
        );
        ensure!(
            matches!(self.logical_half_close.as_str(), "" | "off"),
            "smux.logicalHalfClose must be off"
        );
        ensure!(
            self.max_connections <= MAX_CARRIERS,
            "smux.maxConnections exceeds {MAX_CARRIERS}"
        );
        ensure!(
            self.max_streams.max(self.min_streams) <= engine::LIMIT,
            "smux stream threshold exceeds {}",
            engine::LIMIT
        );
        ensure!(
            self.max_streams == 0 || (self.min_streams == 0 && self.max_connections == 0),
            "smux.maxStreams conflicts with minStreams or maxConnections"
        );
        let threshold = self.max_streams.max(self.min_streams);
        Ok(self.enabled.then(|| {
            Arc::new(Client {
                padding: self.padding,
                only_tcp: self.only_tcp,
                carriers: if self.max_connections == 0 {
                    MAX_CARRIERS
                } else {
                    self.max_connections
                },
                threshold: if threshold == 0 { 8 } else { threshold },
                pool: Mutex::default(),
                opening: tokio::sync::Mutex::new(()),
            })
        }))
    }
}

pub(crate) struct Client {
    padding: bool,
    pub(crate) only_tcp: bool,
    carriers: usize,
    threshold: usize,
    pool: Mutex<Pool>,
    opening: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Pool {
    entries: Vec<Carrier>,
    reset: CancellationToken,
}

struct Carrier {
    session: Arc<Session>,
    last_id: u32,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.session.closed.cancel();
    }
}

impl Carrier {
    fn open(&mut self, request: &[u8]) -> Result<Stream> {
        self.last_id = self
            .last_id
            .checked_add(2)
            .ok_or_else(|| anyhow::anyhow!("SMUX IDs exhausted"))?;
        self.session.open(self.last_id, request)
    }
}

impl Client {
    pub(crate) fn reset_connections(&self) {
        let mut pool = self.pool.lock().unwrap();
        pool.reset.cancel();
        *pool = Pool::default();
    }

    pub(crate) async fn open(
        &self,
        target: &Target,
        udp: bool,
        dial: impl Future<Output = Result<Box<dyn Tunnel>>>,
    ) -> Result<Box<dyn Tunnel>> {
        ensure!(
            target.port != 0 && !wire::sentinel(target),
            "invalid SMUX target"
        );
        let mut request = vec![0, if udp { 3 } else { 0 }];
        put_socks_target(&mut request, target)?;
        // Serialize creation, not data transfer. The guard covers the first
        // admission too, so concurrent opens see the real stream count.
        let stream = timeout(HANDSHAKE, async {
            let _guard = self.opening.lock().await;
            let reset = {
                let mut pool = self.pool.lock().unwrap();
                pool.entries.retain(|c| !c.session.closed.is_cancelled());
                let full = pool.entries.len() >= self.carriers;
                if let Some(carrier) = pool.entries.iter_mut().min_by_key(|c| c.session.count())
                    && (full || carrier.session.count() < self.threshold)
                {
                    return carrier.open(&request);
                }
                pool.reset.clone()
            };
            let connect = async {
                let mut tunnel = dial.await?;
                tunnel.write_all(&wire::hello(self.padding)?).await?;
                tunnel.flush().await?;
                Ok::<_, anyhow::Error>(tunnel)
            };
            let tunnel = tokio::select! {
                result = connect => result?,
                _ = reset.cancelled() => anyhow::bail!("SMUX pool reset"),
            };
            let (session, queue) = Session::new();
            let mut carrier = Carrier {
                session: session.clone(),
                last_id: 1,
            };
            let mut pool = self.pool.lock().unwrap();
            ensure!(!reset.is_cancelled(), "SMUX pool reset");
            let stream = carrier.open(&request)?;
            pool.entries.push(carrier);
            let padding = self.padding;
            tokio::spawn(async move {
                let (r, w) = tokio::io::split(tunnel);
                let _ = session.run(r, w, queue, padding, None, None).await;
            });
            Ok(stream)
        })
        .await??;
        Ok(Box::new(stream))
    }
}
