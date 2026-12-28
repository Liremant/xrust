//! Reserve sockets before publishing a profile. Rollback uses the same bind and
//! start paths with the original live handlers, including their API users.

use super::*;
use tokio::net::UdpSocket;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum Address {
    Tcp(SocketAddr),
    Udp(SocketAddr),
    Unix(PathBuf),
}

#[derive(Default)]
pub(super) struct Sockets {
    tcp: Vec<TcpListener>,
    udp: Vec<UdpSocket>,
    endpoints: Vec<quinn::Endpoint>,
    #[cfg(unix)]
    unix: Option<UnixListener>,
    tun: Option<crate::tun::Device>,
}

impl RunningKind {
    pub(super) fn new(parsed: ParsedInbound) -> Self {
        match parsed {
            ParsedInbound::Vless(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().copied().collect();
                Self::Vless {
                    key: VlessBindKey::from_inbound(&inbound),
                    users: inbound.users.clone(),
                    config_users,
                    live: Arc::new(RwLock::new(Arc::new(inbound))),
                }
            }
            ParsedInbound::Local(inbound) => Self::Local {
                key: LocalBindKey::from_inbound(&inbound),
                live: Arc::new(RwLock::new(Arc::new(inbound))),
            },
            ParsedInbound::Shadowsocks(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().copied().collect();
                Self::Shadowsocks {
                    config_users,
                    inbound: Arc::new(inbound),
                }
            }
            ParsedInbound::Hysteria(inbound) => {
                let config_users = inbound.users.read().unwrap().keys().cloned().collect();
                Self::Hysteria {
                    config_users,
                    inbound: Arc::new(inbound),
                }
            }
            ParsedInbound::Dokodemo(inbound) => Self::Dokodemo(Arc::new(inbound)),
            ParsedInbound::Wireguard(inbound) => Self::WireGuard(Arc::new(inbound)),
            ParsedInbound::Tun(inbound) => Self::Tun(Arc::new(inbound)),
        }
    }

    pub(super) fn addresses(&self) -> Vec<Address> {
        let (addresses, tcp, udp) = match self {
            Self::Vless { key, .. } => {
                if let Some((path, _)) = &key.unix {
                    return vec![Address::Unix(path.clone())];
                }
                (&key.addresses, !key.is_h3, key.is_h3)
            }
            Self::Local { key, .. } => (&key.addresses, true, false),
            Self::Shadowsocks { inbound, .. } => {
                let key = inbound.bind_key();
                (&inbound.addresses, key.tcp, key.udp)
            }
            Self::Dokodemo(inbound) => {
                let (tcp, udp) = inbound.networks();
                (&inbound.addresses, tcp, udp)
            }
            Self::WireGuard(inbound) => (&inbound.addresses, false, true),
            Self::Hysteria { inbound, .. } => (&inbound.addresses, false, true),
            Self::Tun(_) | Self::ReverseBridge => return Vec::new(),
        };
        let mut keys = Vec::new();
        for &address in addresses {
            if tcp {
                keys.push(Address::Tcp(address));
            }
            if udp {
                keys.push(Address::Udp(address));
            }
        }
        keys
    }

    pub(super) fn bind(&self, sockets: &mut Sockets, address: Address) -> Result<()> {
        match (self, address) {
            (Self::Vless { live, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(crate::bind(&live.read().unwrap(), addr)?);
            }
            (Self::Vless { live, .. }, Address::Udp(addr)) => {
                let inbound = live.read().unwrap();
                let Transport::Http3 { server, mask, .. } = &inbound.transport else {
                    anyhow::bail!("expected HTTP/3 inbound");
                };
                let options = &inbound.socket_options;
                sockets.endpoints.push(quic::listen_with(
                    addr,
                    server.clone(),
                    mask,
                    options.mark as u32,
                    &options.interface,
                    options.v6only,
                )?);
            }
            #[cfg(unix)]
            (Self::Vless { live, .. }, Address::Unix(_)) => {
                let inbound = live.read().unwrap();
                sockets.unix = Some(crate::bind_unix(
                    inbound.unix.as_ref().context("missing Unix address")?,
                )?);
            }
            #[cfg(not(unix))]
            (Self::Vless { .. }, Address::Unix(path)) => {
                anyhow::bail!(
                    "Unix socket inbound '{}' is not supported on this OS",
                    path.display()
                );
            }
            (Self::Local { live, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(
                    crate::bind_tcp_listener(addr, &live.read().unwrap().socket_options)
                        .with_context(|| format!("bind local inbound {addr}"))?,
                );
            }
            (Self::Dokodemo(inbound), Address::Tcp(addr)) => {
                sockets.tcp.push(inbound.bind_tcp(addr)?)
            }
            (Self::Dokodemo(inbound), Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            (Self::Shadowsocks { inbound, .. }, Address::Tcp(addr)) => {
                sockets.tcp.push(inbound.bind_tcp(addr)?)
            }
            (Self::Shadowsocks { inbound, .. }, Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            (Self::Hysteria { inbound, .. }, Address::Udp(addr)) => {
                sockets.endpoints.push(inbound.bind_endpoint(addr)?)
            }
            (Self::WireGuard(inbound), Address::Udp(addr)) => {
                sockets.udp.push(inbound.bind_udp(addr)?)
            }
            _ => anyhow::bail!("inbound and socket type do not match"),
        }
        Ok(())
    }

    pub(super) fn prepare(&self) -> Result<Sockets> {
        let mut sockets = Sockets::default();
        for address in self.addresses() {
            self.bind(&mut sockets, address)?;
        }
        self.prepare_tun(&mut sockets)?;
        Ok(sockets)
    }

    // UDP sessions and QUIC drivers can briefly outlive their accept loop.
    pub(super) async fn rebind(&self, sockets: &mut Sockets, address: Address) -> Result<()> {
        for delay in [1, 4, 16, 64] {
            match self.bind(sockets, address.clone()) {
                Err(error)
                    if matches!(address, Address::Udp(_))
                        && error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                result => return result,
            }
        }
        self.bind(sockets, address)
    }

    pub(super) fn prepare_tun(&self, sockets: &mut Sockets) -> Result<()> {
        if let Self::Tun(inbound) = self {
            sockets.tun = Some(inbound.prepare()?);
        }
        Ok(())
    }
}

impl ConfigReloader {
    pub(super) async fn restore_listeners(
        &self,
        mgr: &mut InboundManager,
        stopped: HashMap<String, RunningKind>,
    ) -> Result<()> {
        let mut errors = Vec::new();
        for (tag, kind) in stopped {
            let mut sockets = Sockets::default();
            let mut result = Ok(());
            for address in kind.addresses() {
                result = kind.rebind(&mut sockets, address).await;
                if result.is_err() {
                    break;
                }
            }
            match result {
                Ok(()) => self.start_bound(mgr, tag, kind, sockets),
                Err(error) => {
                    self.remove_state_tag(&tag);
                    mgr.fingerprints.remove(&tag);
                    self.state.configured_inbounds.write().unwrap().remove(&tag);
                    errors.push(format!("{}: {error:#}", crate::state::display_tag(&tag)));
                }
            }
        }
        anyhow::ensure!(
            errors.is_empty(),
            "failed to restore listeners: {}",
            errors.join("; ")
        );
        Ok(())
    }

    pub(super) fn start_bound(
        &self,
        mgr: &mut InboundManager,
        tag: String,
        kind: RunningKind,
        sockets: Sockets,
    ) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let backend = self.backend.clone();
        let stats = self.state.stats.clone();
        let tasks = match &kind {
            RunningKind::Vless { live, users, .. } => {
                let inbound = live.read().unwrap().clone();
                register_vless_tls(&self.cert_reloader, &inbound);
                if !sockets.tcp.is_empty() {
                    crate::start_probes(&inbound);
                }
                self.state
                    .inbounds
                    .write()
                    .unwrap()
                    .insert(tag.clone(), users.clone());
                let mut tasks = Vec::new();
                for listener in sockets.tcp {
                    tasks.push(tokio::spawn(crate::serve(
                        listener,
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    )));
                }
                for endpoint in &sockets.endpoints {
                    tasks.push(tokio::spawn(crate::serve_http3(
                        endpoint.clone(),
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    )));
                }
                #[cfg(unix)]
                if let Some(listener) = sockets.unix {
                    tasks.push(tokio::spawn(crate::serve_unix(
                        listener,
                        live.clone(),
                        backend,
                        stats,
                        shutdown_rx,
                    )));
                }
                tasks
            }
            RunningKind::Local { live, .. } => sockets
                .tcp
                .into_iter()
                .map(|listener| {
                    tokio::spawn(crate::client::serve_live(
                        listener,
                        live.clone(),
                        backend.clone(),
                        stats.clone(),
                        shutdown_rx.clone(),
                    ))
                })
                .collect(),
            RunningKind::Dokodemo(inbound) => {
                inbound.start_bound(sockets.tcp, sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Shadowsocks { inbound, .. } => {
                self.state
                    .shadowsocks
                    .write()
                    .unwrap()
                    .insert(tag.clone(), inbound.users.clone());
                if let Some(modern) = &inbound.modern {
                    self.state
                        .ss2022
                        .write()
                        .unwrap()
                        .insert(tag.clone(), modern.info());
                } else {
                    self.state.ss2022.write().unwrap().remove(&tag);
                }
                inbound.start_bound(sockets.tcp, sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Hysteria { inbound, .. } => {
                self.state
                    .hysteria
                    .write()
                    .unwrap()
                    .insert(tag.clone(), inbound.users.clone());
                inbound.start_bound(&sockets.endpoints, backend, stats, shutdown_rx)
            }
            RunningKind::WireGuard(inbound) => {
                inbound.start_bound(sockets.udp, backend, stats, shutdown_rx)
            }
            RunningKind::Tun(inbound) => vec![inbound.start_bound(
                sockets.tun.expect("prepared TUN"),
                backend,
                stats,
                shutdown_rx,
            )],
            RunningKind::ReverseBridge => unreachable!("bridges have no listener"),
        };
        self.state.removed_inbounds.write().unwrap().remove(&tag);
        mgr.running.insert(
            tag,
            RunningInbound {
                kind,
                endpoints: sockets.endpoints,
                shutdown_tx,
                tasks,
            },
        );
    }
}
