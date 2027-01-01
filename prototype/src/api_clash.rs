//! Optional Clash / sing-box compatible REST + WebSocket API for `xrust`.
//!
//! Switchable via a single config string (`ApiMode`), defaulting to Xray gRPC
//! (`ApiMode::XrayGrpc`) so existing Xray/Remnawave deployments remain unchanged.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::SinkExt as _;
use http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_KEY, UPGRADE,
};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha1::{Digest as _, Sha1};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::metrics::{MetricsRegistry, resident_memory_bytes};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_BODY_BYTES: usize = 1024 * 1024;
const LOG_CHANNEL_CAPACITY: usize = 256;

/// Lock-free fast-path gate indicating whether the Clash API is currently active.
/// Checked with `Ordering::Relaxed` on every TCP/UDP connection so disabled
/// deployments never acquire the global `CLASH_API` `RwLock`.
static CLASH_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Returns `true` if the Clash API is currently active.
#[inline]
pub fn is_clash_active() -> bool {
    CLASH_ACTIVE.load(Ordering::Relaxed)
}

/// Updates the global Clash API active flag.
#[inline]
pub(crate) fn set_clash_active(active: bool) {
    CLASH_ACTIVE.store(active, Ordering::Release);
}

/// Selects which management API server(s) `xrust` exposes.
///
/// Defaults to [`ApiMode::XrayGrpc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApiMode {
    /// Standard Xray-core gRPC API (default).
    #[default]
    XrayGrpc,
    /// Clash / sing-box compatible HTTP REST + WebSocket API.
    ClashRest,
    /// Run both Xray gRPC and Clash REST/WS APIs concurrently.
    Both,
}

impl ApiMode {
    pub fn enable_xray_grpc(self) -> bool {
        matches!(self, Self::XrayGrpc | Self::Both)
    }

    pub fn enable_clash_rest(self) -> bool {
        matches!(self, Self::ClashRest | Self::Both)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::XrayGrpc => "xray",
            Self::ClashRest => "clash",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for ApiMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "xray" | "grpc" | "xray-grpc" | "xray_grpc" => Ok(Self::XrayGrpc),
            "clash" | "rest" | "clash-rest" | "clash_rest" | "sing-box" | "singbox" => {
                Ok(Self::ClashRest)
            }
            "both" | "all" | "xray+clash" | "grpc+rest" => Ok(Self::Both),
            other => anyhow::bail!(
                "unknown api mode {other:?}: expected \"xray\" (default), \"clash\", or \"both\""
            ),
        }
    }
}

impl Serialize for ApiMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ApiMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        match raw {
            None => Ok(Self::default()),
            Some(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// Configuration for the optional Clash / sing-box REST + WebSocket API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashApiConfig {
    /// Listen address, e.g. `"127.0.0.1:9090"`.
    pub listen: String,
    /// Optional Bearer / `?token=` secret. Empty disables authentication.
    pub secret: String,
    /// Optional path to external dashboard UI assets.
    #[serde(rename = "externalUi", alias = "external_ui", alias = "external-ui")]
    pub external_ui: Option<String>,
    /// Allowed CORS origins (defaults to `["*"]`).
    #[serde(
        rename = "corsAllowOrigins",
        alias = "cors_allow_origins",
        alias = "access_control_allow_origin"
    )]
    pub cors_allow_origins: Vec<String>,
}

impl Default for ClashApiConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9090".to_owned(),
            secret: String::new(),
            external_ui: None,
            cors_allow_origins: vec!["*".to_owned()],
        }
    }
}

/// Runtime configuration exposed by `GET /configs` and updated by `PATCH /configs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ClashRuntimeConfig {
    pub port: u16,
    pub socks_port: u16,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
}

impl Default for ClashRuntimeConfig {
    fn default() -> Self {
        Self {
            port: 0,
            socks_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "127.0.0.1".to_owned(),
            mode: "rule".to_owned(),
            log_level: "info".to_owned(),
            ipv6: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct ClashConfigPatch {
    port: Option<u16>,
    socks_port: Option<u16>,
    mixed_port: Option<u16>,
    allow_lan: Option<bool>,
    bind_address: Option<String>,
    mode: Option<String>,
    log_level: Option<String>,
    ipv6: Option<bool>,
}

/// Delay measurement entry for a proxy node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayHistory {
    pub time: String,
    pub delay: u32,
}

/// Proxy or selector group exposed by `GET /proxies` and `GET /proxies/:name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyNode {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(default)]
    pub history: Vec<DelayHistory>,
}

impl ProxyNode {
    pub fn outbound(name: impl Into<String>, kind: impl Into<String>, udp: bool) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            udp,
            all: Vec::new(),
            now: None,
            history: Vec::new(),
        }
    }

    pub fn selector(name: impl Into<String>, all: Vec<String>, now: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: "Selector".to_owned(),
            udp: true,
            all,
            now: Some(now.into()),
            history: Vec::new(),
        }
    }
}

/// Routing rule exposed by `GET /rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRule {
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: String,
    pub proxy: String,
}

/// Connection metadata matching Clash / sing-box `/connections` schema.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub source_port: String,
    pub destination_port: String,
    pub host: String,
    pub dns_mode: String,
}

/// Snapshot of a single active connection returned by `GET /connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

struct TrackedConnection {
    info: ConnectionInfo,
    cancel: CancellationToken,
}

/// Log line streamed by `GET /logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(rename = "type")]
    pub level: String,
    pub payload: String,
}

/// Shared state backing the Clash / sing-box REST + WebSocket API.
pub struct ClashApiState {
    version: String,
    runtime_config: RwLock<ClashRuntimeConfig>,
    proxies: RwLock<BTreeMap<String, ProxyNode>>,
    rules: RwLock<Vec<ClashRule>>,
    connections: RwLock<BTreeMap<String, TrackedConnection>>,
    metrics: Option<Arc<MetricsRegistry>>,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    log_tx: broadcast::Sender<LogEntry>,
    fakeip_flush_hook: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Default for ClashApiState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ClashApiState {
    pub fn new(metrics: Option<Arc<MetricsRegistry>>) -> Self {
        let (log_tx, _) = broadcast::channel(LOG_CHANNEL_CAPACITY);
        let mut proxies = BTreeMap::new();
        proxies.insert(
            "DIRECT".to_owned(),
            ProxyNode::outbound("DIRECT", "Direct", true),
        );
        proxies.insert(
            "REJECT".to_owned(),
            ProxyNode::outbound("REJECT", "Reject", true),
        );
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            runtime_config: RwLock::new(ClashRuntimeConfig::default()),
            proxies: RwLock::new(proxies),
            rules: RwLock::new(Vec::new()),
            connections: RwLock::new(BTreeMap::new()),
            metrics,
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            log_tx,
            fakeip_flush_hook: RwLock::new(None),
        }
    }

    /// Registers an optional callback invoked by `POST /cache/fakeip/flush`.
    pub fn set_fakeip_flush_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .fakeip_flush_hook
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Flushes the FakeDNS cache if a flush hook has been registered.
    pub fn flush_fakeip_cache(&self) {
        let hook = self
            .fakeip_flush_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = hook {
            f();
        }
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn runtime_config(&self) -> ClashRuntimeConfig {
        self.runtime_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn register_proxy(&self, node: ProxyNode) {
        self.proxies
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node.name.clone(), node);
    }

    pub fn set_rules(&self, rules: Vec<ClashRule>) {
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = rules;
    }

    /// Returns the currently selected target proxy for a selector group (updated via `PUT /proxies/:name`).
    pub fn selected_proxy(&self, group: &str) -> Option<String> {
        self.proxies
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(group)
            .and_then(|node| node.now.clone())
    }

    /// Populates `/proxies` and `/rules` from the configured outbound tags and routing rules.
    pub fn populate_from_tags(&self, outbound_tags: &[String], rule_summaries: Vec<ClashRule>) {
        {
            let mut proxies = self.proxies.write().unwrap_or_else(|e| e.into_inner());
            for tag in outbound_tags {
                proxies
                    .entry(tag.clone())
                    .or_insert_with(|| ProxyNode::outbound(tag.clone(), "Outbound", true));
            }
            if !outbound_tags.is_empty() {
                let current_now = proxies
                    .get("PROXY")
                    .and_then(|node| node.now.clone())
                    .filter(|now| outbound_tags.iter().any(|t| t == now))
                    .unwrap_or_else(|| outbound_tags[0].clone());
                proxies.insert(
                    "PROXY".to_owned(),
                    ProxyNode::selector("PROXY", outbound_tags.to_vec(), current_now),
                );
            }
        }
        self.set_rules(rule_summaries);
    }

    /// Registers an active connection and returns `(id, cancellation_token)`.
    /// Calling `DELETE /connections` or `DELETE /connections/:id` cancels the token.
    pub fn track_connection(
        &self,
        metadata: ConnectionMetadata,
        chains: Vec<String>,
        rule: impl Into<String>,
        rule_payload: impl Into<String>,
    ) -> (String, CancellationToken) {
        let id = Uuid::new_v4().to_string();
        let cancel = CancellationToken::new();
        let info = ConnectionInfo {
            id: id.clone(),
            metadata,
            upload: 0,
            download: 0,
            start: unix_timestamp_rfc3339(),
            chains,
            rule: rule.into(),
            rule_payload: rule_payload.into(),
        };
        self.connections
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                id.clone(),
                TrackedConnection {
                    info,
                    cancel: cancel.clone(),
                },
            );
        (id, cancel)
    }

    pub fn untrack_connection(&self, id: &str) {
        self.connections
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    pub fn close_connection(&self, id: &str) -> bool {
        let removed = self
            .connections
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        if let Some(conn) = removed {
            conn.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all_connections(&self) -> usize {
        let drained: Vec<TrackedConnection> = {
            let mut map = self.connections.write().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = map.keys().cloned().collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        let count = drained.len();
        for conn in drained {
            conn.cancel.cancel();
        }
        count
    }

    pub fn record_traffic(&self, upload_bytes: u64, download_bytes: u64) {
        self.upload_total.fetch_add(upload_bytes, Ordering::Relaxed);
        self.download_total
            .fetch_add(download_bytes, Ordering::Relaxed);
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        let up = self.upload_total.load(Ordering::Relaxed);
        let down = self.download_total.load(Ordering::Relaxed);
        if up == 0
            && down == 0
            && let Some(metrics) = &self.metrics
        {
            // MetricsRegistry exposes combined total_bytes(); split evenly only if
            // per-direction counters haven't been pushed directly.
            let total = metrics.total_bytes();
            return (0, total);
        }
        (up, down)
    }

    pub fn push_log(&self, level: impl Into<String>, payload: impl Into<String>) {
        let _ = self.log_tx.send(LogEntry {
            level: level.into(),
            payload: payload.into(),
        });
    }
}

/// Starts the Clash / sing-box REST + WebSocket API server bound to `config.listen`.
pub async fn serve(
    config: ClashApiConfig,
    state: Arc<ClashApiState>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let addr: SocketAddr = config
        .listen
        .parse()
        .with_context(|| format!("invalid Clash API listen address {:?}", config.listen))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind Clash API on {addr}"))?;
    serve_listener(listener, config, state, shutdown).await
}

pub(crate) fn should_warn_unauthenticated_non_loopback(addr: SocketAddr, secret: &str) -> bool {
    !addr.ip().is_loopback() && secret.is_empty()
}

/// Serves the Clash / sing-box REST + WebSocket API on an already-bound `TcpListener`.
pub async fn serve_listener(
    listener: TcpListener,
    config: ClashApiConfig,
    state: Arc<ClashApiState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let addr = listener.local_addr()?;
    if should_warn_unauthenticated_non_loopback(addr, &config.secret) {
        crate::log::warn(
            "app/clash-api",
            &format!(
                "Clash REST/WS API listening on non-loopback address {addr} with empty secret; authentication is disabled"
            ),
        );
    }
    crate::log::info(
        "app/clash-api",
        &format!("Clash REST/WS API listening on {addr}"),
    );

    let config = Arc::new(config);
    loop {
        let (stream, _) = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let config = config.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |req| {
                let config = config.clone();
                let state = state.clone();
                async move { Ok::<_, Infallible>(handle_request(req, &config, &state).await) }
            });
            let _ = http1::Builder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await;
        });
    }
}

/// Minimal `http_body::Body` supporting both buffered responses and chunked streams
/// without requiring `http-body-util`.
enum ApiBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl ApiBody {
    fn empty() -> Self {
        Self::Full(None)
    }

    fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        if bytes.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(bytes))
        }
    }

    fn stream(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Stream(rx)
    }
}

impl Body for ApiBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Full(slot) => Poll::Ready(slot.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Full(Some(b)) => hyper::body::SizeHint::with_exact(b.len() as u64),
            Self::Full(None) => hyper::body::SizeHint::with_exact(0),
            Self::Stream(_) => hyper::body::SizeHint::new(),
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    config: &ClashApiConfig,
    state: &Arc<ClashApiState>,
) -> Response<ApiBody> {
    let origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if req.method() == Method::OPTIONS {
        let mut resp = empty_response(StatusCode::NO_CONTENT);
        apply_cors(&mut resp, config, origin.as_deref());
        return resp;
    }

    if !is_authorized(&req, &config.secret) {
        let mut resp = json_error(StatusCode::UNAUTHORIZED, "Unauthorized");
        apply_cors(&mut resp, config, origin.as_deref());
        return resp;
    }

    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();

    let mut resp = match (method, path.as_str()) {
        (Method::GET, "/version") => json_response(
            StatusCode::OK,
            &serde_json::json!({
                "version": state.version(),
                "meta": true,
                "premium": true,
            }),
        ),
        (Method::GET, "/configs") => json_response(StatusCode::OK, &state.runtime_config()),
        (Method::PATCH, "/configs") => handle_patch_configs(req, state).await,
        (Method::GET, "/proxies") => {
            let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
            json_response(StatusCode::OK, &serde_json::json!({ "proxies": *proxies }))
        }
        (Method::GET, p)
            if p.starts_with("/proxies/")
                && p.ends_with("/delay")
                && p.len() > "/proxies/".len() + "/delay".len() =>
        {
            let name = decode_segment(&p["/proxies/".len()..p.len() - "/delay".len()]);
            handle_proxy_delay(state, &name, &query).await
        }
        (Method::GET, p) if p.starts_with("/proxies/") => {
            let name = decode_segment(&p["/proxies/".len()..]);
            let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
            match proxies.get(&name) {
                Some(proxy) => json_response(StatusCode::OK, proxy),
                None => json_error(StatusCode::NOT_FOUND, "proxy not found"),
            }
        }
        (Method::PUT, p) if p.starts_with("/proxies/") => {
            let name = decode_segment(&p["/proxies/".len()..]);
            handle_select_proxy(req, state, &name).await
        }
        (Method::GET, "/group") => handle_get_groups(state),
        (Method::GET, p) if p.starts_with("/group/") => {
            let name = decode_segment(&p["/group/".len()..]);
            handle_get_group(state, &name)
        }
        (Method::GET, "/providers/proxies") => {
            json_response(StatusCode::OK, &serde_json::json!({ "providers": {} }))
        }
        (Method::GET, "/providers/rules") => {
            json_response(StatusCode::OK, &serde_json::json!({ "providers": {} }))
        }
        (Method::GET, "/dns/query") => handle_dns_query(&query).await,
        (Method::GET, "/memory") => handle_memory(req),
        (Method::POST, "/cache/fakeip/flush") => {
            state.flush_fakeip_cache();
            empty_response(StatusCode::NO_CONTENT)
        }
        (Method::GET, "/rules") => {
            let rules = state.rules.read().unwrap_or_else(|e| e.into_inner());
            json_response(StatusCode::OK, &serde_json::json!({ "rules": *rules }))
        }
        (Method::GET, "/connections") => handle_get_connections(state),
        (Method::DELETE, "/connections") => {
            state.close_all_connections();
            empty_response(StatusCode::NO_CONTENT)
        }
        (Method::DELETE, p) if p.starts_with("/connections/") => {
            let id = decode_segment(&p["/connections/".len()..]);
            if state.close_connection(&id) {
                empty_response(StatusCode::NO_CONTENT)
            } else {
                json_error(StatusCode::NOT_FOUND, "connection not found")
            }
        }
        (Method::GET, "/traffic") => handle_traffic(req, state),
        (Method::GET, "/logs") => handle_logs(req, state, &query),
        _ => json_error(StatusCode::NOT_FOUND, "not found"),
    };

    apply_cors(&mut resp, config, origin.as_deref());
    resp
}

async fn handle_patch_configs(req: Request<Incoming>, state: &ClashApiState) -> Response<ApiBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
    };
    let patch: ClashConfigPatch = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid json: {err}")),
    };
    let mut cfg = state
        .runtime_config
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(v) = patch.port {
        cfg.port = v;
    }
    if let Some(v) = patch.socks_port {
        cfg.socks_port = v;
    }
    if let Some(v) = patch.mixed_port {
        cfg.mixed_port = v;
    }
    if let Some(v) = patch.allow_lan {
        cfg.allow_lan = v;
    }
    if let Some(v) = patch.bind_address {
        cfg.bind_address = v;
    }
    if let Some(v) = patch.mode {
        cfg.mode = v;
    }
    if let Some(v) = patch.log_level {
        cfg.log_level = v;
    }
    if let Some(v) = patch.ipv6 {
        cfg.ipv6 = v;
    }
    empty_response(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SelectProxyRequest {
    name: String,
}

async fn handle_select_proxy(
    req: Request<Incoming>,
    state: &ClashApiState,
    group_name: &str,
) -> Response<ApiBody> {
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, &msg),
    };
    let payload: SelectProxyRequest = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid json: {err}")),
    };

    let mut proxies = state.proxies.write().unwrap_or_else(|e| e.into_inner());
    let Some(group) = proxies.get_mut(group_name) else {
        return json_error(StatusCode::NOT_FOUND, "proxy not found");
    };
    if group.all.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "proxy is not a selector group");
    }
    if !group.all.iter().any(|candidate| candidate == &payload.name) {
        return json_error(StatusCode::BAD_REQUEST, "target proxy not in group");
    }
    group.now = Some(payload.name);
    empty_response(StatusCode::NO_CONTENT)
}

fn is_proxy_group(node: &ProxyNode) -> bool {
    !node.all.is_empty()
        || matches!(
            node.kind.as_str(),
            "Selector" | "URLTest" | "Fallback" | "LoadBalance"
        )
}

fn handle_get_groups(state: &ClashApiState) -> Response<ApiBody> {
    let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
    let groups: Vec<ProxyNode> = proxies
        .values()
        .filter(|node| is_proxy_group(node))
        .cloned()
        .collect();
    json_response(StatusCode::OK, &serde_json::json!({ "proxies": groups }))
}

fn handle_get_group(state: &ClashApiState, name: &str) -> Response<ApiBody> {
    let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
    match proxies.get(name) {
        Some(node) if is_proxy_group(node) => json_response(StatusCode::OK, node),
        _ => json_error(StatusCode::NOT_FOUND, "group not found"),
    }
}

fn parse_probe_target(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let default_port: u16 = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return None;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (host, tail) = after_bracket.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }
    Some((authority.to_owned(), default_port))
}

async fn handle_proxy_delay(state: &ClashApiState, name: &str, query: &str) -> Response<ApiBody> {
    let proxy_kind = {
        let proxies = state.proxies.read().unwrap_or_else(|e| e.into_inner());
        let Some(node) = proxies.get(name) else {
            return json_error(StatusCode::NOT_FOUND, "proxy not found");
        };
        node.kind.clone()
    };

    let timeout_ms: u64 = match query_param(query, "timeout") {
        Some(raw) if !raw.is_empty() => match raw.parse::<u64>() {
            Ok(v) if v > 0 => v.min(60_000),
            _ => return json_error(StatusCode::BAD_REQUEST, "invalid timeout parameter"),
        },
        _ => 5_000,
    };

    let url = query_param(query, "url")
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_owned());

    if proxy_kind.eq_ignore_ascii_case("Reject") {
        return json_error(StatusCode::GATEWAY_TIMEOUT, "proxy rejected delay probe");
    }

    let Some((host, port)) = parse_probe_target(&url) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid url parameter");
    };

    let start = Instant::now();
    let probe = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await;

    match probe {
        Ok(Ok(_stream)) => {
            let delay = start.elapsed().as_millis().clamp(1, u32::MAX as u128) as u32;
            {
                let mut proxies = state.proxies.write().unwrap_or_else(|e| e.into_inner());
                if let Some(node) = proxies.get_mut(name) {
                    node.history.push(DelayHistory {
                        time: unix_timestamp_rfc3339(),
                        delay,
                    });
                    if node.history.len() > 10 {
                        let excess = node.history.len() - 10;
                        node.history.drain(..excess);
                    }
                }
            }
            json_response(StatusCode::OK, &serde_json::json!({ "delay": delay }))
        }
        Ok(Err(err)) => json_error(
            StatusCode::GATEWAY_TIMEOUT,
            &format!("delay probe failed: {err}"),
        ),
        Err(_) => json_error(StatusCode::GATEWAY_TIMEOUT, "delay probe timed out"),
    }
}

fn parse_dns_qtype(raw: &str) -> u16 {
    match raw.trim().to_ascii_uppercase().as_str() {
        "" | "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        other => other.parse::<u16>().unwrap_or(1),
    }
}

async fn handle_dns_query(query: &str) -> Response<ApiBody> {
    let Some(name) = query_param(query, "name").filter(|n| !n.trim().is_empty()) else {
        return json_error(StatusCode::BAD_REQUEST, "missing name parameter");
    };
    let qtype_raw = query_param(query, "type").unwrap_or_else(|| "A".to_owned());
    let qtype = parse_dns_qtype(&qtype_raw);

    let mut answers = Vec::new();
    let mut status_code: u16 = 0;

    if matches!(qtype, 1 | 28) {
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((name.as_str(), 0)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    let ip = addr.ip();
                    if (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()) {
                        answers.push(serde_json::json!({
                            "name": name,
                            "type": qtype,
                            "TTL": 60,
                            "data": ip.to_string(),
                        }));
                    }
                }
            }
            Ok(Err(_)) | Err(_) => {
                status_code = 3; // NXDOMAIN / lookup failed
            }
        }
    }

    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "Status": status_code,
            "Question": [{
                "Name": name,
                "Qtype": qtype,
                "Qclass": 1,
            }],
            "Answer": answers,
        }),
    )
}

fn handle_memory(req: Request<Incoming>) -> Response<ApiBody> {
    if is_websocket_upgrade(&req) {
        return upgrade_websocket(req, move |mut ws| async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                let line = serde_json::json!({
                    "inuse": resident_memory_bytes(),
                    "oslimit": 0,
                })
                .to_string();
                if ws.send(Message::Text(line.into())).await.is_err() {
                    break;
                }
            }
        });
    }

    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "inuse": resident_memory_bytes(),
            "oslimit": 0,
        }),
    )
}

fn handle_get_connections(state: &ClashApiState) -> Response<ApiBody> {
    let (upload_total, download_total) = state.traffic_totals();
    let connections: Vec<ConnectionInfo> = state
        .connections
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .map(|c| c.info.clone())
        .collect();
    json_response(
        StatusCode::OK,
        &serde_json::json!({
            "downloadTotal": download_total,
            "uploadTotal": upload_total,
            "connections": connections,
        }),
    )
}

fn handle_traffic(req: Request<Incoming>, state: &Arc<ClashApiState>) -> Response<ApiBody> {
    if is_websocket_upgrade(&req) {
        return upgrade_websocket(req, {
            let state = state.clone();
            move |mut ws| async move {
                let mut prev = state.traffic_totals();
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                loop {
                    ticker.tick().await;
                    let cur = state.traffic_totals();
                    let up = cur.0.saturating_sub(prev.0);
                    let down = cur.1.saturating_sub(prev.1);
                    prev = cur;
                    let line = serde_json::json!({ "up": up, "down": down }).to_string();
                    if ws.send(Message::Text(line.into())).await.is_err() {
                        break;
                    }
                }
            }
        });
    }

    let (tx, rx) = mpsc::channel(16);
    let state = state.clone();
    tokio::spawn(async move {
        let mut prev = state.traffic_totals();
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            let cur = state.traffic_totals();
            let up = cur.0.saturating_sub(prev.0);
            let down = cur.1.saturating_sub(prev.1);
            prev = cur;
            let line = format!("{}\n", serde_json::json!({ "up": up, "down": down }));
            if tx.send(Bytes::from(line)).await.is_err() {
                break;
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::stream(rx))
        .unwrap()
}

fn handle_logs(
    req: Request<Incoming>,
    state: &Arc<ClashApiState>,
    query: &str,
) -> Response<ApiBody> {
    let min_level = query_param(query, "level")
        .map(|l| log_level_rank(&l))
        .unwrap_or(0);
    let mut rx_logs = state.log_tx.subscribe();

    if is_websocket_upgrade(&req) {
        return upgrade_websocket(req, move |mut ws| async move {
            loop {
                match rx_logs.recv().await {
                    Ok(entry) => {
                        if log_level_rank(&entry.level) < min_level {
                            continue;
                        }
                        if let Ok(line) = serde_json::to_string(&entry)
                            && ws.send(Message::Text(line.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        loop {
            match rx_logs.recv().await {
                Ok(entry) => {
                    if log_level_rank(&entry.level) < min_level {
                        continue;
                    }
                    if let Ok(mut line) = serde_json::to_string(&entry) {
                        line.push('\n');
                        if tx.send(Bytes::from(line)).await.is_err() {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::stream(rx))
        .unwrap()
}

fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn upgrade_websocket<F, Fut>(req: Request<Incoming>, handler: F) -> Response<ApiBody>
where
    F: FnOnce(WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(key) = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return json_error(StatusCode::BAD_REQUEST, "missing Sec-WebSocket-Key");
    };

    let accept = websocket_accept_key(&key);
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let ws =
                WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
            handler(ws).await;
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_ACCEPT, accept)
        .body(ApiBody::empty())
        .unwrap()
}

fn websocket_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Checks `Authorization: Bearer <secret>` or `?token=<secret>` in constant time.
pub fn is_authorized<B>(req: &Request<B>, secret: &str) -> bool {
    if secret.is_empty() {
        return true;
    }
    if let Some(auth) = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(token) = auth.strip_prefix("Bearer ")
        && constant_time_eq(token.trim(), secret)
    {
        return true;
    }
    if let Some(query) = req.uri().query()
        && let Some(token) = query_param(query, "token")
        && constant_time_eq(&token, secret)
    {
        return true;
    }
    false
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn apply_cors(resp: &mut Response<ApiBody>, config: &ClashApiConfig, origin: Option<&str>) {
    let headers = resp.headers_mut();
    let allow_origin = if config.cors_allow_origins.iter().any(|o| o == "*") {
        Some("*".to_owned())
    } else if let Some(orig) = origin
        && config.cors_allow_origins.iter().any(|o| o == orig)
    {
        Some(orig.to_owned())
    } else {
        None
    };

    if let Some(val) = allow_origin
        && let Ok(hv) = HeaderValue::from_str(&val)
    {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, hv);
    }
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response<ApiBody> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(ApiBody::from_bytes(body))
        .unwrap()
}

fn json_error(status: StatusCode, message: &str) -> Response<ApiBody> {
    json_response(status, &serde_json::json!({ "message": message }))
}

fn empty_response(status: StatusCode) -> Response<ApiBody> {
    Response::builder()
        .status(status)
        .body(ApiBody::empty())
        .unwrap()
}

async fn read_body(mut body: Incoming) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame.map_err(|err| format!("read body: {err}"))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > MAX_BODY_BYTES {
                return Err("request body too large".to_owned());
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn decode_segment(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return Some(decode_segment(v));
        }
    }
    None
}

fn log_level_rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "debug" => 1,
        "info" => 2,
        "warning" | "warn" => 3,
        "error" => 4,
        "silent" => 5,
        _ => 0,
    }
}

fn unix_timestamp_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn spawn_test_server(
        config: ClashApiConfig,
        state: Arc<ClashApiState>,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(serve_listener(listener, config, state, stop_rx));
        (addr, stop_tx, handle)
    }

    async fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_owned(), body.to_owned())
    }

    #[test]
    fn api_mode_defaults_to_xray_grpc_and_parses_strings() {
        assert_eq!(ApiMode::default(), ApiMode::XrayGrpc);
        assert_eq!("".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("xray".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("grpc".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);
        assert_eq!("XRAY-GRPC".parse::<ApiMode>().unwrap(), ApiMode::XrayGrpc);

        assert_eq!("clash".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);
        assert_eq!("rest".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);
        assert_eq!("sing-box".parse::<ApiMode>().unwrap(), ApiMode::ClashRest);

        assert_eq!("both".parse::<ApiMode>().unwrap(), ApiMode::Both);
        assert_eq!("all".parse::<ApiMode>().unwrap(), ApiMode::Both);

        assert!("unknown".parse::<ApiMode>().is_err());

        assert!(ApiMode::XrayGrpc.enable_xray_grpc());
        assert!(!ApiMode::XrayGrpc.enable_clash_rest());
        assert!(!ApiMode::ClashRest.enable_xray_grpc());
        assert!(ApiMode::ClashRest.enable_clash_rest());
        assert!(ApiMode::Both.enable_xray_grpc());
        assert!(ApiMode::Both.enable_clash_rest());

        let from_null: ApiMode = serde_json::from_str("null").unwrap();
        assert_eq!(from_null, ApiMode::XrayGrpc);
        let from_clash: ApiMode = serde_json::from_str("\"clash\"").unwrap();
        assert_eq!(from_clash, ApiMode::ClashRest);
    }

    #[test]
    fn auth_checks_bearer_header_and_query_token() {
        let req_no_auth = Request::builder().uri("/version").body(()).unwrap();
        assert!(is_authorized(&req_no_auth, ""));
        assert!(!is_authorized(&req_no_auth, "top-secret"));

        let req_bearer = Request::builder()
            .uri("/version")
            .header(AUTHORIZATION, "Bearer top-secret")
            .body(())
            .unwrap();
        assert!(is_authorized(&req_bearer, "top-secret"));
        assert!(!is_authorized(&req_bearer, "wrong"));

        let req_query = Request::builder()
            .uri("/traffic?token=top-secret")
            .body(())
            .unwrap();
        assert!(is_authorized(&req_query, "top-secret"));
        assert!(!is_authorized(&req_query, "wrong"));
    }

    #[tokio::test]
    async fn rest_endpoints_version_proxies_rules_and_connections() {
        let state = Arc::new(ClashApiState::new(None));
        state.register_proxy(ProxyNode::outbound("vless-1", "VLESS", true));
        state.register_proxy(ProxyNode::selector(
            "PROXY",
            vec!["vless-1".to_owned(), "DIRECT".to_owned()],
            "vless-1",
        ));
        state.set_rules(vec![ClashRule {
            kind: "DOMAIN-SUFFIX".to_owned(),
            payload: "example.com".to_owned(),
            proxy: "PROXY".to_owned(),
        }]);
        let (conn_id, cancel_token) = state.track_connection(
            ConnectionMetadata {
                network: "tcp".to_owned(),
                kind: "VLESS".to_owned(),
                host: "example.com".to_owned(),
                destination_port: "443".to_owned(),
                ..Default::default()
            },
            vec!["PROXY".to_owned(), "vless-1".to_owned()],
            "DOMAIN-SUFFIX",
            "example.com",
        );
        state.record_traffic(128, 512);

        let cfg = ClashApiConfig {
            secret: "my-secret".to_owned(),
            ..Default::default()
        };
        let (addr, stop_tx, handle) = spawn_test_server(cfg, state.clone()).await;

        // 1. Unauthorized without token
        let (status, _, _) = send_raw_http(
            addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 401);

        // 2. GET /version with Bearer token + CORS header
        let (status, head, body) = send_raw_http(
            addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        assert!(
            head.to_ascii_lowercase()
                .contains("access-control-allow-origin: *")
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["meta"], true);

        // 3. GET /proxies & PUT /proxies/PROXY
        let (status, _, body) = send_raw_http(
            addr,
            "GET /proxies HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let p: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(p["proxies"]["PROXY"]["now"], "vless-1");

        let put_body = r#"{"name":"DIRECT"}"#;
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert_eq!(status, 204);

        let (status, _, body) = send_raw_http(
            addr,
            "GET /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let single: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(single["now"], "DIRECT");

        // 4. GET /rules
        let (status, _, body) = send_raw_http(
            addr,
            "GET /rules HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let r: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(r["rules"][0]["payload"], "example.com");

        // 5. GET /connections & DELETE /connections/:id
        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let c: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(c["uploadTotal"], 128);
        assert_eq!(c["downloadTotal"], 512);
        assert_eq!(c["connections"][0]["id"], conn_id);
        assert!(!cancel_token.is_cancelled());

        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "DELETE /connections/{conn_id} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 204);
        assert!(cancel_token.is_cancelled());

        let (status, _, body) = send_raw_http(
            addr,
            "GET /connections HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer my-secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let c2: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(c2["connections"].as_array().unwrap().len(), 0);

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn populate_from_tags_populates_proxies_selector_and_rules() {
        let state = ClashApiState::new(None);
        let tags = vec![
            "vless-us".to_owned(),
            "vless-eu".to_owned(),
            "DIRECT".to_owned(),
        ];
        let rules = vec![
            ClashRule {
                kind: "DOMAIN-SUFFIX".to_owned(),
                payload: "openai.com".to_owned(),
                proxy: "vless-us".to_owned(),
            },
            ClashRule {
                kind: "MATCH".to_owned(),
                payload: String::new(),
                proxy: "DIRECT".to_owned(),
            },
        ];

        state.populate_from_tags(&tags, rules.clone());

        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("vless-us"));
        assert_eq!(state.selected_proxy("vless-us"), None);
        assert_eq!(state.selected_proxy("nonexistent"), None);

        let proxies = state.proxies.read().unwrap();
        assert!(proxies.contains_key("vless-us"));
        assert!(proxies.contains_key("vless-eu"));
        assert_eq!(proxies["DIRECT"].kind, "Direct");
        assert_eq!(proxies["PROXY"].all, tags);
        drop(proxies);

        let stored_rules = state.rules.read().unwrap();
        assert_eq!(*stored_rules, rules);
    }

    #[tokio::test]
    async fn selected_proxy_updates_after_put_proxies_request() {
        let state = Arc::new(ClashApiState::new(None));
        state.populate_from_tags(&["node-a".to_owned(), "node-b".to_owned()], Vec::new());
        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("node-a"));

        let (addr, stop_tx, handle) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        let put_body = r#"{"name":"node-b"}"#;
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /proxies/PROXY HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert_eq!(status, 204);
        assert_eq!(state.selected_proxy("PROXY").as_deref(), Some("node-b"));

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn track_connection_and_close_connection_cancels_token() {
        let state = ClashApiState::new(None);
        let (id, cancel) = state.track_connection(
            ConnectionMetadata {
                network: "tcp".to_owned(),
                kind: "VLESS".to_owned(),
                host: "example.org".to_owned(),
                destination_port: "443".to_owned(),
                ..Default::default()
            },
            vec!["vless-us".to_owned()],
            "FINAL",
            "",
        );

        assert!(!cancel.is_cancelled());
        assert_eq!(state.connections.read().unwrap().len(), 1);

        assert!(state.close_connection(&id));
        assert!(cancel.is_cancelled());
        assert_eq!(state.connections.read().unwrap().len(), 0);
        assert!(!state.close_connection(&id));
    }

    #[tokio::test]
    async fn clash_meta_endpoints_delay_groups_providers_dns_memory_and_fakeip_flush() {
        use std::sync::atomic::AtomicBool;

        let state = Arc::new(ClashApiState::new(None));
        state.register_proxy(ProxyNode::outbound("vless-1", "VLESS", true));
        state.register_proxy(ProxyNode::selector(
            "PROXY",
            vec!["vless-1".to_owned(), "DIRECT".to_owned()],
            "vless-1",
        ));

        let flushed = Arc::new(AtomicBool::new(false));
        let flushed_clone = flushed.clone();
        state.set_fakeip_flush_hook(Arc::new(move || {
            flushed_clone.store(true, Ordering::SeqCst);
        }));

        let (addr, stop_tx, handle) =
            spawn_test_server(ClashApiConfig::default(), state.clone()).await;

        // 1. GET /proxies/:name/delay
        // 1a. Missing proxy -> 404
        let (status, _, _) = send_raw_http(
            addr,
            "GET /proxies/does-not-exist/delay?url=http://127.0.0.1:1&timeout=500 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 404);

        // 1b. REJECT proxy -> 504
        let (status, _, _) = send_raw_http(
            addr,
            "GET /proxies/REJECT/delay?url=http://127.0.0.1:1&timeout=500 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 504);

        // 1c. Live local TCP listener -> 200 with {"delay": ...} and history updated
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = probe_listener.accept().await;
        });
        let (status, _, body) = send_raw_http(
            addr,
            &format!(
                "GET /proxies/vless-1/delay?url=http://{probe_addr}/generate_204&timeout=2000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        let _ = accept_task.await;
        assert_eq!(status, 200);
        let d: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(d["delay"].as_u64().unwrap() >= 1);
        assert_eq!(state.proxies.read().unwrap()["vless-1"].history.len(), 1);

        // 2. GET /group and GET /group/:name
        let (status, _, body) = send_raw_http(
            addr,
            "GET /group HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let g: serde_json::Value = serde_json::from_str(&body).unwrap();
        let groups = g["proxies"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], "PROXY");

        let (status, _, body) = send_raw_http(
            addr,
            "GET /group/PROXY HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let g1: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(g1["name"], "PROXY");
        assert_eq!(g1["now"], "vless-1");

        // Non-group outbound returns 404 on /group/:name
        let (status, _, _) = send_raw_http(
            addr,
            "GET /group/vless-1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 404);

        // 3. GET /providers/proxies and GET /providers/rules
        for path in ["/providers/proxies", "/providers/rules"] {
            let (status, _, body) = send_raw_http(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert_eq!(status, 200);
            let pv: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert!(pv["providers"].is_object());
        }

        // 4. GET /dns/query
        let (status, _, _) = send_raw_http(
            addr,
            "GET /dns/query HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 400);

        let (status, _, body) = send_raw_http(
            addr,
            "GET /dns/query?name=localhost&type=A HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let dns: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(dns["Question"][0]["Name"], "localhost");
        assert_eq!(dns["Question"][0]["Qtype"], 1);
        assert!(dns["Answer"].is_array());

        // 5. GET /memory
        let (status, _, body) = send_raw_http(
            addr,
            "GET /memory HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let mem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(mem["inuse"].is_u64());
        assert_eq!(mem["oslimit"], 0);

        // 6. POST /cache/fakeip/flush
        assert!(!flushed.load(Ordering::SeqCst));
        let (status, _, _) = send_raw_http(
            addr,
            "POST /cache/fakeip/flush HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 204);
        assert!(flushed.load(Ordering::SeqCst));

        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }

    #[test]
    fn non_loopback_empty_secret_warning_check() {
        assert!(should_warn_unauthenticated_non_loopback(
            "0.0.0.0:9090".parse().unwrap(),
            ""
        ));
        assert!(should_warn_unauthenticated_non_loopback(
            "[::]:9090".parse().unwrap(),
            ""
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "0.0.0.0:9090".parse().unwrap(),
            "secret"
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "127.0.0.1:9090".parse().unwrap(),
            ""
        ));
        assert!(!should_warn_unauthenticated_non_loopback(
            "[::1]:9090".parse().unwrap(),
            ""
        ));
    }

    #[test]
    fn disabled_clash_api_takes_lock_free_fast_path() {
        // Ensure disabled state first.
        crate::backend::test_set_clash_api_global(None);
        assert!(!is_clash_active());

        // Hold an exclusive write lock on the global CLASH_API RwLock.
        // If `clash_api_global()` attempted to acquire the RwLock, this would deadlock.
        {
            let _write_guard = crate::backend::test_clash_api_write_guard();
            assert!(
                crate::backend::clash_api_global().is_none(),
                "disabled Clash API must return None via AtomicBool fast path without touching RwLock"
            );
        }

        // Enabling Clash API flips CLASH_ACTIVE and exposes the state.
        let state = Arc::new(ClashApiState::new(None));
        crate::backend::test_set_clash_api_global(Some(state.clone()));
        assert!(is_clash_active());
        let fetched = crate::backend::clash_api_global().expect("Clash API state should be active");
        assert!(Arc::ptr_eq(&fetched, &state));

        // Disabling resets CLASH_ACTIVE and restores the lock-free fast path.
        crate::backend::test_set_clash_api_global(None);
        assert!(!is_clash_active());
        {
            let _write_guard = crate::backend::test_clash_api_write_guard();
            assert!(crate::backend::clash_api_global().is_none());
        }
    }
}
