use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::backend::Flow;
use crate::go_router::connect_abstract;
use crate::routing::Target;
use crate::tblocker::BanScope;
use crate::tls_stream::TlsStream;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    url: String,
    #[serde(default)]
    deduplication: u64,
    #[serde(default)]
    headers: Option<HashMap<String, String>>,
}

impl WebhookConfig {
    pub(crate) fn new(url: String, deduplication: u64) -> Self {
        Self {
            url,
            deduplication,
            headers: None,
        }
    }
}

const MAX_SEEN: usize = 4096;

#[derive(Clone)]
enum WebhookEndpoint {
    Abstract {
        address: String,
        path: String,
    },
    Http {
        https: bool,
        host: String,
        port: u16,
        host_header: String,
        path: String,
    },
}

pub struct Webhook {
    endpoint: WebhookEndpoint,
    headers: Vec<(String, String)>,
    dedup: Duration,
    seen: Mutex<HashMap<String, Instant>>,
    slots: Arc<Semaphore>,
    last_sweep: Mutex<Option<Instant>>,
}

impl Webhook {
    pub fn compile(config: WebhookConfig) -> Result<Self> {
        let mut headers = Vec::new();
        if let Some(map) = config.headers {
            for (name, value) in map {
                ensure!(
                    !name.is_empty()
                        && !name.contains(['\r', '\n', ':', ' ', '\t'])
                        && !value.contains(['\r', '\n']),
                    "invalid webhook header {name:?}"
                );
                headers.push((name, value));
            }
        }
        let endpoint = if let Some(rest) = config.url.strip_prefix('@') {
            let (address, path) = rest
                .split_once(':')
                .context("expected Remnanode webhook socket")?;
            ensure!(
                !address.is_empty()
                    && path.starts_with("/internal/webhook?")
                    && !path.contains(['\r', '\n', ' ']),
                "invalid Remnanode webhook path"
            );
            WebhookEndpoint::Abstract {
                address: address.into(),
                path: path.into(),
            }
        } else if config.url.starts_with("http://") || config.url.starts_with("https://") {
            let (https, host, port, host_header, path) = parse_http_url(&config.url)?;
            WebhookEndpoint::Http {
                https,
                host,
                port,
                host_header,
                path,
            }
        } else {
            bail!("expected Remnanode webhook socket (@...) or http(s):// URL");
        };
        Ok(Self {
            endpoint,
            headers,
            dedup: Duration::from_secs(config.deduplication),
            seen: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(64)),
            last_sweep: Mutex::new(None),
        })
    }

    /// Records `email` and reports whether it was already seen within the
    /// deduplication window. The table is bounded; when full, expired entries
    /// are swept (at most once per window) and then the oldest one is evicted.
    fn is_duplicate(&self, email: &str, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen
            .get(email)
            .is_some_and(|last| now.duration_since(*last) < self.dedup)
        {
            return true;
        }
        if seen.len() >= MAX_SEEN {
            let mut last_sweep = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if last_sweep.is_none_or(|prev| now.duration_since(prev) >= self.dedup) {
                seen.retain(|_, last| now.duration_since(*last) < self.dedup);
                *last_sweep = Some(now);
            }
            if seen.len() >= MAX_SEEN
                && let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(k, _)| k.clone())
            {
                seen.remove(&oldest);
            }
        }
        seen.insert(email.into(), now);
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn build_payload(
        flow: Flow<'_>,
        level: u32,
        inbound_name: &str,
        protocol: &str,
        network: &str,
        original: &Target,
        route: &Target,
        tag: &str,
        ban_scope: BanScope,
        ban_duration_sec: u64,
    ) -> serde_json::Value {
        let inbound_name = if inbound_name.is_empty() {
            "vless"
        } else {
            inbound_name
        };
        json!({
            "email": flow.email, "level": level, "protocol": protocol, "network": network,
            "source": format!("{network}:{}", flow.peer),
            "destination": format!("{network}:{}", route.authority()),
            "originalTarget": format!("{network}:{}", original.authority()),
            "routeTarget": format!("{network}:{}", route.authority()),
            "inboundTag": crate::state::display_tag(flow.inbound), "inboundName": inbound_name,
            "inboundLocal": format!("{network}:{}", flow.listener),
            "outboundTag": tag,
            "banScope": ban_scope.as_str(),
            "banDurationSec": ban_duration_sec,
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fire(
        &self,
        flow: Flow<'_>,
        level: u32,
        inbound_name: &str,
        protocol: &str,
        network: &str,
        original: &Target,
        route: &Target,
        tag: &str,
        ban_scope: BanScope,
        ban_duration_sec: u64,
    ) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            crate::log::warn("app/webhook", "route webhook dropped: too many in flight");
            return;
        };
        // Xray does not deduplicate flows without an e-mail.
        if !self.dedup.is_zero() && !flow.email.is_empty() {
            let now = Instant::now();
            if self.is_duplicate(flow.email, now) {
                return;
            }
        }
        let body = Self::build_payload(
            flow,
            level,
            inbound_name,
            protocol,
            network,
            original,
            route,
            tag,
            ban_scope,
            ban_duration_sec,
        )
        .to_string();
        let endpoint = self.endpoint.clone();
        let headers = self.headers.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let send = async {
                let mut response = [0; 12];
                match endpoint {
                    WebhookEndpoint::Abstract { address, path } => {
                        let mut stream = connect_abstract(&address).await?;
                        let mut req = format!(
                            "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                            body.len()
                        );
                        for (name, value) in &headers {
                            req.push_str(name);
                            req.push_str(": ");
                            req.push_str(value);
                            req.push_str("\r\n");
                        }
                        req.push_str("\r\n");
                        stream.write_all(req.as_bytes()).await?;
                        stream.write_all(body.as_bytes()).await?;
                        stream.read_exact(&mut response).await?;
                    }
                    WebhookEndpoint::Http {
                        https,
                        host,
                        port,
                        host_header,
                        path,
                    } => {
                        let mut req = format!(
                            "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                            body.len()
                        );
                        for (name, value) in &headers {
                            req.push_str(name);
                            req.push_str(": ");
                            req.push_str(value);
                            req.push_str("\r\n");
                        }
                        req.push_str("\r\n");
                        req.push_str(&body);
                        let tcp = TcpStream::connect((host.as_str(), port)).await?;
                        if https {
                            let tls_cfg = global_ban_tls_config()?;
                            let server_name = ServerName::try_from(host)
                                .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
                            let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
                            tls.write_all(req.as_bytes()).await?;
                            tls.flush().await?;
                            tls.read_exact(&mut response).await?;
                        } else {
                            let mut tcp = tcp;
                            tcp.write_all(req.as_bytes()).await?;
                            tcp.flush().await?;
                            tcp.read_exact(&mut response).await?;
                        }
                    }
                }
                ensure!(
                    &response[..7] == b"HTTP/1." && response[9] == b'2',
                    "webhook endpoint returned non-2xx status"
                );
                Ok::<_, anyhow::Error>(())
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), send).await,
                Ok(Ok(()))
            ) {
                crate::log::warn("app/webhook", "route webhook failed");
            }
        });
    }
}

/// Percent-encode everything except RFC 3986 unreserved characters (`A-Z a-z 0-9 - _ . ~`).
const URL_PARAM_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const DEFAULT_GLOBAL_BAN_DEDUP_SECS: u64 = 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalBanConfig {
    pub url: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub deduplication: Option<u64>,
}

pub struct GlobalBan {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_template: String,
    method: String,
    token: Option<String>,
    headers: Vec<(String, String)>,
    body_template: Option<String>,
    dedup: Duration,
    seen: Mutex<HashMap<String, Instant>>,
    slots: Arc<Semaphore>,
    last_sweep: Mutex<Option<Instant>>,
}

fn sanitize_url_param(value: &str) -> String {
    utf8_percent_encode(value, URL_PARAM_ENCODE_SET)
        .to_string()
        .replace("..", "%2E%2E")
}

fn escape_json_fragment(value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into());
    encoded[1..encoded.len().saturating_sub(1)].to_owned()
}

fn global_ban_tls_config() -> Result<Arc<ClientConfig>> {
    static TLS_CACHE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(cached) = TLS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let roots = Arc::new(crate::dns::system_roots()?);
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    let arc = Arc::new(config);
    let _ = TLS_CACHE.set(Arc::clone(&arc));
    Ok(arc)
}

fn parse_http_url(raw: &str) -> Result<(bool, String, u16, String, String)> {
    ensure!(
        !raw.contains(['\r', '\n']) && !raw.chars().any(char::is_whitespace),
        "globalBan url must not contain whitespace or control characters"
    );
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("globalBan url must start with http:// or https://");
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_owned()
            };
            (auth, path)
        }
        None => (rest, "/".to_owned()),
    };
    ensure!(
        !authority.is_empty() && !authority.contains(['{', '}', '@']),
        "invalid globalBan url authority"
    );
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .context("unterminated IPv6 host in globalBan url")?;
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid port in globalBan url")?
        } else {
            bail!("invalid authority in globalBan url");
        };
        (host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid port in globalBan url")?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    ensure!(!host.is_empty(), "globalBan url missing host");
    let host_header = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((https, host, port, host_header, path))
}

impl GlobalBan {
    pub fn compile(config: GlobalBanConfig) -> Result<Self> {
        let (https, host, port, host_header, path_template) = parse_http_url(&config.url)?;
        let method = match config
            .method
            .as_deref()
            .unwrap_or("POST")
            .to_ascii_uppercase()
            .as_str()
        {
            "POST" => "POST".to_owned(),
            "PUT" => "PUT".to_owned(),
            "PATCH" => "PATCH".to_owned(),
            other => bail!("unsupported globalBan method {other:?}; expected POST, PUT, or PATCH"),
        };
        if let Some(ref token) = config.token {
            ensure!(
                !token.is_empty() && !token.contains(['\r', '\n']),
                "invalid globalBan token"
            );
        }
        let mut headers = Vec::new();
        if let Some(map) = config.headers {
            for (name, value) in map {
                ensure!(
                    !name.is_empty()
                        && !name.contains(['\r', '\n', ':', ' ', '\t'])
                        && !value.contains(['\r', '\n']),
                    "invalid globalBan header {name:?}"
                );
                headers.push((name, value));
            }
        }
        Ok(Self {
            https,
            host,
            port,
            host_header,
            path_template,
            method,
            token: config.token,
            headers,
            body_template: config.body,
            dedup: Duration::from_secs(
                config
                    .deduplication
                    .unwrap_or(DEFAULT_GLOBAL_BAN_DEDUP_SECS),
            ),
            seen: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(64)),
            last_sweep: Mutex::new(None),
        })
    }

    fn is_duplicate(&self, key: &str, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen
            .get(key)
            .is_some_and(|last| now.duration_since(*last) < self.dedup)
        {
            return true;
        }
        if seen.len() >= MAX_SEEN {
            let mut last_sweep = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if last_sweep.is_none_or(|prev| now.duration_since(prev) >= self.dedup) {
                seen.retain(|_, last| now.duration_since(*last) < self.dedup);
                *last_sweep = Some(now);
            }
            if seen.len() >= MAX_SEEN
                && let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(k, _)| k.clone())
            {
                seen.remove(&oldest);
            }
        }
        seen.insert(key.into(), now);
        false
    }

    fn render_path(&self, email: &str, uuid: &str, ip: &str, duration_sec: u64) -> String {
        self.path_template
            .replace("{email}", &sanitize_url_param(email))
            .replace("{uuid}", &sanitize_url_param(uuid))
            .replace("{ip}", &sanitize_url_param(ip))
            .replace("{duration}", &duration_sec.to_string())
    }

    fn render_body(&self, email: &str, uuid: &str, ip: &str, duration_sec: u64) -> String {
        if let Some(ref tmpl) = self.body_template {
            tmpl.replace("{email}", &escape_json_fragment(email))
                .replace("{uuid}", &escape_json_fragment(uuid))
                .replace("{ip}", &escape_json_fragment(ip))
                .replace("{duration}", &duration_sec.to_string())
        } else {
            json!({
                "email": email,
                "uuid": uuid,
                "ip": ip,
                "banScope": BanScope::Global.as_str(),
                "banDurationSec": duration_sec,
                "reason": "torrent",
                "ts": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            })
            .to_string()
        }
    }

    pub fn fire(&self, flow: Flow<'_>, ban_duration_sec: u64) {
        let Ok(slot) = self.slots.clone().try_acquire_owned() else {
            crate::log::warn(
                "app/webhook",
                "globalBan request dropped: too many in flight",
            );
            return;
        };
        let uuid_str = if flow.id.is_nil() {
            String::new()
        } else {
            flow.id.to_string()
        };
        let ip_str = flow.peer.ip().to_canonical().to_string();
        if !self.dedup.is_zero() {
            let dedup_key = if !flow.email.is_empty() {
                flow.email
            } else if !uuid_str.is_empty() {
                uuid_str.as_str()
            } else {
                ip_str.as_str()
            };
            if self.is_duplicate(dedup_key, Instant::now()) {
                return;
            }
        }
        let path = self.render_path(flow.email, &uuid_str, &ip_str, ban_duration_sec);
        let body = self.render_body(flow.email, &uuid_str, &ip_str, ban_duration_sec);
        let mut req = format!(
            "{} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            self.method,
            self.host_header,
            body.len()
        );
        if let Some(ref token) = self.token {
            req.push_str("Authorization: Bearer ");
            req.push_str(token);
            req.push_str("\r\n");
        }
        for (name, value) in &self.headers {
            req.push_str(name);
            req.push_str(": ");
            req.push_str(value);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let https = self.https;
        let host = self.host.clone();
        let port = self.port;
        tokio::spawn(async move {
            let _slot = slot;
            let send = async {
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                let mut response = [0u8; 12];
                if https {
                    let tls_cfg = global_ban_tls_config()?;
                    let server_name = ServerName::try_from(host.clone())
                        .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
                    let mut tls = TlsStream::connect(tcp, tls_cfg, server_name).await?;
                    tls.write_all(req.as_bytes()).await?;
                    tls.flush().await?;
                    tls.read_exact(&mut response).await?;
                } else {
                    let mut tcp = tcp;
                    tcp.write_all(req.as_bytes()).await?;
                    tcp.flush().await?;
                    tcp.read_exact(&mut response).await?;
                }
                ensure!(
                    &response[..7] == b"HTTP/1." && response[9] == b'2',
                    "globalBan endpoint returned non-2xx status"
                );
                Ok::<_, anyhow::Error>(())
            };
            match tokio::time::timeout(Duration::from_secs(5), send).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    crate::log::warn("app/webhook", &format!("globalBan request failed: {err}"));
                }
                Err(_) => {
                    crate::log::warn("app/webhook", "globalBan request timed out");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use uuid::Uuid;

    fn webhook(dedup: u64) -> Webhook {
        Webhook::compile(WebhookConfig::new(
            "@sock:/internal/webhook?token=x".into(),
            dedup,
        ))
        .unwrap()
    }

    #[test]
    fn duplicate_email_is_suppressed_within_the_window() {
        let hook = webhook(60);
        let now = Instant::now();
        assert!(!hook.is_duplicate("a@test", now));
        assert!(hook.is_duplicate("a@test", now));
        assert!(!hook.is_duplicate("b@test", now));
    }

    #[test]
    fn full_table_evicts_the_oldest_instead_of_losing_dedup() {
        let hook = webhook(3600);
        let start = Instant::now();
        for n in 0..MAX_SEEN {
            assert!(!hook.is_duplicate(&format!("u{n}@test"), start));
        }
        assert!(!hook.is_duplicate("new@test", start));
        assert!(
            hook.is_duplicate("new@test", start),
            "new e-mail must be deduplicated"
        );
        assert_eq!(hook.seen.lock().unwrap().len(), MAX_SEEN);
    }

    #[test]
    fn webhook_payload_includes_ban_scope_and_duration() {
        let flow = Flow {
            inbound: "vless-in",
            email: "alice@example.com",
            id: Uuid::nil(),
            route: 0,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 12345),
            listener: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        };
        let target = Target {
            host: crate::routing::Host::Name("tracker.example.com".into()),
            port: 6881,
        };
        let payload = Webhook::build_payload(
            flow,
            0,
            "vless",
            "bittorrent",
            "tcp",
            &target,
            &target,
            "block",
            BanScope::Global,
            1800,
        );
        assert_eq!(payload["banScope"], "global");
        assert_eq!(payload["banDurationSec"], 1800);
        assert_eq!(payload["email"], "alice@example.com");

        let local_payload = Webhook::build_payload(
            flow,
            0,
            "vless",
            "bittorrent",
            "tcp",
            &target,
            &target,
            "block",
            BanScope::Local,
            0,
        );
        assert_eq!(local_payload["banScope"], "local");
        assert_eq!(local_payload["banDurationSec"], 0);
    }

    #[test]
    fn global_ban_compile_validates_url_method_and_headers() {
        // Valid HTTPS URL
        let gb = GlobalBan::compile(GlobalBanConfig {
            url: "https://panel.example.com/api/users/{uuid}/actions/disable".into(),
            token: Some("secret-token".into()),
            headers: Some(HashMap::from([("X-Custom".into(), "ok".into())])),
            method: Some("patch".into()),
            body: None,
            deduplication: Some(120),
        })
        .unwrap();
        assert!(gb.https);
        assert_eq!(gb.host, "panel.example.com");
        assert_eq!(gb.port, 443);
        assert_eq!(gb.method, "PATCH");
        assert_eq!(gb.dedup, Duration::from_secs(120));

        // Valid HTTP URL with explicit port
        let gb_http = GlobalBan::compile(GlobalBanConfig {
            url: "http://127.0.0.1:8080/ban?user={email}&ip={ip}&dur={duration}".into(),
            token: None,
            headers: None,
            method: None,
            body: Some(r#"{"u":"{email}","id":"{uuid}","ip":"{ip}","d":{duration}}"#.into()),
            deduplication: None,
        })
        .unwrap();
        assert!(!gb_http.https);
        assert_eq!(gb_http.port, 8080);
        assert_eq!(gb_http.method, "POST");
        assert_eq!(
            gb_http.dedup,
            Duration::from_secs(DEFAULT_GLOBAL_BAN_DEDUP_SECS)
        );

        // Invalid URL schemes
        for bad_url in [
            "ftp://panel.example.com/ban",
            "file:///etc/passwd",
            "@sock:/internal/webhook",
            "https://panel.example.com/ban\r\nX-Injected: 1",
            "https://panel.example.com/ban with space",
            "https://{host}/ban",
        ] {
            assert!(
                GlobalBan::compile(GlobalBanConfig {
                    url: bad_url.into(),
                    token: None,
                    headers: None,
                    method: None,
                    body: None,
                    deduplication: None,
                })
                .is_err(),
                "expected error for url {bad_url:?}"
            );
        }

        // Invalid method
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: None,
                method: Some("DELETE".into()),
                body: None,
                deduplication: None,
            })
            .is_err()
        );

        // CRLF in headers or token
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: Some("tok\r\nEvil: 1".into()),
                headers: None,
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: Some(HashMap::from([("X-Bad".into(), "val\r\nEvil: 1".into())])),
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
        assert!(
            GlobalBan::compile(GlobalBanConfig {
                url: "https://panel.example.com/ban".into(),
                token: None,
                headers: Some(HashMap::from([("X-Bad\nName".into(), "val".into())])),
                method: None,
                body: None,
                deduplication: None,
            })
            .is_err()
        );
    }

    #[test]
    fn global_ban_template_substitution_sanitizes_url_and_json() {
        let gb = GlobalBan::compile(GlobalBanConfig {
            url:
                "https://panel.example.com/api/users/{uuid}/ban?email={email}&ip={ip}&d={duration}"
                    .into(),
            token: None,
            headers: None,
            method: None,
            body: Some(
                r#"{"email":"{email}","uuid":"{uuid}","ip":"{ip}","dur":{duration}}"#.into(),
            ),
            deduplication: None,
        })
        .unwrap();

        let rendered_path = gb.render_path(
            "../admin\r\n@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            1800,
        );
        assert!(!rendered_path.contains('\r'));
        assert!(!rendered_path.contains('\n'));
        assert!(!rendered_path.contains(".."));
        assert!(rendered_path.contains("/api/users/550e8400-e29b-41d4-a716-446655440000/ban?"));
        assert!(rendered_path.contains("ip=198.51.100.7"));
        assert!(rendered_path.contains("d=1800"));

        let rendered_body = gb.render_body(
            "a\"b\nc@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            1800,
        );
        let parsed: serde_json::Value = serde_json::from_str(&rendered_body).unwrap();
        assert_eq!(parsed["email"], "a\"b\nc@example.com");
        assert_eq!(parsed["uuid"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(parsed["ip"], "198.51.100.7");
        assert_eq!(parsed["dur"], 1800);

        // Default body when body template is omitted
        let gb_default = GlobalBan::compile(GlobalBanConfig {
            url: "https://panel.example.com/ban".into(),
            token: None,
            headers: None,
            method: None,
            body: None,
            deduplication: None,
        })
        .unwrap();
        let default_body = gb_default.render_body(
            "alice@example.com",
            "550e8400-e29b-41d4-a716-446655440000",
            "198.51.100.7",
            900,
        );
        let parsed_default: serde_json::Value = serde_json::from_str(&default_body).unwrap();
        assert_eq!(parsed_default["email"], "alice@example.com");
        assert_eq!(
            parsed_default["uuid"],
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(parsed_default["ip"], "198.51.100.7");
        assert_eq!(parsed_default["banScope"], "global");
        assert_eq!(parsed_default["banDurationSec"], 900);
        assert_eq!(parsed_default["reason"], "torrent");
        assert!(parsed_default["ts"].as_u64().is_some());
    }

    #[test]
    fn webhook_compile_accepts_http_https_and_abstract_socket() {
        assert!(
            Webhook::compile(WebhookConfig {
                url: "@remnanode:/internal/webhook?token=abc".into(),
                deduplication: 0,
                headers: None,
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "http://127.0.0.1:8080/hook".into(),
                deduplication: 10,
                headers: Some(HashMap::from([("X-Token".into(), "secret".into())])),
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "https://hooks.example.com/v1/route".into(),
                deduplication: 0,
                headers: None,
            })
            .is_ok()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "ftp://hooks.example.com/v1".into(),
                deduplication: 0,
                headers: None,
            })
            .is_err()
        );
        assert!(
            Webhook::compile(WebhookConfig {
                url: "http://127.0.0.1:8080/hook".into(),
                deduplication: 0,
                headers: Some(HashMap::from([("X-Bad".into(), "val\r\nEvil: 1".into())])),
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn webhook_fire_delivers_http_post_with_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hook = Webhook::compile(WebhookConfig {
            url: format!("http://{addr}/events?src=xrust"),
            deduplication: 0,
            headers: Some(HashMap::from([("X-Hook-Secret".into(), "s3cr3t".into())])),
        })
        .unwrap();
        let flow = Flow {
            inbound: "vless-in",
            email: "bob@example.com",
            id: Uuid::nil(),
            route: 0,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 54321),
            listener: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
        };
        let target = Target {
            host: crate::routing::Host::Name("example.com".into()),
            port: 443,
        };
        hook.fire(
            flow,
            0,
            "vless",
            "tls",
            "tcp",
            &target,
            &target,
            "direct",
            BanScope::Local,
            0,
        );
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("POST /events?src=xrust HTTP/1.1\r\n"));
        assert!(req.contains("X-Hook-Secret: s3cr3t\r\n"));
        assert!(req.contains("\"email\":\"bob@example.com\""));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    }
}
