//! Distributed demand-based (proportional) speed shaping across nodes via Redis.
//!
//! Uses a lightweight, zero-dependency async RESP2 client over `tokio::net::TcpStream`
//! (and `crate::tls_stream::TlsStream` for `rediss://`) to exchange per-user demand
//! snapshots across nodes and allocate each node a proportional share of the user's
//! configured `base_limit`.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::shaper::{SpeedLimit, SpeedRedisConfig, SpeedScope, UserShaper};
use crate::tls_stream::TlsStream;

const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const WARN_RATE_LIMIT: Duration = Duration::from_secs(30);
const MIN_FLOOR_BYTES_PER_SEC: u64 = 16_384;

/// Parsed `redis://` or `rediss://` connection parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRedisUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

/// Parses `redis://[:password@]host[:port][/db]` or `rediss://[username:password@]host[:port][/db]`.
pub fn parse_redis_url(raw: &str) -> Result<ParsedRedisUrl> {
    let raw = raw.trim();
    ensure!(
        !raw.is_empty() && !raw.contains(['\r', '\n']) && !raw.chars().any(char::is_whitespace),
        "redis URL must not be empty or contain whitespace or control characters"
    );

    let (tls, rest) = if let Some(r) = raw.strip_prefix("rediss://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("redis://") {
        (false, r)
    } else {
        bail!("redis URL must start with redis:// or rediss://");
    };

    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };

    let db = if path.is_empty() {
        0
    } else {
        let db_str = path.split('/').next().unwrap_or("");
        if db_str.is_empty() {
            0
        } else {
            db_str
                .parse::<u32>()
                .with_context(|| format!("invalid redis db index {db_str:?}"))?
        }
    };

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };

    let (username, password) = match userinfo {
        None | Some("") => (None, None),
        Some(info) => match info.split_once(':') {
            Some((u, p)) => {
                let user = (!u.is_empty()).then(|| u.to_owned());
                let pass = (!p.is_empty()).then(|| p.to_owned());
                (user, pass)
            }
            None => (None, Some(info.to_owned())),
        },
    };

    let (host, port) = parse_host_port(hostport)?;
    ensure!(!host.is_empty(), "redis URL is missing host");

    Ok(ParsedRedisUrl {
        tls,
        host,
        port,
        username,
        password,
        db,
    })
}

fn parse_host_port(hostport: &str) -> Result<(String, u16)> {
    ensure!(!hostport.is_empty(), "redis URL is missing host");
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .context("unclosed IPv6 bracket in redis URL")?;
        ensure!(!host.is_empty(), "redis URL has empty IPv6 host");
        if after.is_empty() {
            return Ok((host.to_owned(), 6379));
        }
        let port_str = after
            .strip_prefix(':')
            .context("unexpected characters after IPv6 host in redis URL")?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid redis port {port_str:?}"))?;
        ensure!(port > 0, "redis port must be non-zero");
        return Ok((host.to_owned(), port));
    }

    match hostport.rsplit_once(':') {
        Some((host, port_str)) => {
            ensure!(!host.is_empty(), "redis URL is missing host");
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid redis port {port_str:?}"))?;
            ensure!(port > 0, "redis port must be non-zero");
            Ok((host.to_owned(), port))
        }
        None => Ok((hostport.to_owned(), 6379)),
    }
}

/// Computes this node's proportional share of `base_limit_bps` given its own demand
/// and the demands of all other active peer nodes.
pub fn compute_proportional_limit(
    base_limit_bps: u64,
    my_demand: u64,
    peer_demands: &[u64],
) -> u64 {
    if base_limit_bps == 0 {
        return 0;
    }
    if peer_demands.is_empty() {
        return base_limit_bps;
    }
    let peer_sum: u128 = peer_demands.iter().map(|&d| d as u128).sum();
    let total_demand: u128 = (my_demand as u128).saturating_add(peer_sum);
    if total_demand <= base_limit_bps as u128 {
        return base_limit_bps;
    }

    let node_count = (peer_demands.len() as u64).saturating_add(1);
    let min_floor = (base_limit_bps / node_count.saturating_mul(4))
        .max(MIN_FLOOR_BYTES_PER_SEC)
        .min(base_limit_bps);

    let share = ((base_limit_bps as u128).saturating_mul(my_demand as u128) / total_demand) as u64;
    share.clamp(min_floor, base_limit_bps)
}

enum RedisTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<rustls::client::ClientSide, TcpStream>>),
}

impl AsyncRead for RedisTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RedisTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

struct RedisConn {
    reader: BufReader<RedisTransport>,
}

fn redis_tls_config() -> Result<Arc<ClientConfig>> {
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

fn encode_command(buf: &mut Vec<u8>, args: &[&[u8]]) {
    use std::io::Write;
    let _ = write!(buf, "*{}\r\n", args.len());
    for arg in args {
        let _ = write!(buf, "${}\r\n", arg.len());
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
}

impl RedisConn {
    async fn connect(parsed: &ParsedRedisUrl) -> Result<Self> {
        let tcp = timeout(
            REDIS_IO_TIMEOUT,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .context("redis TCP connect timed out")?
        .context("redis TCP connect failed")?;
        let _ = tcp.set_nodelay(true);

        let transport = if parsed.tls {
            let tls_cfg = redis_tls_config()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name for redis host"))?;
            let tls = timeout(
                REDIS_IO_TIMEOUT,
                TlsStream::connect(tcp, tls_cfg, server_name),
            )
            .await
            .context("redis TLS handshake timed out")?
            .context("redis TLS handshake failed")?;
            RedisTransport::Tls(Box::new(tls))
        } else {
            RedisTransport::Plain(tcp)
        };

        let mut conn = Self {
            reader: BufReader::new(transport),
        };

        if let Some(password) = parsed.password.as_deref() {
            let mut cmd = Vec::with_capacity(64);
            match parsed.username.as_deref() {
                Some(user) => {
                    encode_command(&mut cmd, &[b"AUTH", user.as_bytes(), password.as_bytes()])
                }
                None => encode_command(&mut cmd, &[b"AUTH", password.as_bytes()]),
            }
            conn.write_all_flush(&cmd).await?;
            match conn.read_value_timeout().await? {
                RespValue::SimpleString(_) => {}
                RespValue::Error(_) => bail!("redis AUTH rejected"),
                other => bail!("unexpected redis AUTH reply: {other:?}"),
            }
        }

        if parsed.db != 0 {
            let db_str = parsed.db.to_string();
            let mut cmd = Vec::with_capacity(32);
            encode_command(&mut cmd, &[b"SELECT", db_str.as_bytes()]);
            conn.write_all_flush(&cmd).await?;
            match conn.read_value_timeout().await? {
                RespValue::SimpleString(_) => {}
                RespValue::Error(msg) => bail!("redis SELECT failed: {msg}"),
                other => bail!("unexpected redis SELECT reply: {other:?}"),
            }
        }

        Ok(conn)
    }

    async fn write_all_flush(&mut self, data: &[u8]) -> Result<()> {
        timeout(REDIS_IO_TIMEOUT, async {
            self.reader.get_mut().write_all(data).await?;
            self.reader.get_mut().flush().await?;
            Ok::<(), io::Error>(())
        })
        .await
        .context("redis write timed out")?
        .context("redis write failed")
    }

    async fn read_value_timeout(&mut self) -> Result<RespValue> {
        timeout(REDIS_IO_TIMEOUT, self.read_value())
            .await
            .context("redis read timed out")?
    }

    fn read_value<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<RespValue>> + Send + 'a>> {
        Box::pin(async move {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await?;
            ensure!(n > 0, "redis connection closed (EOF)");
            let trimmed = line
                .strip_suffix("\r\n")
                .or_else(|| line.strip_suffix('\n'))
                .unwrap_or(&line);
            let mut chars = trimmed.chars();
            let prefix = chars.next().context("empty RESP line")?;
            let rest = chars.as_str();
            match prefix {
                '+' => Ok(RespValue::SimpleString(rest.to_owned())),
                '-' => Ok(RespValue::Error(rest.to_owned())),
                ':' => Ok(RespValue::Integer(
                    rest.parse::<i64>().context("invalid RESP integer")?,
                )),
                '$' => {
                    let len: isize = rest.parse().context("invalid RESP bulk length")?;
                    if len < 0 {
                        return Ok(RespValue::BulkString(None));
                    }
                    let len = len as usize;
                    let mut buf = vec![0u8; len + 2];
                    self.reader.read_exact(&mut buf).await?;
                    buf.truncate(len);
                    Ok(RespValue::BulkString(Some(buf)))
                }
                '*' => {
                    let count: isize = rest.parse().context("invalid RESP array length")?;
                    if count < 0 {
                        return Ok(RespValue::Array(None));
                    }
                    let count = count as usize;
                    let mut items = Vec::with_capacity(count);
                    for _ in 0..count {
                        items.push(self.read_value().await?);
                    }
                    Ok(RespValue::Array(Some(items)))
                }
                _ => bail!("unexpected RESP prefix {prefix:?}"),
            }
        })
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn parse_peer_entry(raw: &[u8], now_ms: u64, ttl_ms: u64) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut parts = text.split(':');
    let up: u64 = parts.next()?.parse().ok()?;
    let down: u64 = parts.next()?.parse().ok()?;
    let ts_ms: u64 = parts.next()?.parse().ok()?;
    if now_ms.saturating_sub(ts_ms) > ttl_ms {
        return None;
    }
    Some((up, down))
}

/// Runs the background distributed speed shaper sync loop.
///
/// Reacts dynamically to policy reloads (`SpeedScope::Local` <-> `SpeedScope::Global`)
/// and exits cleanly when `shutdown` is signalled.
pub async fn run_sync_loop(
    shaper: Arc<UserShaper>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut config_rx = shaper.subscribe_sync_config();
    loop {
        if *shutdown.borrow() {
            shaper.reset_effective_limits();
            return Ok(());
        }
        let (scope, redis_cfg) = config_rx.borrow_and_update().clone();
        if scope != SpeedScope::Global {
            shaper.reset_effective_limits();
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                res = config_rx.changed() => {
                    if res.is_err() {
                        return Ok(());
                    }
                }
            }
            continue;
        }

        let Some(cfg) = redis_cfg else {
            shaper.reset_effective_limits();
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                res = config_rx.changed() => {
                    if res.is_err() {
                        return Ok(());
                    }
                }
            }
            continue;
        };

        let parsed = match parse_redis_url(&cfg.url) {
            Ok(p) => p,
            Err(err) => {
                crate::log::warn(
                    "app/shaper",
                    &format!("invalid speedRedis URL; falling back to local shaping: {err}"),
                );
                shaper.reset_effective_limits();
                tokio::select! {
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                    }
                    res = config_rx.changed() => {
                        if res.is_err() {
                            return Ok(());
                        }
                    }
                }
                continue;
            }
        };

        run_global_session(&shaper, &cfg, &parsed, &mut config_rx, &mut shutdown).await;
    }
}

async fn run_global_session(
    shaper: &UserShaper,
    cfg: &SpeedRedisConfig,
    parsed: &ParsedRedisUrl,
    config_rx: &mut watch::Receiver<(SpeedScope, Option<SpeedRedisConfig>)>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let interval_ms = cfg.effective_sync_interval_ms();
    let ttl_sec = cfg.effective_ttl_sec();
    let ttl_ms = ttl_sec.saturating_mul(1000);
    let prefix = cfg.effective_key_prefix().to_owned();
    let node_id = cfg.effective_node_id();
    let ttl_str = ttl_sec.to_string();

    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut conn: Option<RedisConn> = None;
    let mut last_tick = Instant::now();
    let mut last_warn: Option<Instant> = None;

    loop {
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    shaper.reset_effective_limits();
                    return;
                }
            }
            res = config_rx.changed() => {
                if res.is_err() {
                    shaper.reset_effective_limits();
                    return;
                }
                return;
            }
            _ = ticker.tick() => {
                let elapsed = last_tick.elapsed().as_secs_f64();
                last_tick = Instant::now();

                let demands = shaper.snapshot_active_demands(elapsed);
                if demands.is_empty() {
                    continue;
                }

                if conn.is_none() {
                    match RedisConn::connect(parsed).await {
                        Ok(c) => conn = Some(c),
                        Err(err) => {
                            shaper.reset_effective_limits();
                            maybe_warn(&mut last_warn, &format!("speedRedis connect failed ({}:{}): {err}", parsed.host, parsed.port));
                            continue;
                        }
                    }
                }

                let active_conn = conn.as_mut().unwrap();
                let now_ms = now_unix_ms();
                let mut pipeline = Vec::with_capacity(demands.len() * 128);
                for d in &demands {
                    let key = format!("{prefix}{}", d.user_key);
                    let val = format!("{}:{}:{now_ms}", d.up_bps, d.down_bps);
                    encode_command(&mut pipeline, &[b"HSET", key.as_bytes(), node_id.as_bytes(), val.as_bytes()]);
                    encode_command(&mut pipeline, &[b"EXPIRE", key.as_bytes(), ttl_str.as_bytes()]);
                    encode_command(&mut pipeline, &[b"HGETALL", key.as_bytes()]);
                }

                let sync_res: Result<Vec<(String, SpeedLimit)>> = async {
                    active_conn.write_all_flush(&pipeline).await?;
                    let mut updates = Vec::with_capacity(demands.len());
                    for d in &demands {
                        // 1. HSET reply
                        if let RespValue::Error(e) = active_conn.read_value_timeout().await? {
                            bail!("HSET error: {e}");
                        }
                        // 2. EXPIRE reply
                        if let RespValue::Error(e) = active_conn.read_value_timeout().await? {
                            bail!("EXPIRE error: {e}");
                        }
                        // 3. HGETALL reply
                        let mut peer_ups = Vec::new();
                        let mut peer_downs = Vec::new();
                        match active_conn.read_value_timeout().await? {
                            RespValue::Array(Some(items)) => {
                                let mut iter = items.into_iter();
                                while let (Some(field), Some(value)) = (iter.next(), iter.next()) {
                                    if let (
                                        RespValue::BulkString(Some(f_bytes)),
                                        RespValue::BulkString(Some(v_bytes)),
                                    ) = (field, value)
                                    {
                                        if f_bytes.as_slice() == node_id.as_bytes() {
                                            continue;
                                        }
                                        if let Some((p_up, p_down)) =
                                            parse_peer_entry(&v_bytes, now_ms, ttl_ms)
                                        {
                                            peer_ups.push(p_up);
                                            peer_downs.push(p_down);
                                        }
                                    }
                                }
                            }
                            RespValue::Error(e) => bail!("HGETALL error: {e}"),
                            _ => {}
                        }

                        let eff_up = compute_proportional_limit(
                            d.base_limit.uplink_bps,
                            d.up_bps,
                            &peer_ups,
                        );
                        let eff_down = compute_proportional_limit(
                            d.base_limit.downlink_bps,
                            d.down_bps,
                            &peer_downs,
                        );
                        updates.push((
                            d.user_key.clone(),
                            SpeedLimit {
                                uplink_bps: eff_up,
                                downlink_bps: eff_down,
                                burst_bytes: d.base_limit.burst_bytes,
                            },
                        ));
                    }
                    Ok(updates)
                }
                .await;

                match sync_res {
                    Ok(updates) => {
                        shaper.apply_effective_limits(&updates);
                    }
                    Err(err) => {
                        conn = None;
                        shaper.reset_effective_limits();
                        maybe_warn(&mut last_warn, &format!("speedRedis sync failed ({}:{}): {err}", parsed.host, parsed.port));
                    }
                }
            }
        }
    }
}

fn maybe_warn(last_warn: &mut Option<Instant>, msg: &str) {
    let now = Instant::now();
    if last_warn.is_none_or(|prev| now.duration_since(prev) >= WARN_RATE_LIMIT) {
        *last_warn = Some(now);
        crate::log::warn("app/shaper", msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shaper::{SpeedLimit, SpeedScope, UserShaper};
    use crate::state::LevelPolicy;
    use std::collections::HashMap;

    #[test]
    fn speed_scope_deserialization() {
        #[derive(serde::Deserialize)]
        struct Wrapper {
            #[serde(default, rename = "speedScope")]
            speed_scope: SpeedScope,
        }

        let default_w: Wrapper = serde_json::from_str("{}").unwrap();
        assert_eq!(default_w.speed_scope, SpeedScope::Local);

        let local_w: Wrapper = serde_json::from_str(r#"{"speedScope":"local"}"#).unwrap();
        assert_eq!(local_w.speed_scope, SpeedScope::Local);

        let global_w: Wrapper = serde_json::from_str(r#"{"speedScope":"global"}"#).unwrap();
        assert_eq!(global_w.speed_scope, SpeedScope::Global);

        assert!(serde_json::from_str::<Wrapper>(r#"{"speedScope":"cluster"}"#).is_err());
    }

    #[test]
    fn parse_redis_url_variants() {
        let p = parse_redis_url("redis://127.0.0.1").unwrap();
        assert!(!p.tls);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 6379);
        assert_eq!(p.username, None);
        assert_eq!(p.password, None);
        assert_eq!(p.db, 0);

        let p = parse_redis_url("rediss://user:s3cr@t@redis.example.com:6380/2").unwrap();
        assert!(p.tls);
        assert_eq!(p.host, "redis.example.com");
        assert_eq!(p.port, 6380);
        assert_eq!(p.username.as_deref(), Some("user"));
        assert_eq!(p.password.as_deref(), Some("s3cr@t"));
        assert_eq!(p.db, 2);

        let p = parse_redis_url("redis://:onlypass@[::1]:6381/1").unwrap();
        assert!(!p.tls);
        assert_eq!(p.host, "::1");
        assert_eq!(p.port, 6381);
        assert_eq!(p.username, None);
        assert_eq!(p.password.as_deref(), Some("onlypass"));
        assert_eq!(p.db, 1);

        assert!(parse_redis_url("redis://").is_err());
        assert!(parse_redis_url("redis://:pass@").is_err());
        assert!(parse_redis_url("http://127.0.0.1:6379").is_err());
    }

    #[test]
    fn compute_proportional_limit_scenarios() {
        let cap_100m = 12_500_000u64; // 100 Mbps in bytes/sec

        // Unlimited stays unlimited.
        assert_eq!(compute_proportional_limit(0, 1_000_000, &[5_000_000]), 0);

        // Single node gets 100%.
        assert_eq!(
            compute_proportional_limit(cap_100m, 10_000_000, &[]),
            cap_100m
        );

        // No contention (sum <= cap) gets 100%.
        assert_eq!(
            compute_proportional_limit(cap_100m, 3_000_000, &[4_000_000]),
            cap_100m
        );

        // 3 equal nodes get ~33.3% each.
        let share3 = compute_proportional_limit(cap_100m, 10_000_000, &[10_000_000, 10_000_000]);
        assert!(
            (4_100_000..=4_200_000).contains(&share3),
            "expected ~33.3% of 12.5MB/s, got {share3}"
        );

        // 1 light node (3 Mbps = 375 KB/s) + 1 heavy node (100 Mbps = 12.5 MB/s) under 100 Mbps cap.
        let light_demand = 375_000u64;
        let heavy_demand = 12_500_000u64;
        let light_share = compute_proportional_limit(cap_100m, light_demand, &[heavy_demand]);
        let heavy_share = compute_proportional_limit(cap_100m, heavy_demand, &[light_demand]);
        // min_floor for 2 nodes = 12_500_000 / 8 = 1_562_500 (12.5 Mbps)
        assert!(
            (375_000..=1_600_000).contains(&light_share),
            "light node share out of expected range: {light_share}"
        );
        assert!(
            (11_000_000..=12_200_000).contains(&heavy_share),
            "heavy node share out of expected range: {heavy_share}"
        );

        // Quiet node (0 demand) still gets min_floor to prevent starvation.
        let quiet_share = compute_proportional_limit(cap_100m, 0, &[heavy_demand, heavy_demand]);
        let expected_floor = cap_100m / (3 * 4);
        assert_eq!(quiet_share, expected_floor);
        assert!(quiet_share >= MIN_FLOOR_BYTES_PER_SEC);
    }

    #[test]
    fn apply_and_reset_effective_limits_preserve_base_limit() {
        let shaper = UserShaper::default();
        let base = SpeedLimit {
            uplink_bps: 10_000_000,
            downlink_bps: 20_000_000,
            burst_bytes: 256 * 1024,
        };
        let default_lp = LevelPolicy {
            speed_limit: base,
            ..Default::default()
        };
        shaper.apply_policy(&default_lp, &HashMap::new());
        let bucket = shaper.bucket_for("alice@test").unwrap();
        assert_eq!(bucket.base_limit(), base);
        assert_eq!(bucket.uplink.rate_bps(), 10_000_000);
        assert_eq!(bucket.downlink.rate_bps(), 20_000_000);

        // Verify demand tracking via reserve_up / reserve_down and snapshot_active_demands.
        let _ = bucket.reserve_up(100_000);
        let _ = bucket.reserve_down(200_000);
        let demands = shaper.snapshot_active_demands(1.0);
        assert_eq!(demands.len(), 1);
        assert_eq!(demands[0].user_key, "alice@test");
        assert_eq!(demands[0].up_bps, 100_000);
        assert_eq!(demands[0].down_bps, 200_000);
        assert_eq!(demands[0].base_limit, base);

        // Apply reduced effective limits (simulating Redis proportional quota).
        let reduced = SpeedLimit {
            uplink_bps: 4_000_000,
            downlink_bps: 8_000_000,
            burst_bytes: base.burst_bytes,
        };
        shaper.apply_effective_limits(&[("alice@test".to_owned(), reduced)]);
        assert_eq!(bucket.base_limit(), base);
        assert_eq!(bucket.uplink.rate_bps(), 4_000_000);
        assert_eq!(bucket.downlink.rate_bps(), 8_000_000);

        // A second connection must not regrant the full quota before the next tick.
        shaper.configure_user("alice@test", 0, None);
        assert_eq!(bucket.downlink.rate_bps(), reduced.downlink_bps);
        // A saturated direction reports demand, not merely its current share.
        let _ = bucket.reserve_down(8_000_000);
        let _ = bucket.reserve_up(100_000);
        let demands = shaper.snapshot_active_demands(1.0);
        assert_eq!(demands[0].down_bps, base.downlink_bps);
        assert_eq!(demands[0].up_bps, 100_000);

        // Reset restores base_limit.
        shaper.reset_effective_limits();
        assert_eq!(bucket.base_limit(), base);
        assert_eq!(bucket.uplink.rate_bps(), 10_000_000);
        assert_eq!(bucket.downlink.rate_bps(), 20_000_000);
    }
}
