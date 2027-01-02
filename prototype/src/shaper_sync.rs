//! Distributed demand-based (proportional) speed shaping across nodes via Redis.
//!
//! Uses a lightweight, zero-dependency async RESP2 client over `tokio::net::TcpStream`
//! (and `crate::tls_stream::TlsStream` for `rediss://`) to exchange per-user demand
//! snapshots across nodes and allocate each node a proportional share of the user's
//! configured `base_limit`.

use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::shaper::{SpeedLimit, SpeedRedisConfig, SpeedScope, UserDemand, UserShaper};
use crate::tls_stream::TlsStream;

const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const WARN_RATE_LIMIT: Duration = Duration::from_secs(30);
const MIN_FLOOR_BYTES_PER_SEC: u64 = 16_384;
const PIPELINE_CHUNK_SIZE: usize = 64;
const MAX_RESP_LINE_LEN: usize = 64 * 1024;
const MAX_RESP_BULK_LEN: usize = 1024 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 65_536;
const MAX_RESP_NESTING_DEPTH: usize = 8;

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

#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)]
enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

enum RespHeader<'a> {
    SimpleString(&'a [u8]),
    Error(&'a [u8]),
    Integer(i64),
    BulkString(Option<usize>),
    Array(Option<usize>),
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<()> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            bail!("redis connection closed (EOF)");
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            ensure!(
                buf.len() + take <= MAX_RESP_LINE_LEN,
                "RESP line exceeds limit ({MAX_RESP_LINE_LEN} bytes)"
            );
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            if buf.ends_with(b"\r\n") {
                buf.truncate(buf.len() - 2);
            } else if buf.ends_with(b"\n") {
                buf.truncate(buf.len() - 1);
            }
            return Ok(());
        }
        let len = available.len();
        ensure!(
            buf.len() + len <= MAX_RESP_LINE_LEN,
            "RESP line exceeds limit ({MAX_RESP_LINE_LEN} bytes)"
        );
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn parse_resp_header(line: &[u8]) -> Result<RespHeader<'_>> {
    let (&prefix, rest) = line.split_first().context("empty RESP line")?;
    let rest_str = || std::str::from_utf8(rest).context("non-UTF-8 RESP header");
    match prefix {
        b'+' => Ok(RespHeader::SimpleString(rest)),
        b'-' => Ok(RespHeader::Error(rest)),
        b':' => Ok(RespHeader::Integer(
            rest_str()?.parse::<i64>().context("invalid RESP integer")?,
        )),
        b'$' => {
            let len: isize = rest_str()?.parse().context("invalid RESP bulk length")?;
            if len < 0 {
                ensure!(len == -1, "invalid negative RESP bulk length {len}");
                return Ok(RespHeader::BulkString(None));
            }
            let len = len as usize;
            ensure!(
                len <= MAX_RESP_BULK_LEN,
                "RESP bulk string length {len} exceeds limit ({MAX_RESP_BULK_LEN} bytes)"
            );
            Ok(RespHeader::BulkString(Some(len)))
        }
        b'*' => {
            let count: isize = rest_str()?.parse().context("invalid RESP array length")?;
            if count < 0 {
                ensure!(count == -1, "invalid negative RESP array length {count}");
                return Ok(RespHeader::Array(None));
            }
            let count = count as usize;
            ensure!(
                count <= MAX_RESP_ARRAY_LEN,
                "RESP array length {count} exceeds limit ({MAX_RESP_ARRAY_LEN} items)"
            );
            Ok(RespHeader::Array(Some(count)))
        }
        _ => bail!("unexpected RESP prefix {:?}", prefix as char),
    }
}

async fn read_bulk_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    len: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        len <= MAX_RESP_BULK_LEN,
        "RESP bulk string length {len} exceeds limit ({MAX_RESP_BULK_LEN} bytes)"
    );
    out.clear();
    out.resize(len, 0);
    if len > 0 {
        reader.read_exact(out).await?;
    }
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    ensure!(crlf == *b"\r\n", "invalid RESP bulk string terminator");
    Ok(())
}

async fn discard_exact<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    mut remaining: usize,
) -> Result<()> {
    while remaining > 0 {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            bail!("redis connection closed (EOF)");
        }
        let take = available.len().min(remaining);
        reader.consume(take);
        remaining -= take;
    }
    Ok(())
}

async fn discard_bulk<R: AsyncBufRead + Unpin>(reader: &mut R, len: usize) -> Result<()> {
    ensure!(
        len <= MAX_RESP_BULK_LEN,
        "RESP bulk string length {len} exceeds limit ({MAX_RESP_BULK_LEN} bytes)"
    );
    discard_exact(reader, len).await?;
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    ensure!(crlf == *b"\r\n", "invalid RESP bulk string terminator");
    Ok(())
}

async fn skip_remaining_arrays<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    initial_count: usize,
    base_depth: usize,
) -> Result<()> {
    if initial_count == 0 {
        return Ok(());
    }
    ensure!(
        base_depth < MAX_RESP_NESTING_DEPTH,
        "RESP array nesting exceeds limit ({MAX_RESP_NESTING_DEPTH})"
    );
    let mut stack = [0usize; MAX_RESP_NESTING_DEPTH];
    stack[0] = initial_count;
    let mut depth = 1usize;
    while depth > 0 {
        read_line_bounded(reader, line_buf).await?;
        match parse_resp_header(line_buf)? {
            RespHeader::SimpleString(_)
            | RespHeader::Error(_)
            | RespHeader::Integer(_)
            | RespHeader::BulkString(None)
            | RespHeader::Array(None) => {}
            RespHeader::BulkString(Some(len)) => {
                discard_bulk(reader, len).await?;
            }
            RespHeader::Array(Some(count)) => {
                ensure!(
                    base_depth + depth < MAX_RESP_NESTING_DEPTH,
                    "RESP array nesting exceeds limit ({MAX_RESP_NESTING_DEPTH})"
                );
                if count > 0 {
                    stack[depth] = count;
                    depth += 1;
                    continue;
                }
            }
        }
        while depth > 0 {
            stack[depth - 1] -= 1;
            if stack[depth - 1] > 0 {
                break;
            }
            depth -= 1;
        }
    }
    Ok(())
}

async fn read_value_from<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    bulk_buf: &mut Vec<u8>,
) -> Result<RespValue> {
    let mut stack: Vec<(usize, Vec<RespValue>)> = Vec::new();
    loop {
        read_line_bounded(reader, line_buf).await?;
        let mut value = match parse_resp_header(line_buf)? {
            RespHeader::SimpleString(s) => {
                RespValue::SimpleString(String::from_utf8_lossy(s).into_owned())
            }
            RespHeader::Error(s) => RespValue::Error(String::from_utf8_lossy(s).into_owned()),
            RespHeader::Integer(n) => RespValue::Integer(n),
            RespHeader::BulkString(None) => RespValue::BulkString(None),
            RespHeader::BulkString(Some(len)) => {
                read_bulk_into(reader, len, bulk_buf).await?;
                RespValue::BulkString(Some(bulk_buf.clone()))
            }
            RespHeader::Array(None) => RespValue::Array(None),
            RespHeader::Array(Some(count)) => {
                ensure!(
                    stack.len() < MAX_RESP_NESTING_DEPTH,
                    "RESP array nesting exceeds limit ({MAX_RESP_NESTING_DEPTH})"
                );
                if count == 0 {
                    RespValue::Array(Some(Vec::new()))
                } else {
                    stack.push((count, Vec::with_capacity(count.min(64))));
                    continue;
                }
            }
        };

        loop {
            let Some((remaining, items)) = stack.last_mut() else {
                return Ok(value);
            };
            items.push(value);
            *remaining -= 1;
            if *remaining > 0 {
                break;
            }
            let (_, completed) = stack.pop().unwrap();
            value = RespValue::Array(Some(completed));
        }
    }
}

async fn read_ok_or_error_from<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    cmd_name: &str,
) -> Result<()> {
    read_line_bounded(reader, line_buf).await?;
    match parse_resp_header(line_buf)? {
        RespHeader::Error(msg) => bail!("{cmd_name} error: {}", String::from_utf8_lossy(msg)),
        RespHeader::SimpleString(_)
        | RespHeader::Integer(_)
        | RespHeader::BulkString(None)
        | RespHeader::Array(None) => Ok(()),
        RespHeader::BulkString(Some(len)) => discard_bulk(reader, len).await,
        RespHeader::Array(Some(count)) => skip_remaining_arrays(reader, line_buf, count, 0).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_hgetall_peers_from<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    field_buf: &mut Vec<u8>,
    bulk_buf: &mut Vec<u8>,
    node_id: &[u8],
    now_ms: u64,
    ttl_ms: u64,
    peer_ups: &mut Vec<u64>,
    peer_downs: &mut Vec<u64>,
) -> Result<()> {
    peer_ups.clear();
    peer_downs.clear();
    read_line_bounded(reader, line_buf).await?;
    let count = match parse_resp_header(line_buf)? {
        RespHeader::Error(msg) => bail!("HGETALL error: {}", String::from_utf8_lossy(msg)),
        RespHeader::Array(Some(count)) => count,
        RespHeader::BulkString(Some(len)) => {
            discard_bulk(reader, len).await?;
            return Ok(());
        }
        RespHeader::SimpleString(_)
        | RespHeader::Integer(_)
        | RespHeader::BulkString(None)
        | RespHeader::Array(None) => return Ok(()),
    };

    let pairs = count / 2;
    for _ in 0..pairs {
        read_line_bounded(reader, line_buf).await?;
        let mut field_is_peer = false;
        match parse_resp_header(line_buf)? {
            RespHeader::BulkString(Some(len)) => {
                read_bulk_into(reader, len, field_buf).await?;
                field_is_peer = field_buf.as_slice() != node_id;
            }
            RespHeader::Array(Some(nested)) => {
                skip_remaining_arrays(reader, line_buf, nested, 1).await?;
            }
            RespHeader::SimpleString(_)
            | RespHeader::Error(_)
            | RespHeader::Integer(_)
            | RespHeader::BulkString(None)
            | RespHeader::Array(None) => {}
        }

        read_line_bounded(reader, line_buf).await?;
        match parse_resp_header(line_buf)? {
            RespHeader::BulkString(Some(len)) => {
                if field_is_peer {
                    read_bulk_into(reader, len, bulk_buf).await?;
                    if let Some((p_up, p_down)) = parse_peer_entry(bulk_buf, now_ms, ttl_ms) {
                        peer_ups.push(p_up);
                        peer_downs.push(p_down);
                    }
                } else {
                    discard_bulk(reader, len).await?;
                }
            }
            RespHeader::Array(Some(nested)) => {
                skip_remaining_arrays(reader, line_buf, nested, 1).await?;
            }
            RespHeader::SimpleString(_)
            | RespHeader::Error(_)
            | RespHeader::Integer(_)
            | RespHeader::BulkString(None)
            | RespHeader::Array(None) => {}
        }
    }

    if count % 2 == 1 {
        read_line_bounded(reader, line_buf).await?;
        match parse_resp_header(line_buf)? {
            RespHeader::BulkString(Some(len)) => discard_bulk(reader, len).await?,
            RespHeader::Array(Some(nested)) => {
                skip_remaining_arrays(reader, line_buf, nested, 1).await?;
            }
            RespHeader::SimpleString(_)
            | RespHeader::Error(_)
            | RespHeader::Integer(_)
            | RespHeader::BulkString(None)
            | RespHeader::Array(None) => {}
        }
    }
    Ok(())
}

struct RedisConn<S = RedisTransport> {
    reader: BufReader<S>,
    line_buf: Vec<u8>,
    field_buf: Vec<u8>,
    bulk_buf: Vec<u8>,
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

impl<S: AsyncRead + AsyncWrite + Unpin> RedisConn<S> {
    fn from_stream(stream: S) -> Self {
        Self {
            reader: BufReader::new(stream),
            line_buf: Vec::with_capacity(128),
            field_buf: Vec::with_capacity(64),
            bulk_buf: Vec::with_capacity(128),
        }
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
        timeout(
            REDIS_IO_TIMEOUT,
            read_value_from(&mut self.reader, &mut self.line_buf, &mut self.bulk_buf),
        )
        .await
        .context("redis read timed out")?
    }

    async fn read_ok_or_error_timeout(&mut self, cmd_name: &str) -> Result<()> {
        timeout(
            REDIS_IO_TIMEOUT,
            read_ok_or_error_from(&mut self.reader, &mut self.line_buf, cmd_name),
        )
        .await
        .context("redis read timed out")?
    }

    async fn read_hgetall_peers_timeout(
        &mut self,
        node_id: &[u8],
        now_ms: u64,
        ttl_ms: u64,
        peer_ups: &mut Vec<u64>,
        peer_downs: &mut Vec<u64>,
    ) -> Result<()> {
        timeout(
            REDIS_IO_TIMEOUT,
            read_hgetall_peers_from(
                &mut self.reader,
                &mut self.line_buf,
                &mut self.field_buf,
                &mut self.bulk_buf,
                node_id,
                now_ms,
                ttl_ms,
                peer_ups,
                peer_downs,
            ),
        )
        .await
        .context("redis read timed out")?
    }
}

impl RedisConn<RedisTransport> {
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

        let mut conn = Self::from_stream(transport);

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
}

struct SyncScratch {
    pipeline: Vec<u8>,
    key_buf: String,
    val_buf: String,
    peer_ups: Vec<u64>,
    peer_downs: Vec<u64>,
    updates: Vec<(Arc<str>, SpeedLimit)>,
}

impl SyncScratch {
    fn new(prefix_len: usize) -> Self {
        Self {
            pipeline: Vec::with_capacity(PIPELINE_CHUNK_SIZE * 128),
            key_buf: String::with_capacity(prefix_len + 64),
            val_buf: String::with_capacity(64),
            peer_ups: Vec::with_capacity(16),
            peer_downs: Vec::with_capacity(16),
            updates: Vec::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_demands_chunked<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut RedisConn<S>,
    demands: &[UserDemand],
    prefix: &str,
    node_id: &str,
    ttl_str: &str,
    now_ms: u64,
    ttl_ms: u64,
    scratch: &mut SyncScratch,
) -> Result<()> {
    scratch.updates.clear();
    for chunk in demands.chunks(PIPELINE_CHUNK_SIZE) {
        scratch.pipeline.clear();
        for d in chunk {
            scratch.key_buf.clear();
            scratch.key_buf.push_str(prefix);
            scratch.key_buf.push_str(&d.user_key);

            scratch.val_buf.clear();
            let _ = write!(&mut scratch.val_buf, "{}:{}:{now_ms}", d.up_bps, d.down_bps);

            encode_command(
                &mut scratch.pipeline,
                &[
                    b"HSET",
                    scratch.key_buf.as_bytes(),
                    node_id.as_bytes(),
                    scratch.val_buf.as_bytes(),
                ],
            );
            encode_command(
                &mut scratch.pipeline,
                &[b"EXPIRE", scratch.key_buf.as_bytes(), ttl_str.as_bytes()],
            );
            encode_command(
                &mut scratch.pipeline,
                &[b"HGETALL", scratch.key_buf.as_bytes()],
            );
        }

        conn.write_all_flush(&scratch.pipeline).await?;

        for d in chunk {
            // 1. HSET reply
            conn.read_ok_or_error_timeout("HSET").await?;
            // 2. EXPIRE reply
            conn.read_ok_or_error_timeout("EXPIRE").await?;
            // 3. HGETALL reply
            conn.read_hgetall_peers_timeout(
                node_id.as_bytes(),
                now_ms,
                ttl_ms,
                &mut scratch.peer_ups,
                &mut scratch.peer_downs,
            )
            .await?;

            let eff_up =
                compute_proportional_limit(d.base_limit.uplink_bps, d.up_bps, &scratch.peer_ups);
            let eff_down = compute_proportional_limit(
                d.base_limit.downlink_bps,
                d.down_bps,
                &scratch.peer_downs,
            );
            scratch.updates.push((
                Arc::clone(&d.user_key),
                SpeedLimit {
                    uplink_bps: eff_up,
                    downlink_bps: eff_down,
                    burst_bytes: d.base_limit.burst_bytes,
                },
            ));
        }
    }
    Ok(())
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
    let mut scratch = SyncScratch::new(prefix.len());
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
                let sync_res = sync_demands_chunked(
                    active_conn,
                    &demands,
                    &prefix,
                    &node_id,
                    &ttl_str,
                    now_ms,
                    ttl_ms,
                    &mut scratch,
                )
                .await;

                match sync_res {
                    Ok(()) => {
                        shaper.apply_effective_limits_arc(&scratch.updates);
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
        assert_eq!(demands[0].user_key.as_ref(), "alice@test");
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

    #[tokio::test]
    async fn bounded_resp_parser_handles_nested_and_rejects_oversized_inputs() {
        let mut line_buf = Vec::new();
        let mut bulk_buf = Vec::new();

        // Valid scalar & nested array reply.
        let valid = b"*3\r\n+OK\r\n:42\r\n*2\r\n$3\r\nfoo\r\n$-1\r\n";
        let mut cursor = std::io::Cursor::new(&valid[..]);
        let val = read_value_from(&mut cursor, &mut line_buf, &mut bulk_buf)
            .await
            .unwrap();
        assert_eq!(
            val,
            RespValue::Array(Some(vec![
                RespValue::SimpleString("OK".to_owned()),
                RespValue::Integer(42),
                RespValue::Array(Some(vec![
                    RespValue::BulkString(Some(b"foo".to_vec())),
                    RespValue::BulkString(None),
                ])),
            ]))
        );

        // Oversized bulk string rejected immediately before allocating.
        let oversized_bulk = format!("${}\r\n", MAX_RESP_BULK_LEN + 1);
        let mut cursor = std::io::Cursor::new(oversized_bulk.as_bytes());
        assert!(
            read_value_from(&mut cursor, &mut line_buf, &mut bulk_buf)
                .await
                .is_err()
        );

        // Oversized array rejected immediately before allocating.
        let oversized_arr = format!("*{}\r\n", MAX_RESP_ARRAY_LEN + 1);
        let mut cursor = std::io::Cursor::new(oversized_arr.as_bytes());
        assert!(
            read_value_from(&mut cursor, &mut line_buf, &mut bulk_buf)
                .await
                .is_err()
        );

        // Excessive nesting depth rejected cleanly without recursion.
        let mut deep = Vec::new();
        for _ in 0..=MAX_RESP_NESTING_DEPTH {
            deep.extend_from_slice(b"*1\r\n");
        }
        deep.extend_from_slice(b":1\r\n");
        let mut cursor = std::io::Cursor::new(&deep[..]);
        assert!(
            read_value_from(&mut cursor, &mut line_buf, &mut bulk_buf)
                .await
                .is_err()
        );

        // Overlong line without newline rejected.
        let long_line = vec![b'a'; MAX_RESP_LINE_LEN + 16];
        let mut cursor = std::io::Cursor::new(&long_line[..]);
        assert!(
            read_value_from(&mut cursor, &mut line_buf, &mut bulk_buf)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn sync_demands_chunked_avoids_deadlock_on_small_buffer_and_computes_limits() {
        // 16 KiB duplex buffer fits one chunk of 64 users (~10 KiB reply) cleanly,
        // whereas all 209 users unchunked (~33 KiB reply) would deadlock.
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let now_ms = 1_700_000_000_000u64;
        let ttl_ms = 5_000u64;
        let user_count = PIPELINE_CHUNK_SIZE * 3 + 17;

        let server = tokio::spawn(async move {
            let mut reader = BufReader::new(server_io);
            let mut line_buf = Vec::new();
            let mut bulk_buf = Vec::new();
            let peer_val = format!("5000000:5000000:{now_ms}");
            let stale_val = format!("99999999:99999999:{}", now_ms - ttl_ms - 1);
            let self_val = format!("5000000:5000000:{now_ms}");
            let hgetall_reply = format!(
                "*6\r\n$6\r\nnode-a\r\n${}\r\n{self_val}\r\n$6\r\nnode-b\r\n${}\r\n{peer_val}\r\n$6\r\nnode-c\r\n${}\r\n{stale_val}\r\n",
                self_val.len(),
                peer_val.len(),
                stale_val.len()
            );

            for _ in 0..user_count {
                // HSET, EXPIRE, HGETALL
                let _ = read_value_from(&mut reader, &mut line_buf, &mut bulk_buf)
                    .await
                    .unwrap();
                let _ = read_value_from(&mut reader, &mut line_buf, &mut bulk_buf)
                    .await
                    .unwrap();
                let _ = read_value_from(&mut reader, &mut line_buf, &mut bulk_buf)
                    .await
                    .unwrap();
                reader.get_mut().write_all(b":1\r\n:1\r\n").await.unwrap();
                reader
                    .get_mut()
                    .write_all(hgetall_reply.as_bytes())
                    .await
                    .unwrap();
                reader.get_mut().flush().await.unwrap();
            }
        });

        let base = SpeedLimit {
            uplink_bps: 8_000_000,
            downlink_bps: 8_000_000,
            burst_bytes: 64 * 1024,
        };
        let demands: Vec<UserDemand> = (0..user_count)
            .map(|i| UserDemand {
                user_key: Arc::<str>::from(format!("user-{i}@test")),
                up_bps: 5_000_000,
                down_bps: 5_000_000,
                base_limit: base,
            })
            .collect();

        let mut conn = RedisConn::from_stream(client_io);
        let mut scratch = SyncScratch::new("xrust:speed:".len());
        sync_demands_chunked(
            &mut conn,
            &demands,
            "xrust:speed:",
            "node-a",
            "5",
            now_ms,
            ttl_ms,
            &mut scratch,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(scratch.updates.len(), user_count);
        // node-a (5M) + node-b (5M) = 10M > 8M cap -> 50% share = 4M each; stale node-c ignored.
        for (i, (key, lim)) in scratch.updates.iter().enumerate() {
            assert_eq!(key.as_ref(), format!("user-{i}@test"));
            assert_eq!(lim.uplink_bps, 4_000_000);
            assert_eq!(lim.downlink_bps, 4_000_000);
            assert_eq!(lim.burst_bytes, base.burst_bytes);
        }
    }
}
