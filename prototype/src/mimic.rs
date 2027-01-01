//! REALITY's imitation of its target, following XTLS/REALITY `tls.go` and
//! `record_detect.go` (without commit 8cdf7bf, which rejects older clients).
//!
//! For every authenticated client the server asks the target to answer the same
//! ClientHello, then replies with the target's ServerHello and record sizes.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::server::RealityRecordShape;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Upstream's buffer for one target flight.
const MAX_FLIGHT: usize = 17 * 1024;

/// What the target answered to one ClientHello.
#[derive(Debug)]
pub struct Flight {
    /// The ServerHello handshake message, without its record header.
    pub server_hello: Vec<u8>,
    pub shape: RealityRecordShape,
}

enum Parsed {
    Incomplete,
    /// The target did something REALITY cannot imitate.
    Unusable,
    Flight(Flight),
}

/// Reads the target's flight, keeping every byte in `raw` so that an unusable
/// answer can still be passed on to the client untouched.
pub async fn read_flight(
    target: &mut (impl AsyncRead + Unpin + ?Sized),
    raw: &mut Vec<u8>,
) -> std::io::Result<Option<Flight>> {
    // Straight into `raw`, not through a stack buffer that every handshake's
    // future would have to make room for.
    while raw.len() <= MAX_FLIGHT {
        raw.reserve(4096);
        let size = target.read_buf(raw).await?;
        if size == 0 {
            return Ok(None);
        }
        match parse_flight(raw) {
            Parsed::Incomplete => {}
            Parsed::Unusable => return Ok(None),
            Parsed::Flight(flight) => return Ok(Some(flight)),
        }
    }
    Ok(None)
}

/// The next complete record as (type, whole length), if its header is acceptable.
fn record(bytes: &[u8]) -> Result<Option<(u8, usize)>, ()> {
    if bytes.len() < 5 {
        return Ok(None);
    }
    let length = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    // RFC 8446 §5.1 permits legacy_record_version 0x0303 or 0x0301.
    if !matches!(bytes[1..3], [3, 3] | [3, 1]) || length > MAX_FLIGHT {
        return Err(());
    }
    Ok((bytes.len() >= length).then_some((bytes[0], length)))
}

fn parse_flight(raw: &[u8]) -> Parsed {
    let mut offset = 0;
    // Record 0: ServerHello (handshake record, type 22).
    let (kind, length) = match record(&raw[offset..]) {
        Ok(Some(found)) => found,
        Ok(None) => return Parsed::Incomplete,
        Err(()) => return Parsed::Unusable,
    };
    if kind != 22 {
        return Parsed::Unusable;
    }
    let Some(server_hello) = usable_server_hello(&raw[offset + 5..offset + length]) else {
        return Parsed::Unusable;
    };
    offset += length;

    // Optional middlebox-compatibility ChangeCipherSpec (type 20, length 6).
    let mut encrypted = [0; 4];
    let mut enc_index = 0;
    match record(&raw[offset..]) {
        Ok(Some((20, 6))) => {
            offset += 6;
        }
        Ok(Some((23, len))) => {
            encrypted[0] = len;
            enc_index = 1;
            offset += len;
        }
        Ok(Some(_)) | Err(()) => return Parsed::Unusable,
        Ok(None) => return Parsed::Incomplete,
    }

    // Remaining encrypted handshake records: four small ones or one large (> 512).
    if !(enc_index == 1 && encrypted[0] > 512) {
        while enc_index < 4 {
            let (kind, length) = match record(&raw[offset..]) {
                Ok(Some(found)) => found,
                Ok(None) => return Parsed::Incomplete,
                Err(()) => return Parsed::Unusable,
            };
            if kind != 23 {
                return Parsed::Unusable;
            }
            encrypted[enc_index] = length;
            offset += length;
            if enc_index == 0 && length > 512 {
                break;
            }
            enc_index += 1;
        }
    }

    // A ticket the target has already sent behind its Finished.
    let ticket = match record(&raw[offset..]) {
        Ok(Some((23, length))) => length,
        _ => 0,
    };
    Parsed::Flight(Flight {
        server_hello: server_hello.to_vec(),
        shape: RealityRecordShape { encrypted, ticket },
    })
}

/// The handshake message, if it is a TLS 1.3 ServerHello this server can copy.
fn usable_server_hello(payload: &[u8]) -> Option<&[u8]> {
    let length = usize::from(*payload.get(1)?) << 16
        | usize::from(*payload.get(2)?) << 8
        | usize::from(*payload.get(3)?);
    let message = payload.get(..4 + length)?;
    if message[0] != 2 || message.get(4..6)? != [3, 3] {
        return None;
    }
    let session = usize::from(*message.get(38)?);
    let mut rest = message.get(39 + session..)?;
    let suite = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
    if !(0x1301..=0x1303).contains(&suite) || *rest.get(2)? != 0 {
        return None;
    }
    rest = rest.get(5..)?;
    let (mut tls13, mut key_share) = (false, false);
    while !rest.is_empty() {
        let kind = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
        let size = usize::from(u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]));
        let body = rest.get(4..4 + size)?;
        match kind {
            0x002b => tls13 = body == [3, 4],
            0x0033 => {
                // X25519, or X25519MLKEM768 (1088-byte ciphertext and 32-byte key).
                key_share = matches!(
                    (body.get(..4)?, body.len()),
                    ([0x00, 0x1d, 0x00, 0x20], 36) | ([0x11, 0xec, 0x04, 0x60], 1124)
                );
            }
            _ => {}
        }
        rest = &rest[4 + size..];
    }
    (tls13 && key_share).then_some(message)
}

/// Which ALPN offer a probe or client falls under: none, other, or `h2`.
pub fn alpn_class(first_alpn: Option<&[u8]>) -> u8 {
    match first_alpn {
        None => 0,
        Some(b"h2") => 2,
        Some(_) => 1,
    }
}

/// Sizes of the records a target sends once the handshake is complete, learned
/// once per (server name, ALPN class). Failed probes are retried after a cooldown
/// instead of being cached permanently.
#[derive(Default)]
pub struct PostHandshake {
    cells: std::sync::RwLock<PostHandshakeCells>,
}

#[derive(Default)]
struct PostHandshakeCells {
    map: HashMap<String, ClassSlots>,
    count: usize,
}

#[derive(Default)]
struct ClassSlots {
    /// Inline buckets for the three ALPN classes returned by [`alpn_class`] (`0`, `1`, `2`).
    inline: [Option<Arc<PostHandshakeSlot>>; 3],
    /// Fallback for any caller-supplied `class >= 3`.
    extra: Vec<(u8, Arc<PostHandshakeSlot>)>,
}

impl ClassSlots {
    fn get(&self, class: u8) -> Option<&Arc<PostHandshakeSlot>> {
        if let Some(slot) = self.inline.get(usize::from(class)) {
            slot.as_ref()
        } else {
            self.extra.iter().find(|(c, _)| *c == class).map(|(_, s)| s)
        }
    }

    fn get_or_insert_default(&mut self, class: u8) -> (Arc<PostHandshakeSlot>, bool) {
        if let Some(entry) = self.inline.get_mut(usize::from(class)) {
            if let Some(slot) = entry {
                (Arc::clone(slot), false)
            } else {
                let slot = Arc::new(PostHandshakeSlot::default());
                *entry = Some(Arc::clone(&slot));
                (slot, true)
            }
        } else if let Some((_, slot)) = self.extra.iter().find(|(c, _)| *c == class) {
            (Arc::clone(slot), false)
        } else {
            let slot = Arc::new(PostHandshakeSlot::default());
            self.extra.push((class, Arc::clone(&slot)));
            (slot, true)
        }
    }
}

#[derive(Default)]
struct PostHandshakeSlot {
    ready: OnceLock<Arc<[usize]>>,
    state: tokio::sync::Mutex<ProbeState>,
}

#[derive(Default)]
enum ProbeState {
    #[default]
    Unprobed,
    Ready(Arc<[usize]>),
    Failed {
        retry_at: Instant,
    },
}

const MAX_POST_HANDSHAKE_ENTRIES: usize = 1024;
const PROBE_FAILURE_RETRY: Duration = Duration::from_secs(60);

fn empty_lengths() -> Arc<[usize]> {
    static EMPTY: OnceLock<Arc<[usize]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::<[usize]>::from(&[][..])))
}

/// Runs `f` with an ASCII-lowercased view of `name`, using a 256-byte stack
/// buffer (zero heap allocation) for all standard DNS names.
fn with_ascii_lowercase<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(name);
    }
    if name.len() <= 256 {
        let mut buf = [0u8; 256];
        for (dst, &b) in buf[..name.len()].iter_mut().zip(name.as_bytes()) {
            *dst = b.to_ascii_lowercase();
        }
        let lower =
            std::str::from_utf8(&buf[..name.len()]).expect("ASCII lowercasing preserves UTF-8");
        f(lower)
    } else {
        let owned = name.to_ascii_lowercase();
        f(&owned)
    }
}

impl PostHandshake {
    /// Waits for the probe of this key, starting it if nobody has yet.
    ///
    /// `probe` returns `Some(lengths)` on a completed probe (cached permanently)
    /// or `None` on a transient error/timeout (retried after `PROBE_FAILURE_RETRY`).
    pub async fn lengths<F>(&self, name: &str, class: u8, probe: impl FnOnce() -> F) -> Arc<[usize]>
    where
        F: Future<Output = Option<Vec<usize>>>,
    {
        if let Some(cached) = self.cached(name, class) {
            return cached;
        }
        let slot = self.slot(name, class);
        if let Some(ready) = slot.ready.get() {
            return Arc::clone(ready);
        }
        let mut guard = slot.state.lock().await;
        match &*guard {
            ProbeState::Ready(lengths) => return Arc::clone(lengths),
            ProbeState::Failed { retry_at } if Instant::now() < *retry_at => {
                return empty_lengths();
            }
            ProbeState::Unprobed | ProbeState::Failed { .. } => {}
        }
        match Box::pin(probe()).await {
            Some(lengths) => {
                let shared: Arc<[usize]> = Arc::from(lengths);
                let _ = slot.ready.set(Arc::clone(&shared));
                *guard = ProbeState::Ready(Arc::clone(&shared));
                shared
            }
            None => {
                *guard = ProbeState::Failed {
                    retry_at: Instant::now() + PROBE_FAILURE_RETRY,
                };
                empty_lengths()
            }
        }
    }

    fn cached(&self, name: &str, class: u8) -> Option<Arc<[usize]>> {
        with_ascii_lowercase(name, |lower| {
            let cells = self.cells.read().unwrap_or_else(|e| e.into_inner());
            let slot = cells.map.get(lower)?.get(class)?;
            slot.ready.get().map(Arc::clone)
        })
    }

    fn slot(&self, name: &str, class: u8) -> Arc<PostHandshakeSlot> {
        with_ascii_lowercase(name, |lower| {
            {
                let cells = self.cells.read().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = cells.map.get(lower).and_then(|b| b.get(class)) {
                    return Arc::clone(slot);
                }
            }
            let mut cells = self.cells.write().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = cells.map.get(lower).and_then(|b| b.get(class)) {
                return Arc::clone(slot);
            }
            if cells.count >= MAX_POST_HANDSHAKE_ENTRIES {
                cells.map.clear();
                cells.count = 0;
            }
            let (slot, inserted) = if let Some(buckets) = cells.map.get_mut(lower) {
                buckets.get_or_insert_default(class)
            } else {
                let mut buckets = ClassSlots::default();
                let res = buckets.get_or_insert_default(class);
                cells.map.insert(lower.to_owned(), buckets);
                res
            };
            if inserted {
                cells.count += 1;
            }
            slot
        })
    }
}

/// Upstream bounds a probe at ten seconds and reads for five after its Finished.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub const PROBE_QUIET: Duration = Duration::from_secs(5);

/// Collects application-data record lengths until the target goes quiet.
pub async fn read_record_lengths(target: &mut (impl AsyncRead + Unpin + ?Sized)) -> Vec<usize> {
    const MAX_POST_DATA: usize = 4 * MAX_FLIGHT;
    let mut data = Vec::new();
    let deadline = tokio::time::Instant::now() + PROBE_QUIET;
    // Read straight into `data` so the future does not hold a 4 KiB stack
    // buffer across `.await`.
    while data.len() < MAX_POST_DATA {
        data.reserve((MAX_POST_DATA - data.len()).min(4096));
        match tokio::time::timeout_at(deadline, target.read_buf(&mut data)).await {
            Ok(Ok(size)) if size != 0 => {}
            _ => break,
        }
    }
    let mut lengths = Vec::new();
    let mut rest = data.as_slice();
    while let Ok(Some((23, length))) = record(rest) {
        lengths.push(length);
        rest = &rest[length..];
    }
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut record = vec![kind, 3, 3];
        record.extend((body.len() as u16).to_be_bytes());
        record.extend(body);
        record
    }

    fn server_hello(suite: u16, group: u16, share: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(32);
        body.extend([9; 32]);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut extensions = vec![0, 0x2b, 0, 2, 3, 4, 0, 0x33];
        extensions.extend((share as u16 + 4).to_be_bytes());
        extensions.extend(group.to_be_bytes());
        extensions.extend((share as u16).to_be_bytes());
        extensions.resize(extensions.len() + share, 1);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![2, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message
    }

    fn flight(hello: &[u8], encrypted: &[usize]) -> Vec<u8> {
        let mut wire = wrap(22, hello);
        wire.extend(wrap(20, &[1]));
        for length in encrypted {
            wire.extend(wrap(23, &vec![0; length - 5]));
        }
        wire
    }

    async fn parse(wire: &[u8]) -> (Option<Flight>, Vec<u8>) {
        let mut raw = Vec::new();
        let mut input = wire;
        (read_flight(&mut input, &mut raw).await.unwrap(), raw)
    }

    #[tokio::test]
    async fn records_the_shape_of_separate_messages_and_a_trailing_ticket() {
        let hello = server_hello(0x1302, 0x11ec, 1120);
        let wire = flight(&hello, &[37, 822, 286, 74, 250]);
        let found = parse(&wire).await.0.unwrap();
        assert_eq!(found.server_hello, hello);
        assert_eq!(found.shape.encrypted, [37, 822, 286, 74]);
        assert_eq!(found.shape.ticket, 250);
    }

    #[tokio::test]
    async fn one_large_record_is_the_whole_flight() {
        let wire = flight(&server_hello(0x1301, 0x001d, 32), &[3000]);
        let shape = parse(&wire).await.0.unwrap().shape;
        assert_eq!(shape.encrypted, [3000, 0, 0, 0]);
        assert_eq!(shape.ticket, 0);
    }

    #[tokio::test]
    async fn unusable_targets_keep_their_bytes_for_the_client() {
        let good = server_hello(0x1301, 0x001d, 32);
        let mut tls12 = good.clone();
        let at = tls12.len() - 4 - 32 - 4 - 6;
        tls12[at + 4..at + 6].copy_from_slice(&[3, 3]);
        for wire in [
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            wrap(21, &[2, 40]),
            flight(&server_hello(0x1301, 0x0017, 65), &[3000]),
            flight(&server_hello(0xc02f, 0x001d, 32), &[3000]),
            flight(&tls12, &[3000]),
            flight(&good, &[37, 822]),
        ] {
            let (found, raw) = parse(&wire).await;
            assert!(found.is_none(), "{wire:?}");
            assert!(wire.starts_with(&raw) && !raw.is_empty());
        }
    }

    #[tokio::test]
    async fn counts_post_handshake_records() {
        let mut wire = wrap(23, &[0; 250]);
        wire.extend(wrap(23, &[0; 250]));
        wire.extend([23, 3, 3, 0]);
        assert_eq!(read_record_lengths(&mut wire.as_slice()).await, [255, 255]);
    }

    #[tokio::test]
    async fn a_probe_runs_once_per_key() {
        let cache = PostHandshake::default();
        assert_eq!(
            &*cache.lengths("a.test", 2, || async { Some(vec![1]) }).await,
            &[1][..]
        );
        assert_eq!(
            &*cache.lengths("A.test", 2, || async { Some(vec![2]) }).await,
            &[1][..]
        );
        assert_eq!(
            &*cache.lengths("a.test", 0, || async { Some(vec![3]) }).await,
            &[3][..]
        );
        // A cached key does not even build its probe.
        let built = std::cell::Cell::new(false);
        let probe = || {
            built.set(true);
            async { Some(vec![4]) }
        };
        assert_eq!(&*cache.lengths("a.test", 2, probe).await, &[1][..]);
        assert!(!built.get());
        assert_eq!(alpn_class(Some(b"h2")), 2);
        assert_eq!(alpn_class(Some(b"http/1.1")), 1);
    }

    #[tokio::test]
    async fn parse_flight_accepts_omitted_ccs_and_legacy_0301_record_version() {
        let hello = server_hello(0x1301, 0x001d, 32);
        // ServerHello with legacy_record_version 0x0301, followed directly by
        // a large encrypted handshake record (no CCS).
        let mut wire = vec![22, 3, 1];
        wire.extend((hello.len() as u16).to_be_bytes());
        wire.extend(&hello);
        wire.extend(wrap(23, &[0; 3000]));

        let (found, _) = parse(&wire).await;
        let parsed = found.expect("valid TLS 1.3 flight without CCS / with 0x0301");
        assert_eq!(parsed.server_hello, hello);
        assert_eq!(parsed.shape.encrypted[0], 3005);
    }

    #[tokio::test]
    async fn failed_probe_is_not_permanently_cached() {
        let cache = PostHandshake::default();
        assert!(
            cache
                .lengths("flaky.test", 2, || async { None })
                .await
                .is_empty()
        );
        assert!(cache.cached("flaky.test", 2).is_none());
    }
}
