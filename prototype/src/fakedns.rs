//! Bounded FakeDNS pool (`fakedns` top-level config + `"fakedns"` DNS server +
//! `sniffing.destOverride: ["fakedns"]`).
//!
//! Uses fixed-size ring buffers capped at `poolSize` (max 65,535 per pool) so
//! memory usage is strictly bounded and never leaks.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

const DEFAULT_POOL_SIZE: usize = 65_535;
/// Xray splits 65535 between the two default pools.
const DEFAULT_DUAL_POOL_SIZE: usize = 32_768;
const MAX_POOL_SIZE: usize = 65_535;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolConfig {
    pub ip_pool: String,
    #[serde(default)]
    pub pool_size: usize,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum FakeDnsConfig {
    One(PoolConfig),
    Many(Vec<PoolConfig>),
}

impl FakeDnsConfig {
    pub fn into_pools(self) -> Vec<PoolConfig> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

const NO_SLOT: usize = usize::MAX;

struct PoolInner {
    /// Slot table indexed by `(ip - base)`; a slot's IP is stable for its lifetime.
    slots: Vec<Option<Arc<str>>>,
    /// Intrusive doubly-linked LRU list over slots: `(prev, next)`.
    links: Vec<(usize, usize)>,
    /// Least recently used slot (eviction victim).
    head: usize,
    /// Most recently used slot.
    tail: usize,
    /// Reverse lookup: domain -> slot index.
    by_domain: HashMap<Arc<str>, usize>,
    /// Where the scan for a never-used/free slot resumes.
    cursor: usize,
}

impl PoolInner {
    fn unlink(&mut self, slot: usize) {
        let (prev, next) = self.links[slot];
        if prev == NO_SLOT {
            self.head = next;
        } else {
            self.links[prev].1 = next;
        }
        if next == NO_SLOT {
            self.tail = prev;
        } else {
            self.links[next].0 = prev;
        }
        self.links[slot] = (NO_SLOT, NO_SLOT);
    }

    fn push_mru(&mut self, slot: usize) {
        self.links[slot] = (self.tail, NO_SLOT);
        if self.tail == NO_SLOT {
            self.head = slot;
        } else {
            self.links[self.tail].1 = slot;
        }
        self.tail = slot;
    }

    fn touch(&mut self, slot: usize) {
        if self.tail != slot {
            self.unlink(slot);
            self.push_mru(slot);
        }
    }

    fn ensure_len(&mut self, len: usize) {
        if self.slots.len() < len {
            self.slots.resize_with(len, || None);
            self.links.resize(len, (NO_SLOT, NO_SLOT));
        }
    }
}

struct Pool {
    net: IpNet,
    base: u128,
    capacity: usize,
    is_v4: bool,
    inner: PoolInner,
}

impl Pool {
    fn new(config: PoolConfig) -> Result<Self> {
        let net: IpNet = config
            .ip_pool
            .parse()
            .with_context(|| format!("invalid fakedns ipPool: {}", config.ip_pool))?;
        let host_bits = match net {
            IpNet::V4(v4) => 32u32.saturating_sub(u32::from(v4.prefix_len())),
            IpNet::V6(v6) => 128u32.saturating_sub(u32::from(v6.prefix_len())),
        };
        ensure!(host_bits >= 2, "fakedns ipPool is too small: {}", net);
        // Fake addresses start at network + 1; only the network address is reserved.
        let max_hosts = if host_bits >= usize::BITS {
            usize::MAX
        } else {
            (1usize << host_bits) - 1
        };
        ensure!(
            config.pool_size <= max_hosts,
            "fakedns poolSize {} is bigger than subnet {}",
            config.pool_size,
            net
        );
        let requested = if config.pool_size == 0 {
            DEFAULT_POOL_SIZE
        } else {
            config.pool_size.min(MAX_POOL_SIZE)
        };
        let capacity = requested.min(max_hosts);
        ensure!(capacity > 0, "fakedns poolSize must be positive");
        let (base, is_v4) = match net {
            IpNet::V4(v4) => (u128::from(u32::from(v4.network())) + 1, true),
            IpNet::V6(v6) => (u128::from(v6.network()) + 1, false),
        };
        Ok(Self {
            net,
            base,
            capacity,
            is_v4,
            inner: PoolInner {
                slots: Vec::new(),
                links: Vec::new(),
                head: NO_SLOT,
                tail: NO_SLOT,
                by_domain: HashMap::new(),
                cursor: 0,
            },
        })
    }

    fn slot_to_ip(&self, slot: usize) -> IpAddr {
        let val = self.base + slot as u128;
        if self.is_v4 {
            IpAddr::V4(Ipv4Addr::from(val as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(val))
        }
    }

    fn ip_to_slot(&self, ip: IpAddr) -> Option<usize> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        if !self.net.contains(&ip) {
            return None;
        }
        let val = match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => u128::from(v6),
        };
        let offset = val.checked_sub(self.base)?;
        let slot = usize::try_from(offset).ok()?;
        (slot < self.capacity).then_some(slot)
    }

    /// Allocates (or refreshes) the fake IP for `domain`. LRU semantics as in Xray:
    /// a hit moves the domain to the most-recent end; when the pool is full the
    /// least recently used domain is evicted and its IP is reused.
    fn allocate(&mut self, domain: &str) -> IpAddr {
        let inner = &mut self.inner;
        if let Some(&slot) = inner.by_domain.get(domain) {
            inner.touch(slot);
            return self.slot_to_ip(slot);
        }
        let slot = if inner.by_domain.len() < self.capacity {
            let mut s = inner.cursor % self.capacity;
            for _ in 0..self.capacity {
                if inner.slots.get(s).is_none_or(Option::is_none) {
                    break;
                }
                s = (s + 1) % self.capacity;
            }
            inner.cursor = (s + 1) % self.capacity;
            inner.ensure_len(s + 1);
            s
        } else {
            let victim = inner.head;
            inner.unlink(victim);
            if let Some(old_domain) = inner.slots[victim].take() {
                inner.by_domain.remove(&old_domain);
            }
            victim
        };
        let owned: Arc<str> = Arc::from(domain);
        inner.slots[slot] = Some(Arc::clone(&owned));
        inner.by_domain.insert(owned, slot);
        inner.push_mru(slot);
        self.slot_to_ip(slot)
    }

    fn lookup(&mut self, ip: IpAddr) -> Option<String> {
        let slot = self.ip_to_slot(ip)?;
        let inner = &mut self.inner;
        let domain = inner.slots.get(slot)?.as_deref()?.to_owned();
        inner.touch(slot);
        Some(domain)
    }

    fn preserve_into(&self, pools: &mut [Pool]) {
        // insert_preserved appends to the MRU end, so visit oldest first.
        let mut slot = self.inner.head;
        while slot != NO_SLOT {
            let ip = self.slot_to_ip(slot);
            let domain = self.inner.slots[slot].as_deref().unwrap();
            for pool in pools.iter_mut() {
                if pool.insert_preserved(ip, domain) {
                    break;
                }
            }
            slot = self.inner.links[slot].1;
        }
    }

    fn insert_preserved(&mut self, ip: IpAddr, domain: &str) -> bool {
        let Some(slot) = self.ip_to_slot(ip) else {
            return false;
        };
        let inner = &mut self.inner;
        if inner.by_domain.contains_key(domain) {
            return true;
        }
        inner.ensure_len(slot + 1);
        if inner.slots[slot].is_some() {
            return false;
        }
        let owned: Arc<str> = Arc::from(domain);
        inner.slots[slot] = Some(Arc::clone(&owned));
        inner.by_domain.insert(owned, slot);
        inner.push_mru(slot);
        true
    }
}

/// Computes lock-free bounding ranges across all pools:
/// - `v4_bounds`: `(min_u32 << 32) | max_u32` (or `(u32::MAX << 32) | 0` when no v4 pool)
/// - `(v6_hi_min, v6_hi_max)`: top 64 bits of IPv6 addresses (or `(u64::MAX, 0)` when no v6 pool)
fn compute_bounds(pools: &[Pool]) -> (u64, u64, u64) {
    let mut v4_min = u32::MAX;
    let mut v4_max = 0u32;
    let mut v6_hi_min = u64::MAX;
    let mut v6_hi_max = 0u64;
    for pool in pools {
        match pool.net {
            IpNet::V4(v4) => {
                let lo = u32::from(v4.network());
                let hi = u32::from(v4.broadcast());
                v4_min = v4_min.min(lo);
                v4_max = v4_max.max(hi);
            }
            IpNet::V6(v6) => {
                let lo = (u128::from(v6.network()) >> 64) as u64;
                let hi = (u128::from(v6.broadcast()) >> 64) as u64;
                v6_hi_min = v6_hi_min.min(lo);
                v6_hi_max = v6_hi_max.max(hi);
            }
        }
    }
    let v4_packed = (u64::from(v4_min) << 32) | u64::from(v4_max);
    (v4_packed, v6_hi_min, v6_hi_max)
}

#[inline]
fn normalize_key<'a>(domain: &'a str, stack: &'a mut [u8; 256]) -> Cow<'a, str> {
    let trimmed = domain.trim_end_matches('.');
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        return Cow::Borrowed(trimmed);
    }
    if trimmed.len() <= stack.len() {
        let lower = &mut stack[..trimmed.len()];
        lower.copy_from_slice(trimmed.as_bytes());
        lower.make_ascii_lowercase();
        return Cow::Borrowed(std::str::from_utf8(lower).unwrap());
    }
    Cow::Owned(trimmed.to_ascii_lowercase())
}

pub struct FakeDns {
    /// Lock-free fast-path IPv4 bounding range: `(min_u32 << 32) | max_u32`.
    v4_bounds: AtomicU64,
    /// Lock-free fast-path IPv6 bounding range (top 64 bits).
    v6_hi_min: AtomicU64,
    v6_hi_max: AtomicU64,
    // A query must use one generation of the table, even when it spans several pools.
    pools: Mutex<Vec<Pool>>,
}

impl FakeDns {
    pub fn compile(configs: Vec<PoolConfig>) -> Result<Self> {
        let configs = if configs.is_empty() {
            vec![
                PoolConfig {
                    ip_pool: "198.18.0.0/15".into(),
                    pool_size: DEFAULT_DUAL_POOL_SIZE,
                },
                PoolConfig {
                    // Xray default (benchmark prefix, not ULA/private).
                    ip_pool: "2001:2::/48".into(),
                    pool_size: DEFAULT_DUAL_POOL_SIZE,
                },
            ]
        } else {
            configs
        };
        let pools = configs
            .into_iter()
            .map(Pool::new)
            .collect::<Result<Vec<_>>>()?;
        let (v4_packed, v6_hi_min, v6_hi_max) = compute_bounds(&pools);
        Ok(Self {
            v4_bounds: AtomicU64::new(v4_packed),
            v6_hi_min: AtomicU64::new(v6_hi_min),
            v6_hi_max: AtomicU64::new(v6_hi_max),
            pools: Mutex::new(pools),
        })
    }

    /// Existing DNS sessions keep this handle. Hold the allocation lock from
    /// the last read of the old mappings through the switch to the new pools.
    pub fn reload(&self, replacement: Option<Self>) {
        let mut current = self.pools.lock().unwrap();
        let Some(replacement) = replacement else {
            current.clear();
            let (v4_packed, v6_hi_min, v6_hi_max) = compute_bounds(&current);
            self.v4_bounds.store(v4_packed, Ordering::Release);
            self.v6_hi_min.store(v6_hi_min, Ordering::Release);
            self.v6_hi_max.store(v6_hi_max, Ordering::Release);
            return;
        };
        let mut next = replacement.pools.into_inner().unwrap();
        let params = |pool: &Pool| (pool.net.trunc(), pool.capacity);
        if current.iter().map(params).eq(next.iter().map(params)) {
            return;
        }
        for pool in current.iter() {
            pool.preserve_into(&mut next);
        }
        // Widen bounds before swapping so concurrent lock-free checks never miss a new pool.
        let (cur_v4, cur_v6_min, cur_v6_max) = compute_bounds(&current);
        let (nxt_v4, nxt_v6_min, nxt_v6_max) = compute_bounds(&next);
        let union_v4 = (u64::from(((cur_v4 >> 32) as u32).min((nxt_v4 >> 32) as u32)) << 32)
            | u64::from((cur_v4 as u32).max(nxt_v4 as u32));
        self.v4_bounds.store(union_v4, Ordering::Release);
        self.v6_hi_min
            .store(cur_v6_min.min(nxt_v6_min), Ordering::Release);
        self.v6_hi_max
            .store(cur_v6_max.max(nxt_v6_max), Ordering::Release);
        *current = next;
        self.v4_bounds.store(nxt_v4, Ordering::Release);
        self.v6_hi_min.store(nxt_v6_min, Ordering::Release);
        self.v6_hi_max.store(nxt_v6_max, Ordering::Release);
    }

    /// Lock-free check whether `ip` could possibly belong to any configured pool.
    #[inline]
    fn may_contain(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        match ip {
            IpAddr::V4(v4) => {
                let packed = self.v4_bounds.load(Ordering::Acquire);
                let min = (packed >> 32) as u32;
                let max = packed as u32;
                let addr = u32::from(v4);
                addr >= min && addr <= max
            }
            IpAddr::V6(v6) => {
                let hi = (u128::from(v6) >> 64) as u64;
                let min = self.v6_hi_min.load(Ordering::Acquire);
                let max = self.v6_hi_max.load(Ordering::Acquire);
                hi >= min && hi <= max
            }
        }
    }

    /// Allocates fake IP(s) for `domain` matching the requested IP family filter.
    pub fn resolve(&self, domain: &str, want_v4: bool, want_v6: bool) -> Vec<IpAddr> {
        let mut stack = [0u8; 256];
        let key = normalize_key(domain, &mut stack);
        let mut out = Vec::new();
        for pool in self.pools.lock().unwrap().iter_mut() {
            if (pool.is_v4 && want_v4) || (!pool.is_v4 && want_v6) {
                out.push(pool.allocate(&key));
            }
        }
        out
    }

    /// Reverse-maps a fake IP back to its original domain name.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.may_contain(ip) {
            return None;
        }
        self.pools
            .lock()
            .unwrap()
            .iter_mut()
            .find_map(|pool| pool.lookup(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakedns_allocates_reverses_and_bounds_pool() {
        let fdns = FakeDns::compile(vec![PoolConfig {
            ip_pool: "198.18.0.0/24".into(),
            pool_size: 2,
        }])
        .unwrap();
        let ip1 = fdns.resolve("a.example", true, false)[0];
        let ip2 = fdns.resolve("b.example", true, false)[0];
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip1);
        assert_eq!(fdns.lookup(ip1).as_deref(), Some("a.example"));
        assert_eq!(fdns.lookup(ip2).as_deref(), Some("b.example"));
        // 3rd domain evicts slot 0 (a.example) so memory stays strictly bounded.
        let ip3 = fdns.resolve("c.example", true, false)[0];
        assert_eq!(ip3, ip1);
        assert_eq!(fdns.lookup(ip1).as_deref(), Some("c.example"));
    }

    fn pool(ip_pool: &str, pool_size: usize) -> Result<FakeDns> {
        FakeDns::compile(vec![PoolConfig {
            ip_pool: ip_pool.into(),
            pool_size,
        }])
    }

    #[test]
    fn a_pool_bigger_than_its_subnet_is_refused_as_in_xray() {
        assert!(pool("198.18.0.0/30", 100).is_err());
        assert!(pool("198.18.0.0/16", 65_536).is_err());
        assert!(pool("198.18.0.0/16", 65_535).is_ok());
        assert!(pool("198.18.0.0/24", 255).is_ok());
        assert!(pool("198.18.0.0/24", 256).is_err());
    }

    #[test]
    fn fakedns_slash_24_holds_255_mappings_before_eviction() {
        let fdns = pool("198.18.0.0/24", 255).unwrap();
        for host in 1..=255 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 18, 0, host));
            assert_eq!(fdns.resolve(&format!("{host}.example"), true, false), [ip]);
        }
        let first = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(fdns.resolve("next.example", true, false), [first]);
    }

    #[test]
    fn fakedns_removal_stops_old_sessions_issuing_fake_addresses() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        fdns.reload(None);
        assert!(fdns.resolve("late.example", true, false).is_empty());
    }

    #[test]
    fn fakedns_reload_preserves_lru_not_slot_order() {
        let fdns = pool("198.18.0.0/24", 2).unwrap();
        let hot = fdns.resolve("hot.example", true, false)[0];
        let cold = fdns.resolve("cold.example", true, false)[0];
        assert_eq!(fdns.lookup(hot).as_deref(), Some("hot.example"));

        fdns.reload(Some(pool("198.18.0.0/24", 3).unwrap()));
        let third = fdns.resolve("third.example", true, false)[0];
        assert_ne!(third, cold);
        assert_eq!(fdns.resolve("fourth.example", true, false), [cold]);
        assert_eq!(fdns.lookup(hot).as_deref(), Some("hot.example"));
    }

    #[test]
    fn fakedns_compile_preserving_keeps_valid_mappings_and_drops_out_of_range() {
        let fdns = pool("198.18.0.0/24", 8).unwrap();
        let ip_a = fdns.resolve("a.example", true, false)[0];
        let ip_b = fdns.resolve("b.example", true, false)[0];

        // Expand pool: both mappings must survive at their exact IPs.
        fdns.reload(Some(pool("198.18.0.0/22", 32).unwrap()));
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("a.example"));
        assert_eq!(fdns.lookup(ip_b).as_deref(), Some("b.example"));
        // Resolving existing domain returns the preserved IP, and a new domain gets a fresh IP.
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        let ip_c = fdns.resolve("c.example", true, false)[0];
        assert_ne!(ip_c, ip_a);
        assert_ne!(ip_c, ip_b);

        // Disjoint pool: old mappings are cleanly dropped without error.
        fdns.reload(Some(pool("198.19.0.0/24", 8).unwrap()));
        assert_eq!(fdns.lookup(ip_a), None);
    }

    #[test]
    fn fakedns_hit_refreshes_lru_so_hot_domain_survives() {
        let fdns = FakeDns::compile(vec![PoolConfig {
            ip_pool: "198.18.0.0/24".into(),
            pool_size: 2,
        }])
        .unwrap();
        let ip_a = fdns.resolve("a.example", true, false)[0];
        let _ = fdns.resolve("b.example", true, false)[0];
        // Refresh a: b becomes the eviction victim.
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        let _ = fdns.resolve("c.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("a.example"));
        assert_eq!(fdns.resolve("a.example", true, false)[0], ip_a);
        // Reverse lookup also refreshes: touch c, then d evicts a.
        let ip_c = fdns.resolve("c.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_c).as_deref(), Some("c.example"));
        let ip_d = fdns.resolve("d.example", true, false)[0];
        assert_eq!(fdns.lookup(ip_c).as_deref(), Some("c.example"));
        // The evicted slot's IP is reused by the new domain (as in Go's pool).
        assert_eq!(ip_d, ip_a);
        assert_eq!(fdns.lookup(ip_a).as_deref(), Some("d.example"));
    }

    #[test]
    fn fakedns_default_v6_pool_is_not_ula_and_handles_v4_mapped() {
        let fdns = FakeDns::compile(Vec::new()).unwrap();
        let ips = fdns.resolve("x.example", true, true);
        assert_eq!(ips.len(), 2);
        let IpAddr::V6(v6) = ips[1] else {
            panic!("second default pool must be IPv6")
        };
        assert_eq!(v6.segments()[0], 0x2001);
        assert_eq!(v6.segments()[1], 0x2);
        let IpAddr::V4(v4) = ips[0] else {
            panic!("first default pool must be IPv4")
        };
        assert_eq!(
            fdns.lookup(IpAddr::V6(v4.to_ipv6_mapped())).as_deref(),
            Some("x.example")
        );
    }
}
