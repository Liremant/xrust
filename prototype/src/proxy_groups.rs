//! Client subscriptions (`proxy-providers`) and Clash / sing-box `proxy-groups`
//! (`select`, `url-test`, `fallback`, `load-balance`).
//!
//! Provides:
//! - Configuration types [`ProxyGroupConfig`], [`ProxyGroupType`], [`ProxyProviderConfig`],
//!   and [`ProxyProviderKind`] compatible with Clash / sing-box schemas.
//! - Subscription parser ([`parse_subscription`], [`parse_uri`]) supporting base64-encoded
//!   and plain line-separated URI lists for `vless://`, `ss://`, `hysteria2://`, `hy2://`,
//!   `tuic://`, and `anytls://`.
//! - Runtime [`ProxyGroupManager`] with recursive group resolution, cycle protection,
//!   live `select()` switching for Clash API `PUT /proxies/:name`, latency tracking,
//!   and `list_groups()` for `GET /proxies`.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

/// Supported proxy-group scheduling strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupType {
    /// Manual selection (switchable at runtime via `PUT /proxies/:name`).
    Select,
    /// Automatically selects the lowest-latency alive proxy within `tolerance_ms`.
    UrlTest,
    /// Picks the first alive proxy in configured order.
    Fallback,
    /// Round-robins across all alive proxies.
    LoadBalance,
}

/// Configuration for a single proxy group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default, alias = "use")]
    pub use_providers: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "default_interval_secs", alias = "interval")]
    pub interval_secs: u64,
    #[serde(default = "default_tolerance_ms", alias = "tolerance")]
    pub tolerance_ms: u32,
    #[serde(default = "default_lazy")]
    pub lazy: bool,
}

fn default_interval_secs() -> u64 {
    300
}

fn default_tolerance_ms() -> u32 {
    150
}

fn default_lazy() -> bool {
    true
}

/// Source kind for a subscription `proxy-provider`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyProviderKind {
    Http,
    File,
}

/// Configuration for a subscription `proxy-provider`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProviderConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyProviderKind,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_provider_interval_secs", alias = "interval")]
    pub interval_secs: u64,
}

fn default_provider_interval_secs() -> u64 {
    3600
}

// ============================================================================
// Subscription URI parser
// ============================================================================

/// Supported URI schemes in subscription lists.
const SUPPORTED_SCHEMES: &[&str] = &["vless", "ss", "hysteria2", "hy2", "tuic", "anytls"];

/// A single proxy node parsed from a subscription URI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNode {
    /// Display name / outbound tag (from `#fragment`, or `scheme://server:port`).
    pub tag: String,
    /// Normalized lowercase scheme (`vless`, `ss`, `hysteria2`, `tuic`, `anytls`).
    pub scheme: String,
    /// Server hostname or IP address (brackets stripped for IPv6).
    pub server: String,
    /// Server port.
    pub port: u16,
    /// Decoded userinfo (e.g. UUID, `method:password`, or password).
    pub user_info: String,
    /// Decoded query parameters.
    pub params: HashMap<String, String>,
    /// Original raw URI line.
    pub raw_uri: String,
}

/// Parse a subscription payload that is either a base64-encoded URI list or a
/// plain line-separated list of proxy URIs.
///
/// Blank lines and `#` comment lines are ignored. Unsupported or malformed lines
/// return an error only if no valid URI is found and the input is non-empty;
/// valid lines are parsed in order.
pub fn parse_subscription(input: &str) -> Result<Vec<SubscriptionNode>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let text = if looks_like_plain_uri_list(trimmed) {
        trimmed.to_owned()
    } else if let Some(decoded) = try_decode_base64_utf8(trimmed) {
        decoded
    } else {
        trimmed.to_owned()
    };

    let mut nodes = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        nodes.push(parse_uri(line)?);
    }

    Ok(nodes)
}

/// Parse a single proxy URI (`vless://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `anytls://`).
pub fn parse_uri(uri: &str) -> Result<SubscriptionNode> {
    let raw = uri.trim();
    let (scheme_raw, rest) = raw
        .split_once("://")
        .context("URI missing '://' scheme separator")?;

    let scheme_lower = scheme_raw.to_ascii_lowercase();
    ensure!(
        SUPPORTED_SCHEMES.contains(&scheme_lower.as_str()),
        "unsupported proxy URI scheme: {scheme_raw}"
    );
    let scheme = if scheme_lower == "hy2" {
        "hysteria2".to_owned()
    } else {
        scheme_lower
    };

    // Split optional #fragment
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(decode_percent(f))),
        None => (rest, None),
    };

    // Split optional ?query
    let (authority_and_path, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };

    // Strip optional trailing path (e.g. `hysteria2://pass@host:443/?sni=...`)
    let authority = authority_and_path
        .split_once('/')
        .map_or(authority_and_path, |(a, _)| a);

    // Handle legacy `ss://<base64(method:password@host:port)>` where there is no `@`
    // in the raw authority.
    let (user_info, host_port) = if scheme == "ss" && !authority.contains('@') {
        let decoded =
            try_decode_base64_utf8(authority).context("invalid legacy base64 shadowsocks URI")?;
        let (u, hp) = decoded
            .rsplit_once('@')
            .context("decoded shadowsocks URI missing '@'")?;
        (u.to_owned(), hp.to_owned())
    } else if let Some((u, hp)) = authority.rsplit_once('@') {
        // For SIP002 `ss://`, userinfo is often base64-encoded `method:password`.
        let user_info = if scheme == "ss" && !u.contains(':') {
            try_decode_base64_utf8(u).unwrap_or_else(|| decode_percent(u))
        } else {
            decode_percent(u)
        };
        (user_info, hp.to_owned())
    } else {
        (String::new(), authority.to_owned())
    };

    let (server, port) = parse_host_port(&host_port)?;
    let params = query_str.map(parse_query_params).unwrap_or_default();

    let tag = match frag {
        Some(f) if !f.trim().is_empty() => f,
        _ => format!("{scheme}://{server}:{port}"),
    };

    Ok(SubscriptionNode {
        tag,
        scheme,
        server,
        port,
        user_info,
        params,
        raw_uri: raw.to_owned(),
    })
}

fn looks_like_plain_uri_list(s: &str) -> bool {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| {
            l.split_once("://").is_some_and(|(scheme, _)| {
                SUPPORTED_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str())
            })
        })
}

fn try_decode_base64_utf8(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn decode_percent(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn parse_host_port(hp: &str) -> Result<(String, u16)> {
    let hp = hp.trim();
    ensure!(!hp.is_empty(), "empty host:port in URI");

    if let Some(rest) = hp.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .context("invalid IPv6 host:port in URI")?;
        let port: u16 = port_part.parse().context("invalid port in IPv6 URI")?;
        ensure!(!host.is_empty(), "empty IPv6 host in URI");
        Ok((host.to_owned(), port))
    } else {
        let (host, port_part) = hp.rsplit_once(':').context("missing ':port' in URI")?;
        let port: u16 = port_part.parse().context("invalid port in URI")?;
        ensure!(!host.is_empty(), "empty host in URI");
        Ok((host.to_owned(), port))
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(decode_percent(k), decode_percent(v));
    }
    map
}

// ============================================================================
// ProxyGroupManager
// ============================================================================

/// Snapshot of a proxy group's runtime state for Clash API `GET /proxies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxyGroupStatus {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ProxyGroupType,
    /// Currently active direct member (if any).
    pub now: Option<String>,
    /// All candidate members (configured `proxies` + expanded `use_providers`).
    pub all: Vec<String>,
}

struct GroupState {
    config: ProxyGroupConfig,
    /// Selected member for `Select`, or sticky best member for `UrlTest`.
    selected: RwLock<Option<String>>,
    /// Round-robin cursor for `LoadBalance`.
    rr_cursor: AtomicUsize,
}

/// Manages proxy groups, subscription providers, latency measurements, and
/// recursive target resolution.
pub struct ProxyGroupManager {
    /// Preserves insertion order for `list_groups()`.
    group_order: Vec<String>,
    groups: HashMap<String, GroupState>,
    providers: HashMap<String, ProxyProviderConfig>,
    /// Parsed subscription nodes keyed by provider name.
    provider_nodes: RwLock<HashMap<String, Vec<SubscriptionNode>>>,
    /// Recorded probe delays: `Some(ms)` = alive, `None` = dead/timeout.
    delays: RwLock<HashMap<String, Option<u32>>>,
}

impl ProxyGroupManager {
    /// Create a new manager from configured proxy groups and providers.
    pub fn new(groups: Vec<ProxyGroupConfig>, providers: Vec<ProxyProviderConfig>) -> Self {
        let mut group_order = Vec::with_capacity(groups.len());
        let mut group_map = HashMap::with_capacity(groups.len());

        for cfg in groups {
            let initial = if cfg.kind == ProxyGroupType::Select {
                cfg.proxies.first().cloned()
            } else {
                None
            };
            let name = cfg.name.clone();
            if !group_map.contains_key(&name) {
                group_order.push(name.clone());
            }
            group_map.insert(
                name,
                GroupState {
                    config: cfg,
                    selected: RwLock::new(initial),
                    rr_cursor: AtomicUsize::new(0),
                },
            );
        }

        let provider_map: HashMap<String, ProxyProviderConfig> =
            providers.into_iter().map(|p| (p.name.clone(), p)).collect();

        Self {
            group_order,
            groups: group_map,
            providers: provider_map,
            provider_nodes: RwLock::new(HashMap::new()),
            delays: RwLock::new(HashMap::new()),
        }
    }

    /// Replace the parsed nodes for a registered `proxy-provider`.
    pub fn update_provider_nodes(
        &self,
        provider: &str,
        nodes: Vec<SubscriptionNode>,
    ) -> Result<()> {
        ensure!(
            self.providers.contains_key(provider),
            "unknown proxy-provider: {provider}"
        );
        self.provider_nodes
            .write()
            .expect("provider_nodes lock poisoned")
            .insert(provider.to_owned(), nodes);
        Ok(())
    }

    /// Live-switch the active proxy for a `select` group (Clash API `PUT /proxies/:name`).
    pub fn select(&self, group: &str, proxy: &str) -> Result<()> {
        let state = self
            .groups
            .get(group)
            .with_context(|| format!("unknown proxy group: {group}"))?;

        if state.config.kind != ProxyGroupType::Select {
            bail!(
                "proxy group '{group}' is {:?}, not Select",
                state.config.kind
            );
        }

        let candidates = self.candidates_for(state);
        ensure!(
            candidates.iter().any(|c| c == proxy),
            "proxy '{proxy}' is not a member of group '{group}'"
        );

        *state.selected.write().expect("selected lock poisoned") = Some(proxy.to_owned());
        Ok(())
    }

    /// Record a health-check / URL-test latency result for `proxy`.
    ///
    /// Pass `Some(delay_ms)` when alive, or `None` when unreachable / timed out.
    pub fn record_delay(&self, proxy: &str, delay_ms: Option<u32>) {
        self.delays
            .write()
            .expect("delays lock poisoned")
            .insert(proxy.to_owned(), delay_ms);
    }

    /// Recursively resolve `tag` to a leaf outbound tag, with cycle protection.
    ///
    /// - If `tag` is not a known group, returns `Some(tag.to_owned())`.
    /// - If a cycle is encountered or a group has no viable candidate, returns `None`.
    pub fn resolve(&self, tag: &str) -> Option<String> {
        let mut visited = HashSet::new();
        self.resolve_inner(tag, &mut visited)
    }

    fn resolve_inner(&self, tag: &str, visited: &mut HashSet<String>) -> Option<String> {
        let Some(state) = self.groups.get(tag) else {
            return Some(tag.to_owned());
        };

        if !visited.insert(tag.to_owned()) {
            return None;
        }

        let next = self.pick_member(state)?;
        self.resolve_inner(&next, visited)
    }

    /// Return status snapshots for all configured groups (for Clash API `GET /proxies`).
    pub fn list_groups(&self) -> Vec<ProxyGroupStatus> {
        self.group_order
            .iter()
            .filter_map(|name| self.groups.get(name))
            .map(|state| {
                let all = self.candidates_for(state);
                let now = self.peek_current_member(state, &all);
                ProxyGroupStatus {
                    name: state.config.name.clone(),
                    kind: state.config.kind,
                    now,
                    all,
                }
            })
            .collect()
    }

    fn candidates_for(&self, state: &GroupState) -> Vec<String> {
        let mut out = state.config.proxies.clone();
        if !state.config.use_providers.is_empty() {
            let pnodes = self
                .provider_nodes
                .read()
                .expect("provider_nodes lock poisoned");
            for prov in &state.config.use_providers {
                if let Some(nodes) = pnodes.get(prov) {
                    for node in nodes {
                        out.push(node.tag.clone());
                    }
                }
            }
        }
        out
    }

    fn pick_member(&self, state: &GroupState) -> Option<String> {
        let candidates = self.candidates_for(state);
        if candidates.is_empty() {
            return None;
        }

        match state.config.kind {
            ProxyGroupType::Select => {
                let sel = state
                    .selected
                    .read()
                    .expect("selected lock poisoned")
                    .clone();
                match sel {
                    Some(ref s) if candidates.iter().any(|c| c == s) => Some(s.clone()),
                    _ => candidates.into_iter().next(),
                }
            }
            ProxyGroupType::UrlTest => self.pick_url_test(state, &candidates),
            ProxyGroupType::Fallback => self.pick_fallback(&candidates),
            ProxyGroupType::LoadBalance => self.pick_load_balance(state, &candidates),
        }
    }

    fn peek_current_member(&self, state: &GroupState, candidates: &[String]) -> Option<String> {
        if candidates.is_empty() {
            return None;
        }
        match state.config.kind {
            ProxyGroupType::Select => {
                let sel = state
                    .selected
                    .read()
                    .expect("selected lock poisoned")
                    .clone();
                match sel {
                    Some(ref s) if candidates.iter().any(|c| c == s) => Some(s.clone()),
                    _ => candidates.first().cloned(),
                }
            }
            ProxyGroupType::UrlTest => self.pick_url_test(state, candidates),
            ProxyGroupType::Fallback => self.pick_fallback(candidates),
            ProxyGroupType::LoadBalance => {
                let pool = self.alive_or_untested(candidates);
                if pool.is_empty() {
                    None
                } else {
                    let idx = state.rr_cursor.load(Ordering::Relaxed) % pool.len();
                    Some(pool[idx].clone())
                }
            }
        }
    }

    fn pick_url_test(&self, state: &GroupState, candidates: &[String]) -> Option<String> {
        let delays = self.delays.read().expect("delays lock poisoned");

        let mut best: Option<(&String, u32)> = None;
        for c in candidates {
            if let Some(Some(ms)) = delays.get(c) {
                if best.is_none_or(|(_, best_ms)| *ms < best_ms) {
                    best = Some((c, *ms));
                }
            }
        }

        if let Some((best_tag, best_ms)) = best {
            let tolerance = state.config.tolerance_ms;
            let mut sel = state.selected.write().expect("selected lock poisoned");
            if let Some(ref current) = *sel {
                if candidates.iter().any(|c| c == current) {
                    if let Some(Some(cur_ms)) = delays.get(current) {
                        if *cur_ms <= best_ms.saturating_add(tolerance) {
                            return Some(current.clone());
                        }
                    }
                }
            }
            *sel = Some(best_tag.clone());
            return Some(best_tag.clone());
        }

        // No candidate has an alive measurement yet: fall back to first untested candidate.
        candidates
            .iter()
            .find(|c| !delays.contains_key(*c))
            .cloned()
    }

    fn pick_fallback(&self, candidates: &[String]) -> Option<String> {
        let delays = self.delays.read().expect("delays lock poisoned");

        // First explicitly alive candidate in configured order.
        if let Some(alive) = candidates
            .iter()
            .find(|c| matches!(delays.get(*c), Some(Some(_))))
        {
            return Some(alive.clone());
        }

        // Otherwise, first untested candidate (if any).
        candidates
            .iter()
            .find(|c| !delays.contains_key(*c))
            .cloned()
    }

    fn pick_load_balance(&self, state: &GroupState, candidates: &[String]) -> Option<String> {
        let pool = self.alive_or_untested(candidates);
        if pool.is_empty() {
            return None;
        }
        let idx = state.rr_cursor.fetch_add(1, Ordering::Relaxed) % pool.len();
        Some(pool[idx].clone())
    }

    fn alive_or_untested(&self, candidates: &[String]) -> Vec<String> {
        let delays = self.delays.read().expect("delays lock poisoned");
        let alive: Vec<String> = candidates
            .iter()
            .filter(|c| matches!(delays.get(*c), Some(Some(_))))
            .cloned()
            .collect();
        if !alive.is_empty() {
            return alive;
        }
        candidates
            .iter()
            .filter(|c| !delays.contains_key(*c))
            .cloned()
            .collect()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_group(
        name: &str,
        kind: ProxyGroupType,
        proxies: &[&str],
        tolerance_ms: u32,
    ) -> ProxyGroupConfig {
        ProxyGroupConfig {
            name: name.to_owned(),
            kind,
            proxies: proxies.iter().map(|s| (*s).to_owned()).collect(),
            use_providers: Vec::new(),
            url: Some("https://www.gstatic.com/generate_204".to_owned()),
            interval_secs: 300,
            tolerance_ms,
            lazy: true,
        }
    }

    #[test]
    fn parse_plain_subscription_all_schemes() {
        let ss_userinfo = STANDARD_NO_PAD.encode("aes-256-gcm:secretpass");
        let legacy_ss = STANDARD.encode("chacha20-ietf-poly1305:pw@ss2.example.com:8388");
        let input = format!(
            "\
# comment line
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&sni=example.com#US%20VLESS
ss://{ss_userinfo}@ss1.example.com:8388#JP-SS
ss://{legacy_ss}#Legacy-SS
hysteria2://my-pass@[2001:db8::1]:8443/?sni=hy.example.com#EU-HY2
hy2://pass2@hy2.example.com:443?insecure=1#SG-HY2
tuic://uuid:pass@tuic.example.com:443?alpn=h3#TUIC-Node
anytls://token123@any.example.com:443?sni=any.example.com#AnyTLS-Node
"
        );

        let nodes = parse_subscription(&input).expect("plain subscription should parse");
        assert_eq!(nodes.len(), 7);

        assert_eq!(nodes[0].scheme, "vless");
        assert_eq!(nodes[0].tag, "US VLESS");
        assert_eq!(nodes[0].server, "vless.example.com");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(
            nodes[0].params.get("security").map(String::as_str),
            Some("reality")
        );

        assert_eq!(nodes[1].scheme, "ss");
        assert_eq!(nodes[1].user_info, "aes-256-gcm:secretpass");
        assert_eq!(nodes[1].tag, "JP-SS");

        assert_eq!(nodes[2].scheme, "ss");
        assert_eq!(nodes[2].user_info, "chacha20-ietf-poly1305:pw");
        assert_eq!(nodes[2].server, "ss2.example.com");
        assert_eq!(nodes[2].port, 8388);
        assert_eq!(nodes[2].tag, "Legacy-SS");

        assert_eq!(nodes[3].scheme, "hysteria2");
        assert_eq!(nodes[3].server, "2001:db8::1");
        assert_eq!(nodes[3].port, 8443);
        assert_eq!(nodes[3].tag, "EU-HY2");

        assert_eq!(nodes[4].scheme, "hysteria2");
        assert_eq!(nodes[4].tag, "SG-HY2");

        assert_eq!(nodes[5].scheme, "tuic");
        assert_eq!(nodes[5].tag, "TUIC-Node");

        assert_eq!(nodes[6].scheme, "anytls");
        assert_eq!(nodes[6].user_info, "token123");
        assert_eq!(nodes[6].tag, "AnyTLS-Node");
    }

    #[test]
    fn parse_base64_subscription() {
        let plain =
            "vless://abc@node1.example.com:443#Node1\nanytls://tok@node2.example.com:443#Node2\n";
        let encoded = STANDARD.encode(plain);
        let nodes = parse_subscription(&encoded).expect("base64 subscription should parse");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].tag, "Node1");
        assert_eq!(nodes[1].tag, "Node2");
    }

    #[test]
    fn select_group_and_live_switching() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "PROXY",
                ProxyGroupType::Select,
                &["us-1", "jp-1", "sg-1"],
                0,
            )],
            vec![],
        );

        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("us-1"));

        mgr.select("PROXY", "jp-1").expect("valid switch");
        assert_eq!(mgr.resolve("PROXY").as_deref(), Some("jp-1"));

        // Invalid proxy member
        assert!(mgr.select("PROXY", "nonexistent").is_err());
        // Unknown group
        assert!(mgr.select("NO_SUCH_GROUP", "us-1").is_err());
    }

    #[test]
    fn url_test_picks_lowest_latency_with_tolerance() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "AUTO",
                ProxyGroupType::UrlTest,
                &["n1", "n2", "n3"],
                50,
            )],
            vec![],
        );

        // Before any delays recorded, falls back to first untested.
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));

        mgr.record_delay("n1", Some(120));
        mgr.record_delay("n2", Some(80));
        mgr.record_delay("n3", None); // dead
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 60ms, but n2 (80ms) is within 50ms tolerance -> stays on n2.
        mgr.record_delay("n1", Some(60));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n2"));

        // n1 improves to 20ms (80 > 20 + 50) -> switches to n1.
        mgr.record_delay("n1", Some(20));
        assert_eq!(mgr.resolve("AUTO").as_deref(), Some("n1"));
    }

    #[test]
    fn fallback_picks_first_alive() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "FB",
                ProxyGroupType::Fallback,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", None);
        mgr.record_delay("b", Some(200));
        mgr.record_delay("c", Some(40));
        assert_eq!(mgr.resolve("FB").as_deref(), Some("b"));

        // All dead -> None
        mgr.record_delay("b", None);
        mgr.record_delay("c", None);
        assert_eq!(mgr.resolve("FB"), None);
    }

    #[test]
    fn load_balance_round_robins_alive_proxies() {
        let mgr = ProxyGroupManager::new(
            vec![make_group(
                "LB",
                ProxyGroupType::LoadBalance,
                &["a", "b", "c"],
                0,
            )],
            vec![],
        );

        mgr.record_delay("a", Some(30));
        mgr.record_delay("b", None); // dead, must be skipped
        mgr.record_delay("c", Some(50));

        let seq: Vec<_> = (0..4).map(|_| mgr.resolve("LB").unwrap()).collect();
        assert_eq!(seq, vec!["a", "c", "a", "c"]);
    }

    #[test]
    fn nested_groups_and_cycle_protection() {
        let mgr = ProxyGroupManager::new(
            vec![
                make_group("ROOT", ProxyGroupType::Select, &["CHILD", "direct"], 0),
                make_group("CHILD", ProxyGroupType::Fallback, &["node-1"], 0),
                make_group("CYCLE_A", ProxyGroupType::Select, &["CYCLE_B"], 0),
                make_group("CYCLE_B", ProxyGroupType::Select, &["CYCLE_A"], 0),
            ],
            vec![],
        );

        assert_eq!(mgr.resolve("ROOT").as_deref(), Some("node-1"));
        assert_eq!(mgr.resolve("CYCLE_A"), None);
    }

    #[test]
    fn provider_expansion_and_list_groups() {
        let mut group = make_group("SUB_SELECT", ProxyGroupType::Select, &["manual"], 0);
        group.use_providers = vec!["my-sub".to_owned()];

        let provider = ProxyProviderConfig {
            name: "my-sub".to_owned(),
            kind: ProxyProviderKind::Http,
            url: Some("https://example.com/sub".to_owned()),
            path: None,
            interval_secs: 3600,
        };

        let mgr = ProxyGroupManager::new(vec![group], vec![provider]);
        let nodes = parse_subscription(
            "vless://u@h1.example.com:443#Sub1\ntuic://u:p@h2.example.com:443#Sub2",
        )
        .unwrap();
        mgr.update_provider_nodes("my-sub", nodes).unwrap();

        mgr.select("SUB_SELECT", "Sub2").unwrap();
        assert_eq!(mgr.resolve("SUB_SELECT").as_deref(), Some("Sub2"));

        let listed = mgr.list_groups();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "SUB_SELECT");
        assert_eq!(listed[0].now.as_deref(), Some("Sub2"));
        assert_eq!(listed[0].all, vec!["manual", "Sub1", "Sub2"]);
    }
}
