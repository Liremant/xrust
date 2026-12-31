//! Built-in traffic blocker (`tblocker`): enforces per-rule `action`
//! (`blockTraffic`, `banIP`, `banUser`) with `ipBanDuration` / `userBanDuration`
//! (`s`, `m`, `h`, `d`) and immediately revokes active sessions of banned users.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::State;

const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(30 * 60);
const MAX_BAN_ENTRIES: usize = 65_536;
const SWEEP_MIN_INTERVAL: Duration = Duration::from_secs(5);
/// Longest ban accepted; keeps `Instant + Duration` far from overflow.
pub const MAX_BAN: Duration = Duration::from_secs(10 * 365 * 86_400);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BanScope {
    #[default]
    Local,
    Global,
}

impl BanScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Global => "global",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleAction {
    pub block_traffic: bool,
    pub ban_ip: bool,
    pub ban_user: bool,
    pub ip_ban_duration: Duration,
    pub user_ban_duration: Duration,
}

impl RuleAction {
    pub fn effective_ban_duration_secs(&self) -> u64 {
        if self.ban_user {
            self.user_ban_duration.as_secs()
        } else if self.ban_ip {
            self.ip_ban_duration.as_secs()
        } else {
            0
        }
    }
    pub fn compile(
        actions: &[String],
        ip_ban_duration: &str,
        user_ban_duration: &str,
    ) -> Result<Option<Self>> {
        if actions.is_empty() {
            ensure!(
                ip_ban_duration.is_empty() && user_ban_duration.is_empty(),
                "ipBanDuration/userBanDuration requires action"
            );
            return Ok(None);
        }
        let mut out = Self::default();
        for item in actions {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "blocktraffic" => out.block_traffic = true,
                "banip" => out.ban_ip = true,
                "banuser" => out.ban_user = true,
                other => bail!(
                    "unsupported rule action {other:?}; expected blockTraffic, banIP, or banUser"
                ),
            }
        }
        if !out.block_traffic && !out.ban_ip && !out.ban_user {
            return Ok(None);
        }
        out.ip_ban_duration = if ip_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(ip_ban_duration)?
        };
        out.user_ban_duration = if user_ban_duration.is_empty() {
            DEFAULT_BAN_DURATION
        } else {
            parse_ban_duration(user_ban_duration)?
        };
        Ok(Some(out))
    }
}

/// Parses durations with `s`, `m`, `h`, `d` units (including compound forms like `"1d12h"` or `"1h30m"`).
pub fn parse_ban_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    ensure!(!text.is_empty(), "empty ban duration");
    let mut total_secs: u64 = 0;
    let mut rest = text;
    while !rest.is_empty() {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .context("ban duration missing unit (s, m, h, d)")?;
        ensure!(digits_end > 0, "invalid ban duration: {text:?}");
        let value: u64 = rest[..digits_end]
            .parse()
            .with_context(|| format!("invalid ban duration: {text:?}"))?;
        let after_digits = &rest[digits_end..];
        let unit_end = after_digits
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(after_digits.len());
        let unit = &after_digits[..unit_end];
        let multiplier: u64 = match unit.to_ascii_lowercase().as_str() {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => bail!("unsupported ban duration unit {unit:?} in {text:?}; use s, m, h, or d"),
        };
        total_secs = total_secs
            .checked_add(
                value
                    .checked_mul(multiplier)
                    .context("ban duration overflow")?,
            )
            .context("ban duration overflow")?;
        rest = &after_digits[unit_end..];
    }
    ensure!(
        total_secs > 0 && total_secs <= MAX_BAN.as_secs(),
        "ban duration must be between 1s and 10 years"
    );
    Ok(Duration::from_secs(total_secs))
}

#[derive(Default)]
struct BanTable {
    ips: HashMap<IpAddr, Instant>,
    emails: HashMap<String, Instant>,
    ids: HashMap<Uuid, Instant>,
    last_sweep: Option<Instant>,
}

impl BanTable {
    fn maybe_sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|prev| now.saturating_duration_since(prev) < SWEEP_MIN_INTERVAL)
        {
            return;
        }
        self.sweep(now);
    }

    fn sweep(&mut self, now: Instant) {
        self.ips.retain(|_, until| *until > now);
        self.emails.retain(|_, until| *until > now);
        self.ids.retain(|_, until| *until > now);
        self.last_sweep = Some(now);
    }
}

pub struct BanRegistry {
    table: RwLock<BanTable>,
    states: Mutex<Vec<Weak<State>>>,
    has_ip_bans: AtomicBool,
    has_user_bans: AtomicBool,
}

impl BanRegistry {
    fn new() -> Self {
        Self {
            table: RwLock::new(BanTable::default()),
            states: Mutex::new(Vec::new()),
            has_ip_bans: AtomicBool::new(false),
            has_user_bans: AtomicBool::new(false),
        }
    }

    pub fn attach_state(&self, state: &Arc<State>) {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        states.retain(|entry| entry.strong_count() != 0);
        let weak = Arc::downgrade(state);
        if !states.iter().any(|entry| entry.ptr_eq(&weak)) {
            states.push(weak);
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BanTable> {
        self.table.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BanTable> {
        self.table.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Drops expired bans and resets the fast-path flags once a table is empty.
    /// Called when a table fills up and may be called from a timer.
    pub fn sweep_expired(&self) {
        let mut table = self.write();
        table.sweep(Instant::now());
        self.has_ip_bans
            .store(!table.ips.is_empty(), Ordering::Release);
        self.has_user_bans.store(
            !table.emails.is_empty() || !table.ids.is_empty(),
            Ordering::Release,
        );
    }

    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if !self.has_ip_bans.load(Ordering::Acquire) {
            return false;
        }
        let ip = ip.to_canonical();
        let now = Instant::now();
        self.read().ips.get(&ip).is_some_and(|until| *until > now)
    }

    pub fn is_user_banned(&self, email: &str, id: Uuid) -> bool {
        if !self.has_user_bans.load(Ordering::Acquire) {
            return false;
        }
        let now = Instant::now();
        let table = self.read();
        if !email.is_empty() && table.emails.get(email).is_some_and(|until| *until > now) {
            return true;
        }
        !id.is_nil() && table.ids.get(&id).is_some_and(|until| *until > now)
    }

    /// Records an IP ban. Blocks new connections and UDP datagrams at ingress;
    /// active TCP/QUIC sessions are indexed by user (revoked by `ban_user`) rather than IP.
    pub fn ban_ip(&self, ip: IpAddr, duration: Duration) {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let until = now.checked_add(duration).unwrap_or(now + MAX_BAN);
        let mut table = self.write();
        table.maybe_sweep(now);
        if table.ips.len() >= MAX_BAN_ENTRIES && !table.ips.contains_key(&ip) {
            // Full table: expired entries go now, not at the next 5 s window.
            table.sweep(now);
            if table.ips.len() >= MAX_BAN_ENTRIES {
                drop(table);
                crate::log::warn("app/tblocker", "ban table full, IP ban dropped");
                return;
            }
        }
        let mut changed = false;
        match table.ips.entry(ip) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(until);
                changed = true;
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                if until > *slot.get() {
                    slot.insert(until);
                    changed = true;
                }
            }
        }
        self.has_ip_bans.store(true, Ordering::Release);
        // Never log while holding the table lock, and only when the ban changed:
        // parallel flows of one IP must not flood the log.
        drop(table);
        if changed {
            crate::log::warn(
                "app/tblocker",
                &format!("banned IP {ip} for {}s", duration.as_secs()),
            );
        }
    }

    pub fn ban_user(&self, email: &str, id: Uuid, duration: Duration) {
        if email.is_empty() && id.is_nil() {
            return;
        }
        let now = Instant::now();
        let until = now.checked_add(duration).unwrap_or(now + MAX_BAN);
        let mut changed = false;
        let mut dropped = false;
        {
            let mut table = self.write();
            table.maybe_sweep(now);
            if (!email.is_empty()
                && table.emails.len() >= MAX_BAN_ENTRIES
                && !table.emails.contains_key(email))
                || (!id.is_nil()
                    && table.ids.len() >= MAX_BAN_ENTRIES
                    && !table.ids.contains_key(&id))
            {
                table.sweep(now);
            }
            if !email.is_empty() {
                if table.emails.len() < MAX_BAN_ENTRIES || table.emails.contains_key(email) {
                    match table.emails.entry(email.to_owned()) {
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(until);
                            changed = true;
                        }
                        std::collections::hash_map::Entry::Occupied(mut slot) => {
                            if until > *slot.get() {
                                slot.insert(until);
                                changed = true;
                            }
                        }
                    }
                } else {
                    dropped = true;
                }
            }
            if !id.is_nil() {
                if table.ids.len() < MAX_BAN_ENTRIES || table.ids.contains_key(&id) {
                    match table.ids.entry(id) {
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(until);
                            changed = true;
                        }
                        std::collections::hash_map::Entry::Occupied(mut slot) => {
                            if until > *slot.get() {
                                slot.insert(until);
                                changed = true;
                            }
                        }
                    }
                } else {
                    dropped = true;
                }
            }
            if !table.emails.is_empty() || !table.ids.is_empty() {
                self.has_user_bans.store(true, Ordering::Release);
            }
        }
        if dropped {
            crate::log::warn("app/tblocker", "ban table full, user ban dropped");
        }
        if !changed {
            return;
        }
        // Bans are process-wide. Release the registry lock before taking user locks.
        let mut live = Vec::new();
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|entry| {
                if let Some(state) = entry.upgrade() {
                    live.push(state);
                    true
                } else {
                    false
                }
            });
        for state in live {
            cancel_user_sessions(&state, email, id);
        }
        let label = if email.is_empty() {
            id.to_string()
        } else {
            email.to_owned()
        };
        crate::log::warn(
            "app/tblocker",
            &format!("banned user {label} for {}s", duration.as_secs()),
        );
    }

    #[cfg(test)]
    pub fn clear(&self) {
        let mut table = self.write();
        table.ips.clear();
        table.emails.clear();
        table.ids.clear();
        self.has_ip_bans.store(false, Ordering::Release);
        self.has_user_bans.store(false, Ordering::Release);
    }
}

fn cancel_user_sessions(state: &State, email: &str, id: Uuid) {
    let key = (!id.is_nil()).then(|| crate::state::user_key(id));
    for users in state
        .inbounds
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
    {
        let users = users.read().unwrap_or_else(|e| e.into_inner());
        for (uid, user) in users.iter() {
            if (!email.is_empty() && user.email == email) || key.is_some_and(|k| k == *uid) {
                user.kick();
            }
        }
    }
    for users in state
        .shadowsocks
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
    {
        let users = users.read().unwrap_or_else(|e| e.into_inner());
        for client in users.values() {
            if !email.is_empty() && client.user.email == email {
                client.user.kick();
            }
        }
    }
    for users in state
        .hysteria
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
    {
        let users = users.read().unwrap_or_else(|e| e.into_inner());
        for client in users.values() {
            if !email.is_empty() && client.user.email == email {
                client.user.kick();
            }
        }
    }
    for dynamic in state
        .dynamic_inbounds
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
    {
        if let Some(users) = &dynamic.users {
            for (uid, user) in users.read().unwrap_or_else(|e| e.into_inner()).iter() {
                if (!email.is_empty() && user.email == email) || key.is_some_and(|k| k == *uid) {
                    user.kick();
                }
            }
        }
        if let Some(users) = &dynamic.ss_users {
            for client in users.read().unwrap_or_else(|e| e.into_inner()).values() {
                if !email.is_empty() && client.user.email == email {
                    client.user.kick();
                }
            }
        }
    }
}

static GLOBAL: LazyLock<BanRegistry> = LazyLock::new(BanRegistry::new);

pub fn registry() -> &'static BanRegistry {
    &GLOBAL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ban_reaches_both_instances_and_prunes_stopped_ones() {
        use crate::state::{User, Users};

        let registry = BanRegistry::new();
        let first = crate::config::load_json("{}").await.unwrap().state;
        let second = crate::config::load_json("{}").await.unwrap().state;
        let attach = |state: &Arc<State>| {
            let user = User::new("session@test".into(), "").unwrap();
            let users = Arc::new(Users::default());
            users.write().unwrap().insert(Uuid::new_v4(), user.clone());
            state.inbounds.write().unwrap().insert("test".into(), users);
            registry.attach_state(state);
            user
        };
        let user_a = attach(&first);
        let user_b = attach(&second);
        registry.attach_state(&first);
        assert_eq!(registry.states.lock().unwrap().len(), 2);
        let mut a = Box::pin(user_a.revoked());
        let mut b = Box::pin(user_b.revoked());
        assert!(futures_util::poll!(&mut a).is_pending());
        assert!(futures_util::poll!(&mut b).is_pending());
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert!(futures_util::poll!(&mut a).is_ready());
        assert!(futures_util::poll!(&mut b).is_ready());

        drop(first);
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert_eq!(registry.states.lock().unwrap().len(), 1);
        drop(second);
        registry.ban_user("session@test", Uuid::nil(), DEFAULT_BAN_DURATION);
        assert!(registry.states.lock().unwrap().is_empty());
    }

    #[test]
    fn ban_scope_deserializes_local_default_global_and_rejects_invalid() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default, rename = "banScope")]
            ban_scope: BanScope,
        }
        let default_w: Wrapper = serde_json::from_str("{}").unwrap();
        assert_eq!(default_w.ban_scope, BanScope::Local);
        assert_eq!(default_w.ban_scope.as_str(), "local");

        let local_w: Wrapper = serde_json::from_str(r#"{"banScope":"local"}"#).unwrap();
        assert_eq!(local_w.ban_scope, BanScope::Local);

        let global_w: Wrapper = serde_json::from_str(r#"{"banScope":"global"}"#).unwrap();
        assert_eq!(global_w.ban_scope, BanScope::Global);
        assert_eq!(global_w.ban_scope.as_str(), "global");

        assert!(serde_json::from_str::<Wrapper>(r#"{"banScope":"cluster"}"#).is_err());
        assert!(serde_json::from_str::<Wrapper>(r#"{"banScope":"GLOBAL"}"#).is_err());
    }

    #[test]
    fn parses_ban_durations_with_s_m_h_d() {
        assert_eq!(parse_ban_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_ban_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_ban_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(
            parse_ban_duration("1d").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_ban_duration("1d2h30m10s").unwrap(),
            Duration::from_secs(86_400 + 7200 + 1800 + 10)
        );
        for bad in [
            "",
            "0s",
            "10",
            "10w",
            "-5s",
            "abc",
            "200000000000000d",
            "11y",
        ] {
            assert!(parse_ban_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn compiles_comma_separated_rule_actions() {
        let action = RuleAction::compile(
            &["blockTraffic".into(), "banIP".into(), "banUser".into()],
            "10m",
            "2h",
        )
        .unwrap()
        .unwrap();
        assert!(action.block_traffic);
        assert!(action.ban_ip);
        assert!(action.ban_user);
        assert_eq!(action.ip_ban_duration, Duration::from_secs(600));
        assert_eq!(action.user_ban_duration, Duration::from_secs(7200));
        assert!(RuleAction::compile(&["unknownAction".into()], "", "").is_err());
    }

    #[test]
    fn ban_registry_blocks_and_expires() {
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let id = Uuid::new_v4();
        assert!(!reg.is_ip_banned(ip));
        assert!(!reg.is_user_banned("alice@example.com", id));

        reg.ban_ip(ip, Duration::from_secs(60));
        reg.ban_user("alice@example.com", id, Duration::from_secs(60));
        assert!(reg.is_ip_banned(ip));
        assert!(reg.is_user_banned("alice@example.com", Uuid::nil()));
        assert!(reg.is_user_banned("", id));
    }

    #[test]
    fn oversized_ban_durations_are_rejected_and_never_panic() {
        assert!(parse_ban_duration("99999999999999999s").is_err());
        assert!(parse_ban_duration("3651d").is_err());
        assert!(parse_ban_duration("3650d").is_ok());
        let reg = BanRegistry::new();
        let ip: IpAddr = "198.51.100.8".parse().unwrap();
        // Bypasses the parser: must clamp instead of panicking on Instant overflow.
        reg.ban_ip(ip, Duration::from_secs(u64::MAX / 2));
        reg.ban_user("a@test", Uuid::nil(), Duration::from_secs(u64::MAX / 2));
        assert!(reg.is_ip_banned(ip));
        assert!(reg.is_user_banned("a@test", Uuid::nil()));
    }

    #[test]
    fn empty_user_ban_is_ignored() {
        let reg = BanRegistry::new();
        reg.ban_user("", Uuid::nil(), Duration::from_secs(60));
        assert!(!reg.has_user_bans.load(Ordering::Acquire));
    }

    #[test]
    fn full_table_is_swept_at_once_and_flags_reset() {
        let reg = BanRegistry::new();
        let past = Instant::now();
        {
            let mut table = reg.write();
            for n in 0..MAX_BAN_ENTRIES as u32 {
                table.ips.insert(IpAddr::from(n.to_be_bytes()), past);
            }
            table.last_sweep = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(5));
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        reg.ban_ip(ip, Duration::from_secs(60));
        assert!(reg.is_ip_banned(ip), "expired entries must make room");
        assert_eq!(reg.read().ips.len(), 1);
        reg.clear();
        reg.ban_ip(ip, Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        reg.sweep_expired();
        assert!(!reg.has_ip_bans.load(Ordering::Acquire));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_canonicalized_in_ban_registry() {
        let reg = BanRegistry::new();
        let v4: IpAddr = "1.2.3.4".parse().unwrap();
        let v6_mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        reg.ban_ip(v6_mapped, Duration::from_secs(60));
        assert!(reg.is_ip_banned(v4));
        assert!(reg.is_ip_banned(v6_mapped));

        reg.clear();
        reg.ban_ip(v4, Duration::from_secs(60));
        assert!(reg.is_ip_banned(v6_mapped));
        assert!(reg.is_ip_banned(v4));
    }

    #[test]
    fn ban_user_deduplicates_shorter_duration_and_handles_full_table() {
        let reg = BanRegistry::new();
        reg.ban_user("dup@example.com", Uuid::nil(), Duration::from_secs(3600));
        let first_until = reg.read().emails["dup@example.com"];
        // Shorter duration must not overwrite or shorten the existing ban.
        reg.ban_user("dup@example.com", Uuid::nil(), Duration::from_secs(60));
        assert_eq!(reg.read().emails["dup@example.com"], first_until);

        // Full non-expired table drops new entries without panicking.
        let future = Instant::now() + Duration::from_secs(3600);
        {
            let mut table = reg.write();
            table.emails.clear();
            for n in 0..MAX_BAN_ENTRIES {
                table.emails.insert(format!("u{n}@test"), future);
            }
            table.last_sweep = Some(Instant::now());
        }
        reg.ban_user("overflow@test", Uuid::nil(), Duration::from_secs(60));
        assert!(!reg.is_user_banned("overflow@test", Uuid::nil()));
    }
}
