//! Process, Android `package_name`, and UID socket lookup and routing matcher.
//!
//! On Linux/Android, resolves a socket's `(local, remote)` tuple via
//! `/proc/net/{tcp,tcp6,udp,udp6}`, maps the socket inode to `/proc/<pid>` for
//! `comm`/`exe`/`cmdline`, and resolves Android UIDs via
//! `/data/system/packages.list`. On non-Linux platforms, lookup safely returns
//! `None` while all parsers and [`ProcessMatcher`] remain available.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use anyhow::Result;
use regex::RegexSet;
use serde::{Deserialize, Serialize};

/// Metadata about the local process owning a network connection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub package_name: Option<String>,
}

impl ProcessInfo {
    pub fn is_empty(&self) -> bool {
        self.process_name.is_none()
            && self.process_path.is_none()
            && self.uid.is_none()
            && self.package_name.is_none()
    }
}

/// Transport protocol for socket-to-process lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

/// Parsed entry from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcNetEntry {
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub uid: u32,
    pub inode: u64,
}

/// Looks up the owning local process for a socket on the current platform.
///
/// Returns `None` if the socket cannot be matched or on unsupported platforms.
#[cfg(target_os = "linux")]
pub fn lookup_process(
    proto: SocketProtocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcessInfo> {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let remote = remote.map(|r| SocketAddr::new(r.ip().to_canonical(), r.port()));

    let (path, ipv6) = match (proto, local.is_ipv6()) {
        (SocketProtocol::Tcp, false) => ("/proc/net/tcp", false),
        (SocketProtocol::Tcp, true) => ("/proc/net/tcp6", true),
        (SocketProtocol::Udp, false) => ("/proc/net/udp", false),
        (SocketProtocol::Udp, true) => ("/proc/net/udp6", true),
    };

    let entry = std::fs::read_to_string(path)
        .ok()
        .and_then(|content| find_proc_net_entry(&content, ipv6, local, remote))
        // Dual-stack IPv4 connections may appear in tcp6/udp6 as ::ffff:a.b.c.d.
        .or_else(|| {
            if !ipv6 {
                let fallback_path = match proto {
                    SocketProtocol::Tcp => "/proc/net/tcp6",
                    SocketProtocol::Udp => "/proc/net/udp6",
                };
                std::fs::read_to_string(fallback_path)
                    .ok()
                    .and_then(|content| find_proc_net_entry(&content, true, local, remote))
            } else {
                None
            }
        })?;

    let mut info = ProcessInfo {
        uid: Some(entry.uid),
        ..Default::default()
    };

    if entry.inode != 0
        && let Some(pid) = find_pid_by_socket_inode(entry.inode)
    {
        info.process_name = read_proc_comm(pid);
        info.process_path = read_proc_exe(pid).or_else(|| read_proc_cmdline_argv0(pid));
        if info.process_name.is_none()
            && let Some(path) = info.process_path.as_deref()
        {
            info.process_name = Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned);
        }
    }

    info.package_name = lookup_cached_package(entry.uid);

    Some(info)
}

#[cfg(target_os = "linux")]
struct PackagesCache {
    mtime: Option<std::time::SystemTime>,
    packages: HashMap<u32, String>,
}

#[cfg(target_os = "linux")]
fn lookup_cached_package(uid: u32) -> Option<String> {
    use std::sync::{OnceLock, RwLock};
    const PATH: &str = "/data/system/packages.list";
    static CACHE: OnceLock<RwLock<PackagesCache>> = OnceLock::new();

    let mtime = std::fs::metadata(PATH).ok()?.modified().ok();
    let lock = CACHE.get_or_init(|| {
        RwLock::new(PackagesCache {
            mtime: None,
            packages: HashMap::new(),
        })
    });

    if let Ok(guard) = lock.read()
        && mtime.is_some()
        && guard.mtime == mtime
    {
        return lookup_package_for_uid(&guard.packages, uid);
    }

    let content = std::fs::read_to_string(PATH).ok()?;
    let packages = parse_packages_list(&content);
    let result = lookup_package_for_uid(&packages, uid);
    if let Ok(mut guard) = lock.write() {
        guard.mtime = mtime;
        guard.packages = packages;
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn lookup_process(
    _proto: SocketProtocol,
    _local: SocketAddr,
    _remote: Option<SocketAddr>,
) -> Option<ProcessInfo> {
    None
}

#[cfg(target_os = "linux")]
fn find_pid_by_socket_inode(inode: u64) -> Option<u32> {
    let target = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path())
                && link.to_str() == Some(target.as_str())
            {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_proc_comm(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(target_os = "linux")]
fn read_proc_exe(pid: u32) -> Option<String> {
    let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    link.to_str().map(str::to_owned)
}

#[cfg(target_os = "linux")]
fn read_proc_cmdline_argv0(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv0 = bytes.split(|&b| b == 0).next()?;
    let s = std::str::from_utf8(argv0).ok()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

/// Parses a single data line from `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn parse_proc_net_line(line: &str, ipv6: bool) -> Option<ProcNetEntry> {
    let mut cols = line.split_whitespace();
    let slot = cols.next()?;
    if !slot.ends_with(':') {
        return None;
    }
    let local_tok = cols.next()?;
    let remote_tok = cols.next()?;
    let uid_tok = cols.nth(4)?;
    let inode_tok = cols.nth(1)?;
    let local_addr = parse_proc_net_addr(local_tok, ipv6)?;
    let remote_addr = parse_proc_net_addr(remote_tok, ipv6)?;
    let uid = uid_tok.parse::<u32>().ok()?;
    let inode = inode_tok.parse::<u64>().ok()?;
    Some(ProcNetEntry {
        local_addr,
        remote_addr,
        uid,
        inode,
    })
}

fn parse_proc_net_addr(token: &str, ipv6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        // `/proc/net/tcp` prints IPv4 addresses as a host-endian 32-bit hex word.
        let octets = raw.to_ne_bytes();
        let ip = Ipv4Addr::from(octets);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let ip = Ipv6Addr::from(octets).to_canonical();
        Some(SocketAddr::new(ip, port))
    }
}

/// Finds the best matching entry in `/proc/net/{tcp,tcp6,udp,udp6}` content.
///
/// Prefers an exact `(local, remote)` match; for unconnected UDP sockets (or
/// when `remote` is `None`), falls back to matching `local` (or `0.0.0.0:<port>`
/// / `[::]:<port>`).
pub fn find_proc_net_entry(
    content: &str,
    ipv6: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcNetEntry> {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let remote = remote.map(|r| SocketAddr::new(r.ip().to_canonical(), r.port()));
    let mut fallback: Option<ProcNetEntry> = None;

    for line in content.lines().skip(1) {
        let Some(entry) = parse_proc_net_line(line, ipv6) else {
            continue;
        };
        if entry.local_addr == local {
            if let Some(rem) = remote {
                if entry.remote_addr == rem {
                    return Some(entry);
                }
                if entry.remote_addr.port() == 0 && entry.remote_addr.ip().is_unspecified() {
                    fallback = Some(entry);
                }
            } else {
                return Some(entry);
            }
        } else if entry.local_addr.port() == local.port()
            && entry.local_addr.ip().is_unspecified()
            && fallback.is_none()
        {
            fallback = Some(entry);
        }
    }
    fallback
}

/// Parses Android `/data/system/packages.list` into a `uid -> package_name` map.
///
/// Each line has the format:
/// `<package_name> <uid> <debuggable> <data_dir> <seinfo> ...`
pub fn parse_packages_list(content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pkg), Some(uid_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.entry(uid).or_insert_with(|| pkg.to_owned());
        }
    }
    map
}

/// Resolves an Android UID to a package name, normalizing multi-user UIDs
/// (`uid % 100_000`) when an exact match is not present.
pub fn lookup_package_for_uid(packages: &HashMap<u32, String>, uid: u32) -> Option<String> {
    const PER_USER_RANGE: u32 = 100_000;
    packages
        .get(&uid)
        .or_else(|| packages.get(&(uid % PER_USER_RANGE)))
        .cloned()
}

/// Serializable routing rule configuration for process/package/UID matching.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMatchConfig {
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub package_name: Vec<String>,
    #[serde(default)]
    pub uid: Vec<u32>,
}

/// Compiled matcher for routing rules filtering on `process_name`,
/// `package_name`, and/or `uid`.
#[derive(Clone, Debug, Default)]
pub struct ProcessMatcher {
    process_names: HashSet<String>,
    process_regexes: Option<RegexSet>,
    package_names: HashSet<String>,
    package_regexes: Option<RegexSet>,
    uids: HashSet<u32>,
}

impl ProcessMatcher {
    /// Compiles a matcher from raw `process_name`, `package_name`, and `uid`
    /// lists. Entries prefixed with `regexp:` are compiled as regular
    /// expressions.
    pub fn compile(
        process_names: Vec<String>,
        package_names: Vec<String>,
        uids: Vec<u32>,
    ) -> Result<Self> {
        let (proc_exact, proc_re) = split_exact_and_regex(process_names, true)?;
        let (pkg_exact, pkg_re) = split_exact_and_regex(package_names, false)?;
        let uids: HashSet<u32> = uids.into_iter().collect();
        Ok(Self {
            process_names: proc_exact,
            process_regexes: proc_re,
            package_names: pkg_exact,
            package_regexes: pkg_re,
            uids,
        })
    }

    pub fn from_config(config: ProcessMatchConfig) -> Result<Self> {
        Self::compile(config.process_name, config.package_name, config.uid)
    }

    pub fn is_empty(&self) -> bool {
        self.process_names.is_empty()
            && self.process_regexes.is_none()
            && self.package_names.is_empty()
            && self.package_regexes.is_none()
            && self.uids.is_empty()
    }

    /// Returns `true` if `info` satisfies every configured criterion in this
    /// matcher (logical AND across non-empty fields, logical OR within each
    /// field).
    pub fn matches(&self, info: &ProcessInfo) -> bool {
        if !self.process_names.is_empty() || self.process_regexes.is_some() {
            let mut matched = false;
            if let Some(name) = info.process_name.as_deref()
                && self.matches_process_str(name)
            {
                matched = true;
            }
            if !matched
                && let Some(path) = info.process_path.as_deref()
            {
                if self.matches_process_str(path) {
                    matched = true;
                } else if let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
                    && self.matches_process_str(base)
                {
                    matched = true;
                }
            }
            if !matched {
                return false;
            }
        }

        if !self.package_names.is_empty() || self.package_regexes.is_some() {
            let Some(pkg) = info.package_name.as_deref() else {
                return false;
            };
            let matched = self.package_names.contains(pkg)
                || self
                    .package_regexes
                    .as_ref()
                    .is_some_and(|re| re.is_match(pkg));
            if !matched {
                return false;
            }
        }

        if !self.uids.is_empty() {
            let Some(uid) = info.uid else {
                return false;
            };
            if !self.uids.contains(&uid) {
                return false;
            }
        }

        true
    }

    fn matches_process_str(&self, value: &str) -> bool {
        self.process_names.contains(&value.to_ascii_lowercase())
            || self
                .process_regexes
                .as_ref()
                .is_some_and(|re| re.is_match(value))
    }
}

fn split_exact_and_regex(
    items: Vec<String>,
    lowercase_exact: bool,
) -> Result<(HashSet<String>, Option<RegexSet>)> {
    let mut exact = HashSet::new();
    let mut patterns = Vec::new();
    for item in items.into_iter().filter(|s| !s.is_empty()) {
        if let Some(pat) = item.strip_prefix("regexp:") {
            patterns.push(pat.to_owned());
        } else if lowercase_exact {
            exact.insert(item.to_ascii_lowercase());
        } else {
            exact.insert(item);
        }
    }
    let regexes = (!patterns.is_empty())
        .then(|| RegexSet::new(&patterns))
        .transpose()?;
    Ok((exact, regexes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_v4_lines() {
        // On little-endian hosts, 127.0.0.1 is 0100007F; 1.1.1.1 is 01010101.
        let local_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let remote_hex = format!("{:08X}", u32::from_ne_bytes([1, 1, 1, 1]));
        let content = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {local_hex}:D431 {remote_hex}:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 00000000\n"
        );
        let entry = find_proc_net_entry(
            &content,
            false,
            "127.0.0.1:54321".parse().unwrap(),
            Some("1.1.1.1:443".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(entry.local_addr, "127.0.0.1:54321".parse().unwrap());
        assert_eq!(entry.remote_addr, "1.1.1.1:443".parse().unwrap());
        assert_eq!(entry.uid, 1000);
        assert_eq!(entry.inode, 54321);
    }

    #[test]
    fn parses_proc_net_tcp6_lines() {
        // ::1 in four 32-bit host-endian words.
        let ip6: Ipv6Addr = "::1".parse().unwrap();
        let oct = ip6.octets();
        let mut hex = String::new();
        for i in 0..4 {
            let w = u32::from_ne_bytes([oct[i * 4], oct[i * 4 + 1], oct[i * 4 + 2], oct[i * 4 + 3]]);
            hex.push_str(&format!("{w:08X}"));
        }
        let line = format!(
            "   0: {hex}:1F90 {hex}:0050 01 00000000:00000000 00:00000000 00000000 10123        0 98765"
        );
        let entry = parse_proc_net_line(&line, true).unwrap();
        assert_eq!(entry.local_addr, "[::1]:8080".parse().unwrap());
        assert_eq!(entry.remote_addr, "[::1]:80".parse().unwrap());
        assert_eq!(entry.uid, 10123);
        assert_eq!(entry.inode, 98765);
    }

    #[test]
    fn parses_android_packages_list_and_multiuser_uid() {
        let content = "\
com.android.chrome 10123 0 /data/user/0/com.android.chrome default:targetSdkVersion=34 none 0 1
org.telegram.messenger 10145 0 /data/user/0/org.telegram.messenger default none 0 1
";
        let map = parse_packages_list(content);
        assert_eq!(
            lookup_package_for_uid(&map, 10123).as_deref(),
            Some("com.android.chrome")
        );
        // Work profile / secondary user UID (user 10 -> 10 * 100_000 + 10145).
        assert_eq!(
            lookup_package_for_uid(&map, 1_010_145).as_deref(),
            Some("org.telegram.messenger")
        );
        assert_eq!(lookup_package_for_uid(&map, 99999), None);
    }

    #[test]
    fn process_matcher_matches_name_path_package_uid_and_regex() {
        let matcher = ProcessMatcher::compile(
            vec!["curl".into(), "regexp:^python3\\.[0-9]+$".into()],
            vec!["com.android.chrome".into()],
            vec![10123],
        )
        .unwrap();

        let exact_ok = ProcessInfo {
            process_name: Some("CURL".into()),
            process_path: Some("/usr/bin/curl".into()),
            uid: Some(10123),
            package_name: Some("com.android.chrome".into()),
        };
        assert!(matcher.matches(&exact_ok));

        let regex_via_path = ProcessInfo {
            process_name: None,
            process_path: Some("/usr/bin/python3.12".into()),
            uid: Some(10123),
            package_name: Some("com.android.chrome".into()),
        };
        assert!(matcher.matches(&regex_via_path));

        // Wrong UID fails AND check.
        let wrong_uid = ProcessInfo {
            uid: Some(1000),
            ..exact_ok.clone()
        };
        assert!(!matcher.matches(&wrong_uid));

        // Missing package fails AND check.
        let missing_pkg = ProcessInfo {
            package_name: None,
            ..exact_ok
        };
        assert!(!matcher.matches(&missing_pkg));

        // Empty matcher matches everything.
        let empty = ProcessMatcher::default();
        assert!(empty.is_empty());
        assert!(empty.matches(&ProcessInfo::default()));
    }
}
