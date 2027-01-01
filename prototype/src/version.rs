//! Identity of this binary: the Xray version it follows and the build of the core itself.
//!
//! The crate version tracks Xray (`26.11.10`) and stayed the same across builds
//! v36..v41, so on its own it cannot tell two cores apart. The build comes from
//! `build.rs` (`XRUST_BUILD`, else `git describe`): `v41`, `v41-20-g37cc219`,
//! `v41-dirty`.

/// Xray version the core is compatible with (the crate version).
pub const XRAY: &str = env!("CARGO_PKG_VERSION");
/// Build of the core: release tag, commits since it and the short hash.
pub const BUILD: &str = env!("XRUST_BUILD");
/// Short commit hash the binary was built from.
pub const COMMIT: &str = env!("XRUST_COMMIT");
/// `rustc` version used for the build.
pub const RUSTC: &str = env!("XRUST_RUSTC");
/// `os/arch` the binary was built for.
pub const TARGET: &str = env!("XRUST_TARGET");

/// Longest build tag kept in the semver pre-release.
const MAX_TAG: usize = 64;

/// `build` as a semver pre-release tail that survives `semver.coerce`.
///
/// Only `[0-9A-Za-z.-]` is kept (anything else becomes `-`), empty identifiers
/// are dropped and numeric identifiers lose their leading zeros: semver stops
/// the pre-release at an identifier like `042`, which would cut the tag.
fn semver_tag(build: &str) -> String {
    let cleaned: String = build
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut tag = String::new();
    for part in cleaned.split('.').filter(|part| !part.is_empty()) {
        let part = if part.bytes().all(|b| b.is_ascii_digit()) {
            let trimmed = part.trim_start_matches('0');
            if trimmed.is_empty() { "0" } else { trimmed }
        } else {
            part
        };
        if tag.len() + part.len() + 1 > MAX_TAG {
            break;
        }
        if !tag.is_empty() {
            tag.push('.');
        }
        tag.push_str(part);
    }
    if tag.is_empty() {
        tag.push_str("unknown");
    }
    tag
}

/// `xrust-v45`: the core name and build tag without the Xray compatibility
/// prefix or commit hash (when built from a release tag like `v45`).
///
/// This is what Remnawave Node, gRPC, and the first line of `xrust version`
/// report as the core version.
pub fn core_version() -> String {
    core_version_for(BUILD)
}

fn core_version_for(build: &str) -> String {
    let trimmed = build.trim();
    let without_prefix = trimmed.strip_prefix("xrust-").unwrap_or(trimmed);
    format!("xrust-{}", semver_tag(without_prefix))
}

/// `XRUST Core xrust-v45 (build v45)`: short core identity used in the start
/// message and as the prefix of `xrust version`.
pub fn short() -> String {
    format!("XRUST Core {} (build {BUILD})", core_version())
}

/// Detailed `xrust version` banner, keeping the Xray compatibility version and
/// build/commit identifiers alongside `core_version()`.
pub fn banner() -> String {
    format!(
        "{} (Xray-core {XRAY} compatible, Rust native core) {COMMIT} (rustc {RUSTC} {TARGET})",
        short()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tag_formats_as_xrust_v_n() {
        for (build, expected) in [
            ("v45", "xrust-v45"),
            ("v46", "xrust-v46"),
            ("v47", "xrust-v47"),
            ("xrust-v45", "xrust-v45"),
            ("v45-20-g37cc219", "xrust-v45-20-g37cc219"),
            ("v45-dirty", "xrust-v45-dirty"),
            ("v45-20-g37cc219-dirty", "xrust-v45-20-g37cc219-dirty"),
            ("unknown", "xrust-unknown"),
            ("37cc219", "xrust-37cc219"),
            ("v45+local build", "xrust-v45-local-build"),
            ("1.042.0", "xrust-1.42.0"),
            ("..", "xrust-unknown"),
            ("", "xrust-unknown"),
        ] {
            let actual = core_version_for(build);
            assert_eq!(actual, expected, "{build}");
            assert!(!actual.contains(XRAY), "{actual}");
        }
    }

    #[test]
    fn core_version_has_xrust_prefix_without_xray_compat() {
        let ver = core_version();
        assert!(ver.starts_with("xrust-"), "{ver}");
        assert!(!ver.contains(XRAY), "{ver}");
    }

    #[test]
    fn banner_keeps_xray_compat_and_build_info() {
        let short = short();
        let banner = banner();
        assert!(short.contains(&core_version()), "{short}");
        assert!(short.contains(&format!("build {BUILD})")), "{short}");
        assert!(!BUILD.is_empty() && !COMMIT.is_empty());
        // install.py and xrust-updater.sh recognise the core by these words.
        assert!(banner.starts_with("XRUST Core "), "{banner}");
        assert!(banner.contains(&core_version()), "{banner}");
        assert!(
            banner.contains("XRUST") && banner.contains("Rust"),
            "{banner}"
        );
        assert!(banner.contains(XRAY), "{banner}");
        assert!(banner.contains(COMMIT), "{banner}");
        assert!(banner.contains(RUSTC), "{banner}");
        assert!(banner.contains(TARGET), "{banner}");
    }
}
