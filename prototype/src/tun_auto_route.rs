//! Cross-platform desktop TUN `auto_route` manager.
//!
//! Generates and executes OS-specific interface configuration and routing
//! commands for Linux (`ip`), macOS (`ifconfig` / `route`), and Windows
//! (`netsh` / `route`). The plan generators ([`plan_linux`], [`plan_macos`],
//! [`plan_windows`]) are pure functions so they can be unit-tested on any host
//! OS without invoking privileged system commands.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

const DEFAULT_INTERFACE_NAME: &str = "xrust0";
const DEFAULT_MTU: u16 = 1500;
const MIN_MTU: u16 = 576;
const LINUX_ROUTE_TABLE: u32 = 2022;
const LINUX_EXCLUDE_RULE_PREF: u32 = 9000;
const LINUX_TUN_RULE_PREF: u32 = 9010;

fn default_interface_name() -> String {
    DEFAULT_INTERFACE_NAME.to_owned()
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_true() -> bool {
    true
}

/// Configuration for automatic desktop TUN interface and route management.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoRouteConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interface_name")]
    pub interface_name: String,
    #[serde(default)]
    pub inet4_address: Option<Ipv4Net>,
    #[serde(default)]
    pub inet6_address: Option<Ipv6Net>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,
    #[serde(default)]
    pub exclude_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub include_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub dns_servers: Vec<IpAddr>,
}

impl Default for AutoRouteConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_name: default_interface_name(),
            inet4_address: None,
            inet6_address: None,
            mtu: default_mtu(),
            strict_route: false,
            auto_detect_interface: true,
            exclude_cidrs: Vec::new(),
            include_cidrs: Vec::new(),
            dns_servers: Vec::new(),
        }
    }
}

impl AutoRouteConfig {
    /// Validates configuration invariants before generating or applying routes.
    pub fn validate(&self) -> Result<()> {
        let name = self.interface_name.trim();
        ensure!(
            !name.is_empty()
                && name.len() <= 15
                && !name.contains('\0')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
            "invalid tun interface name: {:?}",
            self.interface_name
        );
        ensure!(
            self.mtu >= MIN_MTU,
            "tun mtu must be at least {MIN_MTU}, got {}",
            self.mtu
        );
        ensure!(
            self.inet4_address.is_some() || self.inet6_address.is_some(),
            "auto_route requires at least one of inet4Address or inet6Address"
        );
        if let Some(v4) = self.inet4_address {
            ensure!(
                !v4.addr().is_unspecified(),
                "inet4Address must not be unspecified: {v4}"
            );
        }
        if let Some(v6) = self.inet6_address {
            ensure!(
                !v6.addr().is_unspecified(),
                "inet6Address must not be unspecified: {v6}"
            );
        }
        Ok(())
    }
}

/// A single OS command to execute as part of route setup or teardown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl RouteCommand {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

/// Ordered setup and teardown command lists for applying `auto_route`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoRoutePlan {
    pub setup: Vec<RouteCommand>,
    pub teardown: Vec<RouteCommand>,
}

/// Generates Linux `ip` address, link, route, and policy-routing commands.
pub fn plan_linux(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    let mut setup = Vec::new();
    let mut teardown = Vec::new();
    let iface = cfg.interface_name.as_str();
    let table = LINUX_ROUTE_TABLE.to_string();
    let exclude_pref = LINUX_EXCLUDE_RULE_PREF.to_string();
    let tun_pref = LINUX_TUN_RULE_PREF.to_string();

    if let Some(v4) = cfg.inet4_address {
        setup.push(RouteCommand::new(
            "ip",
            ["addr", "add", &v4.to_string(), "dev", iface],
        ));
        teardown.push(RouteCommand::new(
            "ip",
            ["addr", "del", &v4.to_string(), "dev", iface],
        ));
    }

    if let Some(v6) = cfg.inet6_address {
        setup.push(RouteCommand::new(
            "ip",
            ["-6", "addr", "add", &v6.to_string(), "dev", iface],
        ));
        teardown.push(RouteCommand::new(
            "ip",
            ["-6", "addr", "del", &v6.to_string(), "dev", iface],
        ));
    }

    setup.push(RouteCommand::new(
        "ip",
        [
            "link",
            "set",
            "dev",
            iface,
            "mtu",
            &cfg.mtu.to_string(),
            "up",
        ],
    ));
    teardown.push(RouteCommand::new("ip", ["link", "set", "dev", iface, "down"]));

    // Exclude CIDRs bypass the TUN policy table by looking up `main` first.
    for cidr in &cfg.exclude_cidrs {
        let family = match cidr {
            IpNet::V4(_) if cfg.inet4_address.is_some() => "-4",
            IpNet::V6(_) if cfg.inet6_address.is_some() => "-6",
            _ => continue,
        };
        let cidr_s = cidr.to_string();
        setup.push(RouteCommand::new(
            "ip",
            [
                family,
                "rule",
                "add",
                "to",
                &cidr_s,
                "lookup",
                "main",
                "pref",
                &exclude_pref,
            ],
        ));
        teardown.push(RouteCommand::new(
            "ip",
            [
                family,
                "rule",
                "del",
                "to",
                &cidr_s,
                "lookup",
                "main",
                "pref",
                &exclude_pref,
            ],
        ));
    }

    if cfg.inet4_address.is_some() {
        let v4_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(net.to_string()),
                IpNet::V6(_) => None,
            })
            .collect();

        if v4_includes.is_empty() {
            setup.push(RouteCommand::new(
                "ip",
                [
                    "-4", "route", "add", "default", "dev", iface, "table", &table,
                ],
            ));
            teardown.push(RouteCommand::new(
                "ip",
                [
                    "-4", "route", "del", "default", "dev", iface, "table", &table,
                ],
            ));
        } else {
            for net in &v4_includes {
                setup.push(RouteCommand::new(
                    "ip",
                    ["-4", "route", "add", net, "dev", iface, "table", &table],
                ));
                teardown.push(RouteCommand::new(
                    "ip",
                    ["-4", "route", "del", net, "dev", iface, "table", &table],
                ));
            }
        }

        setup.push(RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "add",
                "from",
                "all",
                "lookup",
                &table,
                "pref",
                &tun_pref,
            ],
        ));
        teardown.push(RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "del",
                "from",
                "all",
                "lookup",
                &table,
                "pref",
                &tun_pref,
            ],
        ));
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        if v6_includes.is_empty() {
            setup.push(RouteCommand::new(
                "ip",
                [
                    "-6", "route", "add", "default", "dev", iface, "table", &table,
                ],
            ));
            teardown.push(RouteCommand::new(
                "ip",
                [
                    "-6", "route", "del", "default", "dev", iface, "table", &table,
                ],
            ));
        } else {
            for net in &v6_includes {
                setup.push(RouteCommand::new(
                    "ip",
                    ["-6", "route", "add", net, "dev", iface, "table", &table],
                ));
                teardown.push(RouteCommand::new(
                    "ip",
                    ["-6", "route", "del", net, "dev", iface, "table", &table],
                ));
            }
        }

        setup.push(RouteCommand::new(
            "ip",
            [
                "-6",
                "rule",
                "add",
                "from",
                "all",
                "lookup",
                &table,
                "pref",
                &tun_pref,
            ],
        ));
        teardown.push(RouteCommand::new(
            "ip",
            [
                "-6",
                "rule",
                "del",
                "from",
                "all",
                "lookup",
                &table,
                "pref",
                &tun_pref,
            ],
        ));
    }

    // Reverse teardown so rules and routes are removed before the interface goes down.
    teardown.reverse();
    AutoRoutePlan { setup, teardown }
}

/// Generates macOS `ifconfig` and `route` commands for a `utun` interface.
pub fn plan_macos(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    let mut setup = Vec::new();
    let mut teardown = Vec::new();
    let iface = cfg.interface_name.as_str();
    let mtu_s = cfg.mtu.to_string();

    if let Some(v4) = cfg.inet4_address {
        let addr = v4.addr().to_string();
        let netmask = v4.netmask().to_string();
        setup.push(RouteCommand::new(
            "ifconfig",
            [
                iface, "inet", &addr, &addr, "netmask", &netmask, "mtu", &mtu_s, "up",
            ],
        ));
    }

    if let Some(v6) = cfg.inet6_address {
        let cidr = v6.to_string();
        setup.push(RouteCommand::new(
            "ifconfig",
            [iface, "inet6", &cidr, "mtu", &mtu_s, "up"],
        ));
    }

    teardown.push(RouteCommand::new("ifconfig", [iface, "down"]));

    // Bypass routes for exclude_cidrs.
    for cidr in &cfg.exclude_cidrs {
        match cidr {
            IpNet::V4(net) if cfg.inet4_address.is_some() => {
                let net_s = net.to_string();
                setup.push(RouteCommand::new(
                    "route",
                    ["-n", "add", "-net", &net_s, "default"],
                ));
                teardown.push(RouteCommand::new(
                    "route",
                    ["-n", "delete", "-net", &net_s],
                ));
            }
            IpNet::V6(net) if cfg.inet6_address.is_some() => {
                let net_s = net.to_string();
                setup.push(RouteCommand::new(
                    "route",
                    ["-n", "add", "-inet6", "-net", &net_s, "default"],
                ));
                teardown.push(RouteCommand::new(
                    "route",
                    ["-n", "delete", "-inet6", "-net", &net_s],
                ));
            }
            _ => {}
        }
    }

    if cfg.inet4_address.is_some() {
        let v4_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(net.to_string()),
                IpNet::V6(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v4_includes.is_empty() {
            vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]
        } else {
            v4_includes
        };

        for net in &targets {
            setup.push(RouteCommand::new(
                "route",
                ["-n", "add", "-net", net, "-interface", iface],
            ));
            teardown.push(RouteCommand::new(
                "route",
                ["-n", "delete", "-net", net, "-interface", iface],
            ));
        }
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v6_includes.is_empty() {
            vec!["::/1".to_owned(), "8000::/1".to_owned()]
        } else {
            v6_includes
        };

        for net in &targets {
            setup.push(RouteCommand::new(
                "route",
                ["-n", "add", "-inet6", "-net", net, "-interface", iface],
            ));
            teardown.push(RouteCommand::new(
                "route",
                ["-n", "delete", "-inet6", "-net", net, "-interface", iface],
            ));
        }
    }

    teardown.reverse();
    AutoRoutePlan { setup, teardown }
}

/// Generates Windows `netsh` and `route` commands for a Wintun interface.
pub fn plan_windows(cfg: &AutoRouteConfig) -> AutoRoutePlan {
    let mut setup = Vec::new();
    let mut teardown = Vec::new();
    let iface = cfg.interface_name.as_str();
    let mtu_arg = format!("mtu={}", cfg.mtu);
    let name_arg = format!("name={iface}");

    if let Some(v4) = cfg.inet4_address {
        let addr = v4.addr().to_string();
        let mask = v4.netmask().to_string();
        setup.push(RouteCommand::new(
            "netsh",
            [
                "interface",
                "ip",
                "set",
                "address",
                &name_arg,
                "static",
                &addr,
                &mask,
            ],
        ));
        setup.push(RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "set",
                "subinterface",
                iface,
                &mtu_arg,
                "store=active",
            ],
        ));
        teardown.push(RouteCommand::new(
            "netsh",
            ["interface", "ip", "set", "address", &name_arg, "dhcp"],
        ));
    }

    if let Some(v6) = cfg.inet6_address {
        let iface_arg = format!("interface={iface}");
        let addr_arg = format!("address={v6}");
        setup.push(RouteCommand::new(
            "netsh",
            ["interface", "ipv6", "set", "address", &iface_arg, &addr_arg],
        ));
        setup.push(RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "set",
                "subinterface",
                iface,
                &mtu_arg,
                "store=active",
            ],
        ));
        teardown.push(RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv6",
                "delete",
                "address",
                &iface_arg,
                &addr_arg,
            ],
        ));
    }

    // Configure IPv4 DNS servers if provided.
    let v4_dns: Vec<String> = cfg
        .dns_servers
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4.to_string()),
            IpAddr::V6(_) => None,
        })
        .collect();
    if let Some((first, rest)) = v4_dns.split_first() {
        setup.push(RouteCommand::new(
            "netsh",
            ["interface", "ip", "set", "dns", &name_arg, "static", first],
        ));
        for dns in rest {
            setup.push(RouteCommand::new(
                "netsh",
                ["interface", "ip", "add", "dns", &name_arg, dns],
            ));
        }
        teardown.push(RouteCommand::new(
            "netsh",
            ["interface", "ip", "set", "dns", &name_arg, "dhcp"],
        ));
    }

    if let Some(v4) = cfg.inet4_address {
        let gw = v4.addr().to_string();
        let v4_includes: Vec<Ipv4Net> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V4(net) => Some(*net),
                IpNet::V6(_) => None,
            })
            .collect();

        if v4_includes.is_empty() {
            for (dest, mask) in [("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")] {
                setup.push(RouteCommand::new(
                    "route",
                    ["add", dest, "mask", mask, &gw],
                ));
                teardown.push(RouteCommand::new(
                    "route",
                    ["delete", dest, "mask", mask, &gw],
                ));
            }
        } else {
            for net in v4_includes {
                let dest = net.network().to_string();
                let mask = net.netmask().to_string();
                setup.push(RouteCommand::new(
                    "route",
                    ["add", &dest, "mask", &mask, &gw],
                ));
                teardown.push(RouteCommand::new(
                    "route",
                    ["delete", &dest, "mask", &mask, &gw],
                ));
            }
        }
    }

    if cfg.inet6_address.is_some() {
        let v6_includes: Vec<String> = cfg
            .include_cidrs
            .iter()
            .filter_map(|c| match c {
                IpNet::V6(net) => Some(net.to_string()),
                IpNet::V4(_) => None,
            })
            .collect();

        let targets: Vec<String> = if v6_includes.is_empty() {
            vec!["::/1".to_owned(), "8000::/1".to_owned()]
        } else {
            v6_includes
        };

        for net in &targets {
            setup.push(RouteCommand::new(
                "netsh",
                ["interface", "ipv6", "add", "route", net, iface],
            ));
            teardown.push(RouteCommand::new(
                "netsh",
                ["interface", "ipv6", "delete", "route", net, iface],
            ));
        }
    }

    teardown.reverse();
    AutoRoutePlan { setup, teardown }
}

/// Manages applying and cleaning up OS-level TUN routes with RAII teardown on drop.
pub struct AutoRouteManager {
    config: AutoRouteConfig,
    applied: bool,
    applied_plan: Option<AutoRoutePlan>,
}

impl AutoRouteManager {
    pub fn new(config: AutoRouteConfig) -> Self {
        Self {
            config,
            applied: false,
            applied_plan: None,
        }
    }

    pub fn config(&self) -> &AutoRouteConfig {
        &self.config
    }

    pub fn is_applied(&self) -> bool {
        self.applied
    }

    /// Generates the [`AutoRoutePlan`] for the current target operating system.
    pub fn plan(&self) -> AutoRoutePlan {
        #[cfg(target_os = "linux")]
        {
            plan_linux(&self.config)
        }
        #[cfg(target_os = "macos")]
        {
            plan_macos(&self.config)
        }
        #[cfg(target_os = "windows")]
        {
            plan_windows(&self.config)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            AutoRoutePlan::default()
        }
    }

    /// Validates the configuration and applies the platform's setup commands.
    ///
    /// If any setup command fails, best-effort teardown is executed before
    /// returning the error.
    pub fn apply(&mut self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        self.config.validate()?;
        let plan = self.plan();
        for cmd in &plan.setup {
            if let Err(err) = run_route_command(cmd) {
                for teardown_cmd in &plan.teardown {
                    let _ = run_route_command(teardown_cmd);
                }
                return Err(err);
            }
        }
        self.applied = true;
        self.applied_plan = Some(plan);
        Ok(())
    }

    /// Executes the teardown commands if routes were previously applied.
    pub fn cleanup(&mut self) -> Result<()> {
        if !self.applied {
            return Ok(());
        }
        let plan = self.applied_plan.take().unwrap_or_else(|| self.plan());
        let mut first_err: Option<anyhow::Error> = None;
        for cmd in &plan.teardown {
            if let Err(err) = run_route_command(cmd) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        self.applied = false;
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for AutoRouteManager {
    fn drop(&mut self) {
        if self.applied {
            let _ = self.cleanup();
        }
    }
}

fn run_route_command(cmd: &RouteCommand) -> Result<()> {
    let output = Command::new(&cmd.program)
        .args(&cmd.args)
        .output()
        .with_context(|| format!("failed to execute {} {:?}", cmd.program, cmd.args))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{} {:?} exited with {}: {}",
            cmd.program,
            cmd.args,
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AutoRouteConfig {
        AutoRouteConfig {
            enabled: true,
            interface_name: "utun9".to_owned(),
            inet4_address: Some("198.18.0.1/30".parse().unwrap()),
            inet6_address: Some("fdfe:dcba:9876::1/126".parse().unwrap()),
            mtu: 1500,
            strict_route: true,
            auto_detect_interface: true,
            exclude_cidrs: vec!["192.168.0.0/16".parse().unwrap()],
            include_cidrs: Vec::new(),
            dns_servers: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        }
    }

    #[test]
    fn validate_accepts_valid_config() {
        assert!(sample_config().validate().is_ok());
    }

    #[test]
    fn validate_rejects_bad_interface_name_and_mtu_and_missing_addr() {
        let mut cfg = sample_config();
        cfg.interface_name = "".to_owned();
        assert!(cfg.validate().is_err());

        cfg.interface_name = "interface_name_too_long_16".to_owned();
        assert!(cfg.validate().is_err());

        cfg.interface_name = "bad iface".to_owned();
        assert!(cfg.validate().is_err());

        let mut cfg = sample_config();
        cfg.mtu = 500;
        assert!(cfg.validate().is_err());

        let mut cfg = sample_config();
        cfg.inet4_address = None;
        cfg.inet6_address = None;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn plan_linux_generates_addr_link_route_and_policy_rules() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        let plan = plan_linux(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            ["addr", "add", "198.18.0.1/30", "dev", "xrust0"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            ["link", "set", "dev", "xrust0", "mtu", "1500", "up"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "route",
                "add",
                "default",
                "dev",
                "xrust0",
                "table",
                "2022"
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "ip",
            [
                "-4",
                "rule",
                "add",
                "to",
                "192.168.0.0/16",
                "lookup",
                "main",
                "pref",
                "9000"
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "ip",
            ["link", "set", "dev", "xrust0", "down"],
        )));
        assert_eq!(plan.setup.len(), plan.teardown.len());
    }

    #[test]
    fn plan_macos_generates_ifconfig_and_route_commands() {
        let cfg = sample_config();
        let plan = plan_macos(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "ifconfig",
            [
                "utun9",
                "inet",
                "198.18.0.1",
                "198.18.0.1",
                "netmask",
                "255.255.255.252",
                "mtu",
                "1500",
                "up",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "0.0.0.0/1", "-interface", "utun9"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "128.0.0.0/1", "-interface", "utun9"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["-n", "add", "-net", "192.168.0.0/16", "default"],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["-n", "delete", "-net", "0.0.0.0/1", "-interface", "utun9"],
        )));
        assert!(plan.teardown.last() == Some(&RouteCommand::new("ifconfig", ["utun9", "down"])));
    }

    #[test]
    fn plan_windows_generates_netsh_and_route_commands() {
        let mut cfg = sample_config();
        cfg.interface_name = "xrust0".to_owned();
        let plan = plan_windows(&cfg);

        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ip",
                "set",
                "address",
                "name=xrust0",
                "static",
                "198.18.0.1",
                "255.255.255.252",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ipv4",
                "set",
                "subinterface",
                "xrust0",
                "mtu=1500",
                "store=active",
            ],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "route",
            ["add", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.1"],
        )));
        assert!(plan.setup.contains(&RouteCommand::new(
            "netsh",
            [
                "interface",
                "ip",
                "set",
                "dns",
                "name=xrust0",
                "static",
                "1.1.1.1"
            ],
        )));
        assert!(plan.teardown.contains(&RouteCommand::new(
            "route",
            ["delete", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.1"],
        )));
    }

    #[test]
    fn auto_route_config_serde_round_trip() {
        let cfg = sample_config();
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"interfaceName\""));
        assert!(json.contains("\"inet4Address\""));
        assert!(json.contains("\"strictRoute\""));
        assert!(json.contains("\"autoDetectInterface\""));
        assert!(json.contains("\"excludeCidrs\""));
        assert!(json.contains("\"dnsServers\""));

        let decoded: AutoRouteConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, decoded);
    }
}
