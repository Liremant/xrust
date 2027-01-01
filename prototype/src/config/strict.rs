//! Opt-in CLI lint. Walk the same Serde models as the loader, including the
//! subtrees it defers as Value until it knows the protocol. Never print values.
use super::*;
use crate::egress;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

// The input has already passed serde_json. Walk tokens only to index key
// positions, so repeated names in different objects don't point to the first one.
fn positions(text: &str) -> HashMap<String, (usize, usize)> {
    fn walk(s: &str, pos: &mut usize, path: &str, out: &mut HashMap<String, (usize, usize)>) {
        let bytes = s.as_bytes();
        let skip = |p: &mut usize| {
            while bytes.get(*p).is_some_and(u8::is_ascii_whitespace) {
                *p += 1;
            }
        };
        skip(pos);
        let kind = bytes[*pos];
        if !matches!(kind, b'{' | b'[') {
            let mut item =
                serde_json::Deserializer::from_str(&s[*pos..]).into_iter::<serde::de::IgnoredAny>();
            let _ = item.next();
            *pos += item.byte_offset();
            return;
        }
        *pos += 1;
        let mut i = 0;
        loop {
            skip(pos);
            if matches!(bytes[*pos], b'}' | b']') {
                *pos += 1;
                break;
            }
            let key_pos = *pos;
            let key = if kind == b'{' {
                let mut key = serde_json::Deserializer::from_str(&s[*pos..]).into_iter::<String>();
                let name = key.next().unwrap().unwrap();
                *pos += key.byte_offset();
                skip(pos);
                *pos += 1;
                format!("{path}.{}", name)
            } else {
                format!("{path}[{i}]")
            };
            out.insert(key.clone(), (key_pos, 0));
            walk(s, pos, &key, out);
            i += 1;
            skip(pos);
            if bytes.get(*pos) == Some(&b',') {
                *pos += 1;
            }
        }
    }
    let mut out = HashMap::new();
    walk(text, &mut 0, "$", &mut out);
    let mut starts = vec![0];
    starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    for position in out.values_mut() {
        let offset = position.0;
        let line = starts.partition_point(|&p| p <= offset);
        *position = (line, offset - starts[line - 1] + 1);
    }
    out
}

fn path_of(p: &serde_ignored::Path<'_>, out: &mut String) {
    use serde_ignored::Path::*;
    match p {
        Root => (),
        Map { parent, key } => {
            path_of(parent, out);
            out.push('.');
            out.push_str(key);
        }
        Seq { parent, index } => {
            path_of(parent, out);
            out.push_str(&format!("[{index}]"));
        }
        Some { parent } | NewtypeStruct { parent } | NewtypeVariant { parent } => {
            path_of(parent, out)
        }
    }
}

#[derive(Default)]
struct Lint(std::collections::BTreeMap<String, &'static str>);
impl Lint {
    fn model<T: DeserializeOwned>(&mut self, value: &Value, base: &str) {
        if value.is_null() {
            return;
        }
        let mut ignored = |p: serde_ignored::Path<'_>| {
            let mut path = base.to_owned();
            path_of(&p, &mut path);
            self.0.insert(path, "unknown");
        };
        let de = serde_ignored::Deserializer::new(value, &mut ignored);
        // deny_unknown_fields fails before serde_ignored can visit the value.
        // Only use paths, never the error text (which may contain credentials).
        if let Err(err) = serde_path_to_error::deserialize::<_, T>(de)
            && err.inner().to_string().starts_with("unknown field ")
        {
            self.0.insert(format!("{base}.{}", err.path()), "unknown");
        }
    }

    fn keys(&mut self, value: &Value, base: &str, fields: &[&str]) {
        if let Some(map) = value.as_object() {
            for name in map.keys().filter(|name| !fields.contains(&name.as_str())) {
                self.0.insert(format!("{base}.{name}"), "unknown");
            }
        }
    }

    fn ignored(&mut self, value: &Value, base: &str, fields: &[&str]) {
        for field in fields {
            if !value[field].is_null() {
                self.0.insert(format!("{base}.{field}"), "ignored");
            }
        }
    }

    fn inbound(&mut self, v: &Value, base: &str) {
        let settings = &v["settings"];
        let path = format!("{base}.settings");
        match v["protocol"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "socks" | "http" | "mixed" => self.model::<crate::client::Profile>(v, base),
            "dokodemo-door" | "tunnel" => self.model::<crate::dokodemo::Profile>(v, base),
            "shadowsocks" => self.model::<crate::shadowsocks::Profile>(v, base),
            "hysteria" | "hysteria2" => self.model::<crate::hysteria::Profile>(v, base),
            "anytls" => self.model::<crate::anytls::AnyTlsInboundConfig>(settings, &path),
            "tun" => self.model::<crate::tun::Profile>(v, base),
            "wireguard" => {
                self.model::<crate::wireguard::RawInboundProfile>(v, base);
                self.model::<crate::wireguard::RawSettings>(settings, &path);
            }
            "tuic" | "tuic5" => self.model::<crate::tuic::TuicInboundConfig>(settings, &path),
            "shadowtls" => self.model::<crate::shadowtls::ShadowTlsInboundConfig>(settings, &path),
            "naive" => self.model::<crate::naive::NaiveInboundConfig>(settings, &path),
            "mieru" => self.model::<crate::mieru::MieruInboundConfig>(settings, &path),
            "shadowquic" => {
                self.model::<crate::shadowquic::ShadowQuicInboundConfig>(settings, &path)
            }
            "masque" => self.model::<crate::masque::MasqueInboundConfig>(settings, &path),
            "vless" => {
                self.model::<VlessInbound>(v, base);
                self.0.remove(&format!("{base}.smux"));
                self.model::<crate::smux::InboundSettings>(&v["smux"], &format!("{base}.smux"));
                let s = &v["streamSettings"];
                let sp = format!("{base}.streamSettings");
                let network = s["method"]
                    .as_str()
                    .or(s["network"].as_str())
                    .unwrap_or("raw")
                    .to_ascii_lowercase();
                let security = s["security"]
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                self.model::<InboundTlsSettings>(&s["tlsSettings"], &format!("{sp}.tlsSettings"));
                self.model::<RealitySettings>(
                    &s["realitySettings"],
                    &format!("{sp}.realitySettings"),
                );
                self.ignored(
                    s,
                    &sp,
                    &[
                        "address",
                        "port",
                        "kcpSettings",
                        "hysteriaSettings",
                        "masqueSettings",
                        "xdriveSettings",
                    ],
                );
                for (active, fields) in [
                    (security == "tls", &["tlsSettings"][..]),
                    (security == "reality", &["realitySettings"]),
                    (
                        matches!(network.as_str(), "raw" | "tcp"),
                        &["rawSettings", "tcpSettings"],
                    ),
                    (
                        matches!(network.as_str(), "ws" | "websocket"),
                        &["wsSettings"],
                    ),
                    (
                        matches!(network.as_str(), "xhttp" | "splithttp"),
                        &["xhttpSettings", "splithttpSettings"],
                    ),
                    (network == "grpc", &["grpcSettings"]),
                    (network == "httpupgrade", &["httpupgradeSettings"]),
                ] {
                    if !active {
                        self.ignored(s, &sp, fields);
                    }
                }
                self.ignored(
                    &s["tlsSettings"],
                    &format!("{sp}.tlsSettings"),
                    &["cipherSuites", "curvePreferences", "masterKeyLog"],
                );
                self.ignored(&s["sockopt"], &format!("{sp}.sockopt"), &["customSockopt"]);
                self.ignored(settings, &path, &["testseed"]);
                if settings["clients"].is_array() {
                    self.ignored(settings, &path, &["users"]);
                }
                for list in ["clients", "users"] {
                    for (i, u) in items(&settings[list]) {
                        let user = format!("{path}.{list}[{i}]");
                        self.ignored(u, &user, &["testseed"]);
                        if !matches!(security.as_str(), "tls" | "reality")
                            || !matches!(network.as_str(), "tcp" | "raw")
                        {
                            if u["flow"].as_str().is_some_and(|s| !s.is_empty()) {
                                self.ignored(u, &user, &["flow"]);
                            }
                        }
                    }
                }
            }
            _ => (),
        }
        self.0.remove(&format!("{base}.protocol"));
    }

    fn outbound(&mut self, v: &Value, base: &str) {
        self.model::<egress::Outbound>(v, base);
        self.ignored(v, base, &["proxySettings"]);
        let s = &v["settings"];
        let p = format!("{base}.settings");
        let stream = &v["streamSettings"];
        let sp = format!("{base}.streamSettings");
        let proto = v["protocol"].as_str().unwrap_or_default();
        if proto != "vless" && v["smux"]["enabled"] == true {
            self.ignored(v, base, &["smux"]);
        }
        if matches!(proto, "http" | "socks") {
            self.model::<egress::ProxyStream>(stream, &sp);
            self.model::<egress::CascadeTls>(&stream["tlsSettings"], &format!("{sp}.tlsSettings"));
            self.model::<egress::CascadeReality>(
                &stream["realitySettings"],
                &format!("{sp}.realitySettings"),
            );
        }
        match proto {
            "blackhole" | "block" => {
                self.keys(s, &p, &["response"]);
                self.keys(&s["response"], &format!("{p}.response"), &["type"]);
            }
            "loopback" => self.keys(s, &p, &["inboundTag"]),
            "dns" => {
                self.keys(
                    s,
                    &p,
                    &[
                        "network",
                        "address",
                        "port",
                        "rewriteNetwork",
                        "rewriteAddress",
                        "rewritePort",
                        "nonIPQuery",
                        "blockTypes",
                        "userLevel",
                    ],
                );
                self.ignored(s, &p, &["network", "rewriteNetwork", "userLevel"]);
            }
            "wireguard" => self.model::<crate::wireguard::RawSettings>(s, &p),
            "hysteria" | "hysteria2" => {
                self.model::<egress::HysteriaSettings>(s, &p);
                self.model::<egress::HysteriaStream>(stream, &sp);
                self.ignored(
                    &stream["hysteriaSettings"],
                    &format!("{sp}.hysteriaSettings"),
                    &["udpIdleTimeout"],
                );
            }
            "shadowsocks" => {
                let unused = ["email", "level", "network", "UoTVersion", "ivCheck"];
                if s["servers"].is_array() {
                    self.keys(s, &p, &["servers"]);
                    for (i, server) in items(&s["servers"]) {
                        let path = format!("{p}.servers[{i}]");
                        self.model::<crate::shadowsocks::RemoteSettings>(server, &path);
                        self.ignored(server, &path, &unused);
                    }
                } else {
                    self.model::<crate::shadowsocks::RemoteSettings>(s, &p);
                    self.ignored(s, &p, &unused);
                }
            }
            "freedom" | "direct" => {
                self.model::<egress::Direct>(s, &p);
                self.model::<egress::DirectStream>(stream, &sp);
            }
            "vless" => {
                self.model::<egress::CascadeStream>(stream, &sp);
                let unused = ["level", "email", "security", "alterId", "testseed"];
                if let Some(servers) = s["vnext"].as_array() {
                    self.model::<egress::VlessSettings>(s, &p);
                    for (i, server) in servers.iter().enumerate() {
                        for (j, user) in items(&server["users"]) {
                            self.ignored(user, &format!("{p}.vnext[{i}].users[{j}]"), &unused);
                        }
                    }
                } else {
                    self.ignored(s, &p, &unused);
                    self.model::<egress::OutboundVlessReverse>(
                        &s["reverse"],
                        &format!("{p}.reverse"),
                    );
                    self.model::<egress::VlessMultiplexSettings>(
                        &s["multiplex"],
                        &format!("{p}.multiplex"),
                    );
                    self.keys(
                        s,
                        &p,
                        &[
                            "address",
                            "port",
                            "id",
                            "flow",
                            "reverse",
                            "encryption",
                            "multiplex",
                            "level",
                            "email",
                            "security",
                            "alterId",
                            "testseed",
                        ],
                    );
                }
            }
            "http" => self.model::<egress::HttpSettings>(s, &p),
            "socks" if s.get("servers").is_some() => self.model::<egress::SocksSettings>(s, &p),
            "socks" => self.model::<egress::SocksServerConfig>(s, &p),
            "anytls" => self.model::<crate::anytls::AnyTlsOutboundConfig>(s, &p),
            "tuic" | "tuic5" => self.model::<crate::tuic::TuicOutboundConfig>(s, &p),
            "shadowtls" => self.model::<crate::shadowtls::ShadowTlsOutboundConfig>(s, &p),
            "naive" => self.model::<crate::naive::NaiveOutboundConfig>(s, &p),
            "mieru" => self.model::<crate::mieru::MieruOutboundConfig>(s, &p),
            "shadowquic" => self.model::<crate::shadowquic::ShadowQuicOutboundConfig>(s, &p),
            "masque" => self.model::<crate::masque::MasqueOutboundConfig>(s, &p),
            _ => (),
        }
    }

    fn profile(&mut self, v: &Value) {
        self.model::<Profile>(v, "$");
        self.0.remove("$.stats");
        self.model::<RoutingConfig>(&v["routing"], "$.routing");
        self.ignored(&v["routing"], "$.routing", &["domainMatcher"]);
        for (i, rule) in items(&v["routing"]["rules"]) {
            self.ignored(rule, &format!("$.routing.rules[{i}]"), &["domainMatcher"]);
        }
        self.model::<crate::dns::Config>(&v["dns"], "$.dns");
        for (i, server) in items(&v["dns"]["servers"]) {
            self.keys(
                server,
                &format!("$.dns.servers[{i}]"),
                &[
                    "address",
                    "port",
                    "domains",
                    "skipFallback",
                    "tag",
                    "queryStrategy",
                    "disableCache",
                    "timeoutMs",
                    "expectedIPs",
                    "expectIPs",
                    "unexpectedIPs",
                    "clientIp",
                    "finalQuery",
                ],
            );
        }
        for (i, entry) in items(&v["inbounds"]) {
            self.inbound(entry, &format!("$.inbounds[{i}]"));
        }
        for (i, entry) in items(&v["outbounds"]) {
            self.outbound(entry, &format!("$.outbounds[{i}]"));
        }
    }
}

fn items(v: &Value) -> impl Iterator<Item = (usize, &Value)> {
    v.as_array().into_iter().flatten().enumerate()
}

pub(crate) async fn check(paths: &[String], json_output: bool) -> bool {
    let mut issues = Vec::new();
    let mut source = 1;
    let result = crate::log::CHECK_ONLY
        .scope((), async {
            let merged = read_inspected(paths, |index, text, value| {
                let mut lint = Lint::default();
                lint.profile(value);
                if !lint.0.is_empty() {
                    let locations = positions(text);
                    for (path, kind) in lint.0 {
                        let (line, column) = locations.get(&path).copied().unwrap_or((1, 1));
                        let hint = if kind == "unknown" {
                            "Check the field name or remove it"
                        } else {
                            "Remove this unused setting or select a supported transport"
                        };
                        issues.push(json!({
                            "source": index+1, "path":path, "line":line, "column":column,
                            "kind":kind, "hint":hint
                        }));
                    }
                }
                source = index + 2;
            })
            .await?;
            if issues.is_empty() {
                load_value(merged).await?;
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;
    if let Err(e) = result {
        let pos = e.downcast_ref::<serde_json::Error>();
        issues.push(
            json!({"source":source.min(paths.len()),"path":"$","kind":"invalid",
            "line":pos.map_or(1,|e|e.line().max(1)),"column":pos.map_or(1,|e|e.column().max(1)),
            "hint":"Check JSON syntax, types and required configuration fields"}),
        );
    }
    let ok = issues.is_empty();
    if json_output {
        println!("{}", json!({"ok":ok,"diagnostics":issues}));
    } else if ok {
        println!("{}", crate::i18n::t(crate::i18n::Msg::ConfigOk));
    } else {
        for d in issues {
            eprintln!(
                "{}:{}:{} {}: {}. {}",
                d["source"], d["line"], d["column"], d["path"], d["kind"], d["hint"]
            );
        }
    }
    ok
}
