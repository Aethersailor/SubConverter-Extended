use super::*;
use std::{collections::HashMap, net::IpAddr};

type Sections<'a> = HashMap<&'a str, Vec<&'a str>>;

pub(super) fn parse(text: &str) -> Option<Vec<Value>> {
    let mut sections = Sections::new();
    let mut section = if text.contains("[Proxy]") {
        ""
    } else {
        "Proxy"
    };
    for line in text.split(['\r', '\n']).map(str::trim) {
        if line.is_empty() || line.starts_with([';', '#']) || line.starts_with("//") {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim();
        } else if !section.is_empty() {
            sections.entry(section).or_default().push(line);
        }
    }
    let nodes: Vec<_> = ["Proxy", "server_local"]
        .iter()
        .filter_map(|s| sections.get(s))
        .flatten()
        .filter_map(|line| assignment(line, &sections))
        .collect();
    (!nodes.is_empty()).then_some(nodes)
}

fn split(text: &str) -> Option<Vec<&str>> {
    let mut result = Vec::new();
    let mut end = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut escape = false;
    for (i, ch) in text.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if let Some(current) = quote {
            if ch == '\\' {
                escape = true;
            } else if ch == current {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => end.push(')'),
            '[' => end.push(']'),
            '{' => end.push('}'),
            ')' | ']' | '}' if end.pop() != Some(ch) => return None,
            ',' if end.is_empty() => {
                result.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || !end.is_empty() {
        return None;
    }
    result.push(text[start..].trim());
    Some(result)
}

fn unquote(value: &str) -> &str {
    let s = value.trim();
    s.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(s)
        .trim()
}

fn assignment(line: &str, sections: &Sections) -> Option<Value> {
    let (left, right) = line.split_once('=')?;
    let name = left.trim();
    let fields = split(right)?;
    let kind = fields[0];
    if fields.len() < 3 && kind != "wireguard" {
        return None;
    }
    if let Some(result) = line::parse(name, &fields) {
        return result;
    }
    match kind {
        "wireguard" => wireguard_config(name, &fields[1..], sections),
        "snell" => snell(name, &fields),
        "custom" | "ss" | "socks5" | "vmess" | "http" | "trojan" | "anytls" => surge(name, &fields),
        _ if matches!(name, "http" | "shadowsocks") => legacy_quanx(name, &fields),
        _ => None,
    }
}

fn options(fields: &[&str], strict: bool) -> Value {
    let mut opts = json!({});
    for field in fields {
        let Some((k, v)) = field.split_once('=') else {
            continue;
        };
        if v.is_empty() {
            continue;
        }
        let val = if let Some((first, rest)) = v.split_once('=') {
            if strict && !rest.is_empty() {
                continue;
            }
            first
        } else {
            v
        };
        opts[k.trim()] = val.trim().into();
    }
    opts
}

fn surge(name: &str, fields: &[&str]) -> Option<Value> {
    let raw = fields[0];
    let kind = if raw == "custom" { "ss" } else { raw };
    let mut n = endpoint(kind, fields[1], fields[2], name)?;
    let start = match raw {
        "custom" => 6,
        "socks5" => 5,
        _ => 3,
    };
    let opts = options(
        fields.get(start..).unwrap_or_default(),
        matches!(kind, "vmess" | "trojan" | "anytls"),
    );
    if !matches!(kind, "http" | "anytls") {
        n.put_flag("udp", opts.s("udp-relay"));
        n.put_flag("tfo", opts.s("tfo"));
    }
    if kind != "ss" {
        n.put_flag("skip-cert-verify", opts.s("skip-cert-verify"));
    }
    match kind {
        "ss" => {
            if [
                "shadow-tls-sni",
                "shadow-tls-password",
                "shadow-tls-version",
            ]
            .iter()
            .any(|key| opts.get(key).is_some())
            {
                return None;
            }
            let (method, password) = if raw == "custom" {
                (*fields.get(3)?, *fields.get(4)?)
            } else {
                (opts.s("encrypt-method"), opts.s("password"))
            };
            n["cipher"] = method.into();
            n["password"] = password.into();
            if opts.get("obfs").is_some() {
                simple_obfs(&mut n, "simple-obfs", opts.s("obfs"), opts.s("obfs-host"));
            }
        }
        "socks5" if fields.len() >= 5 => {
            n.put("username", fields[3]);
            n.put("password", fields[4]);
        }
        "http" => copy_text(&mut n, &opts, &["username", "password"]),
        "vmess" => {
            let (mut host, mut edge) = (opts.s("obfs-host"), "");
            for entry in opts.s("ws-headers").split('|') {
                if let Some((k, v)) = entry.trim().split_once(':')
                    && !v.contains(':')
                {
                    if k.eq_ignore_ascii_case("host") {
                        host = unquote(v);
                    }
                    if k.eq_ignore_ascii_case("edge") {
                        edge = unquote(v);
                    }
                }
            }
            xray_id(
                &mut n,
                opts.s("username"),
                if opts.s("vmess-aead") == "true" {
                    "0"
                } else {
                    "1"
                },
                "auto",
            );
            xray::transport(
                &mut n,
                if opts.s("ws") == "true" { "ws" } else { "tcp" },
                "",
                host,
                opts.s("ws-path"),
                "",
            );
            xray::apply_tls(
                &mut n,
                &Value::Null,
                if opts.s("tls") == "true" { "tls" } else { "" },
                "",
            );
            n["_sce"].put("edge", edge);
            n.put_flag("tls13", opts.s("tls13"));
        }
        "trojan" | "anytls" => {
            n["password"] = opts.text("password").into();
            n.put("client-fingerprint", opts.s("fingerprint"));
            n.put("sni", opts.s("sni"));
            if kind == "trojan" {
                xray::transport(&mut n, "tcp", "", opts.s("sni"), "", "");
                n["tls"] = true.into();
            } else {
                anytls(&mut n, &Value::Null, false);
            }
        }
        _ => {}
    }
    Some(n)
}

fn legacy_quanx(kind: &str, fields: &[&str]) -> Option<Value> {
    let (server, number) = fields[0].rsplit_once(':')?;
    let opts = options(&fields[1..], true);
    let protocol = opts.s("ssr-protocol");
    let typ = if kind == "http" {
        "http"
    } else if protocol.is_empty() {
        "ss"
    } else {
        "ssr"
    };
    let mut n = endpoint(typ, server.trim(), number.trim(), or(opts.s("tag"), kind))?;
    n.put_flag("tfo", opts.s("fast-open"));
    if typ != "ssr" {
        n.put_flag("tls13", opts.s("tls13"));
    }
    if typ == "http" {
        for key in ["username", "password"] {
            if opts.s(key) != "none" {
                n.put(key, opts.s(key));
            }
        }
        n["tls"] = (opts.s("over-tls") == "true").into();
        if opts.get("tls-verification").is_some() {
            n["skip-cert-verify"] = (opts.s("tls-verification") == "false").into();
        }
        return Some(n);
    }
    n.put_flag("udp", opts.s("udp-relay"));
    n["password"] = opts.text("password").into();
    n["cipher"] = opts.text("method").into();
    let mut host = opts.s("obfs-host");
    let obfs = opts.s("obfs");
    if typ == "ssr" {
        n.put(
            "obfs",
            if matches!(obfs, "ws" | "wss") {
                "websocket"
            } else {
                obfs
            },
        );
        n.put("protocol", protocol);
        n.put("obfs-param", host);
        n.put("protocol-param", opts.s("ssr-protocol-param"));
    } else if matches!(obfs, "http" | "tls") {
        simple_obfs(&mut n, "simple-obfs", obfs, host);
    } else if matches!(obfs, "ws" | "wss") {
        if host.is_empty() && server.parse::<IpAddr>().is_err() {
            host = server;
        }
        let mut raw = String::from("mode=websocket;");
        if !host.is_empty() {
            raw.push_str(&format!("host={host};"));
        }
        if !opts.s("obfs-uri").is_empty() {
            raw.push_str(&format!("path={};", opts.s("obfs-uri")));
        }
        if obfs == "wss" {
            raw.push_str("tls");
        }
        add_plugin(&mut n, "v2ray-plugin", &raw);
    }
    Some(n)
}

fn named_fields<'a>(fields: &'a [&str]) -> impl Iterator<Item = (String, &'a str)> {
    fields
        .iter()
        .filter_map(|field| field.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), unquote(v)))
}

fn snell(name: &str, fields: &[&str]) -> Option<Value> {
    let mut n = endpoint("snell", fields[1], fields[2], name)?;
    let opts: Value = named_fields(&fields[3..])
        .map(|(k, v)| (k, Value::from(v)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    let version = or(opts.s("version"), "1").parse::<u16>().ok()?;
    let (obfs, host, path) = (opts.s("obfs"), opts.s("obfs-host"), opts.s("obfs-uri"));
    let mode = opts.s("mode").to_ascii_lowercase();
    if opts.s("psk").is_empty() || !(1..=6).contains(&version) {
        return None;
    }
    if !opts.s("reuse").is_empty() {
        n["reuse"] = tri(opts.s("reuse"))?.into();
    }
    if !opts.s("udp-port").is_empty() {
        if version < 3 {
            return None;
        }
        n["udp-port"] = port(opts.s("udp-port"))?.into();
    }
    if version == 6 {
        if !obfs.is_empty()
            || !host.is_empty()
            || !path.is_empty()
            || !matches!(mode.as_str(), "" | "default" | "unshaped" | "unsafe-raw")
        {
            return None;
        }
        n.put("mode", &mode);
    } else {
        if !mode.is_empty()
            || !(matches!(obfs, "" | "http") || obfs == "tls" && version <= 3)
            || !path.is_empty() && obfs != "http"
        {
            return None;
        }
        n["obfs-opts"].put("mode", obfs);
        n["obfs-opts"].put("host", host);
        n["obfs-opts"].put("uri", path);
    }
    if !opts
        .first(&[
            "shadow-tls-password",
            "shadow-tls-sni",
            "shadow-tls-version",
        ])
        .is_empty()
    {
        let v = opts.s("shadow-tls-version").parse::<u16>().unwrap_or(0);
        if opts.s("shadow-tls-password").is_empty()
            || !obfs.is_empty()
            || !matches!(v, 0 | 2 | 3)
            || v == 3 && opts.s("shadow-tls-sni").is_empty()
        {
            return None;
        }
        copy_text(&mut n, &opts, &["shadow-tls-password", "shadow-tls-sni"]);
        n["shadow-tls-version"] = v.into();
    }
    n["version"] = version.into();
    n["psk"] = opts.text("psk").into();
    n.put_flag("udp", opts.s("udp-relay"));
    for key in ["tfo", "skip-cert-verify"] {
        n.put_flag(key, opts.s(key));
    }
    Some(n)
}

fn wireguard_config(name: &str, fields: &[&str], sections: &Sections) -> Option<Value> {
    let mut item = json!({"name":name});
    let mut dns = Vec::new();
    let mut peers = Vec::new();
    for (key, v) in named_fields(fields) {
        match key.as_str() {
            "section-name" => item["interface-name"] = v.into(),
            "interface-ip" => item["ip"] = v.into(),
            "interface-ipv6" | "interface-ip-v6" => item["ipv6"] = v.into(),
            "dns" | "dnsv6" if !v.is_empty() => dns.push(v),
            "peers" => peers = vec![v],
            "udp" | "udp-relay" => item["udp"] = v.into(),
            "test-url" | "private-key" | "mtu" | "keepalive" => item[key] = v.into(),
            _ => {}
        }
    }
    if !item.s("interface-name").is_empty() {
        let section = sections.get(format!("WireGuard {}", item.s("interface-name")).as_str())?;
        for (key, v) in named_fields(section) {
            match key.as_str() {
                "self-ip" => item["ip"] = v.into(),
                "self-ip-v6" => item["ipv6"] = v.into(),
                "private-key" | "mtu" | "keepalive" => item[key] = v.into(),
                "dns-server" => dns.extend(v.split(',').map(str::trim)),
                "peer" => peers.push(v),
                "preshared-key" | "pre-shared-key" => item["pre-shared-key"] = v.into(),
                _ => {}
            }
        }
    }
    let mut parsed = Vec::new();
    for text in peers {
        for body in text
            .split(['(', '{'])
            .skip(1)
            .filter_map(|s| s.split_once([')', '}']).map(|p| p.0))
        {
            let Some(parts) = split(body) else {
                continue;
            };
            let mut peer = json!({});
            for (key, v) in named_fields(&parts) {
                match key.as_str() {
                    "public-key" | "allowed-ips" => peer[key] = v.into(),
                    "endpoint" => {
                        if let Some((server, number)) = authority(v, "", true) {
                            peer["server"] = server.into();
                            peer["port"] = number.into();
                        }
                    }
                    "client-id" | "reserved" => peer["reserved"] = v.into(),
                    "preshared-key" | "pre-shared-key" => peer["pre-shared-key"] = v.into(),
                    "keepalive" | "persistent-keepalive" => peer["persistent-keepalive"] = v.into(),
                    _ => {}
                }
            }
            if peer.s("pre-shared-key").is_empty() {
                peer.put("pre-shared-key", item.s("pre-shared-key"));
            }
            if port(peer.s("persistent-keepalive")).is_none() {
                peer.put("persistent-keepalive", item.s("keepalive"));
            }
            parsed.push(peer);
        }
    }
    item["dns"] = json!(dns);
    item["peers"] = Value::Array(parsed);
    wireguard::parse(&item, wireguard::Schema::Surge)
}
