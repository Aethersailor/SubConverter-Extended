//! Stash has its own transport schema. Emit only fields representable by
//! that schema, and reject a node when a requested behavior would be lost.
mod quic;
mod xray;

use crate::convert::Plan;
use sce_core::Node;
use sce_formats::{Fields, Proxy};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(crate) fn proxies(
    p: &Plan,
    nodes: &[Node],
    unsupported: &mut BTreeMap<String, usize>,
) -> Vec<Node> {
    nodes
        .iter()
        .filter_map(|node| {
            let proxy = Proxy::new(&node.data, node.name(), p.q);
            if let Some(mut data) = render(p, &proxy) {
                // Group selectors still distinguish HTTPS from plain HTTP.
                // Serialize both using Stash's HTTP + TLS schema afterwards.
                if node.protocol() == "https" {
                    data["type"] = "https".into();
                }
                Some(Node {
                    data,
                    group: node.group,
                    tag: node.tag.clone(),
                })
            } else {
                *unsupported.entry(proxy.kind.to_owned()).or_default() += 1;
                None
            }
        })
        .collect()
}

fn put(out: &mut Value, key: &str, text: &str) {
    if !text.is_empty() {
        out[key] = text.into();
    }
}

fn tls(out: &mut Value, pr: &Proxy, insecure: Option<bool>) -> Option<()> {
    let security = pr.meta.s("security").trim().to_ascii_lowercase();
    let vless = pr.kind == "vless";
    match security.as_str() {
        "" | "tls" if pr.key.is_empty() || vless => {}
        "none" if !pr.tls && pr.key.is_empty() && pr.kind != "trojan" => {}
        "reality" if vless && !pr.key.is_empty() => {}
        "xtls" if vless && pr.key.is_empty() => {}
        _ => return None,
    }
    if matches!(pr.kind, "http" | "https" | "socks5" | "vmess" | "vless") {
        if !pr.tls && pr.key.is_empty() && matches!(security.as_str(), "" | "none") {
            return Some(());
        }
        out["tls"] = true.into();
    }
    if let Some(value) = insecure {
        out["skip-cert-verify"] = value.into();
    }
    put(
        out,
        if pr.kind == "vmess" {
            "servername"
        } else {
            "sni"
        },
        pr.sni,
    );
    // Hysteria2 and TUIC share URIs supply one opaque ALPN value. A
    // structured subscription can instead carry a list of distinct values.
    if matches!(pr.kind, "hysteria2" | "tuic") && !pr.meta.s("alpn").is_empty() {
        out["alpn"] = json!([pr.meta.s("alpn")]);
    } else if let Some(items) = pr.n["alpn"].as_array().filter(|a| !a.is_empty()) {
        out["alpn"] = Value::Array(items.clone());
    } else if !pr.alpn.is_empty() {
        out["alpn"] = json!(pr.alpn);
    }
    Some(())
}

fn render(p: &Plan, pr: &Proxy) -> Option<Value> {
    let n = pr.n;
    let meta = pr.meta;
    if pr.server.is_empty()
        || pr.name.is_empty()
        || pr.port > 65535
        || pr.port == 0 && pr.kind != "mieru"
        || pr.tls13 == Some(true)
        || n.flag("tls13") == Some(true)
        || n.flag("xudp") == Some(true)
        || !pr.via.is_empty()
        || !pr.edge.is_empty()
        || n["ws-opts"].flag("v2ray-http-upgrade") == Some(true)
        || !n
            .first(&["shadow-tls-password", "shadow-tls-sni"])
            .is_empty()
        || n.number("shadow-tls-version").unwrap_or(0) != 0
        || !meta
            .first(&[
                "authority",
                "extra",
                "fm",
                "ech",
                "pcs",
                "vcn",
                "pqv",
                "spx",
            ])
            .is_empty()
        || n["alpn"]
            .as_array()
            .is_some_and(|a| a.iter().any(|s| s == ""))
    {
        return None;
    }
    // Only explicit overrides constrain protocols without a matching switch.
    let udp_switch = matches!(pr.kind, "ss" | "socks5" | "snell" | "trojan");
    let udp = if udp_switch {
        p.flag("udp").or(pr.udp)
    } else {
        pr.udp
    };
    let tfo = if pr.kind == "hysteria2" {
        p.flag("tfo").or(pr.tfo)
    } else {
        pr.tfo
    };
    let insecure = match pr.kind {
        "ss" if !n.s("plugin").eq_ignore_ascii_case("v2ray-plugin") => n.flag("skip-cert-verify"),
        "ssr" | "snell" | "mieru" | "wireguard" => n.flag("skip-cert-verify"),
        _ => p.flag("scv").or(pr.scv),
    };
    let udp_supported = match pr.kind {
        "http" | "https" | "anytls" => udp != Some(true),
        "mieru" => p.q.flag("udp").is_none() && udp != Some(false),
        _ => udp_switch || udp != Some(false),
    };
    if !udp_supported
        || tfo == Some(true) && pr.kind != "hysteria2"
        || matches!(pr.kind, "snell" | "mieru" | "wireguard" | "ssr") && insecure == Some(true)
    {
        return None;
    }

    let mut out = json!({"name":pr.name,"server":pr.server});
    if pr.port != 0 {
        out["port"] = pr.port.into();
    }
    match pr.kind {
        "ss" | "ssr" => shadowsocks(&mut out, pr, insecure)?,
        "http" | "https" | "socks5" => {
            out["type"] = pr.kind.into();
            put(&mut out, "username", pr.user);
            put(&mut out, "password", pr.pass);
            tls(&mut out, pr, insecure)?;
        }
        "vmess" | "trojan" | "vless" => xray::render(&mut out, pr, insecure)?,
        "hysteria" | "hysteria2" | "tuic" => quic::render(&mut out, pr, insecure)?,
        "anytls"
            if !pr.pass.is_empty()
                && pr.key.is_empty()
                && pr.sid.is_empty()
                && pr.fp.is_empty()
                && n.first(&["flow", "encryption", "packet-encoding", "path"])
                    .is_empty()
                && pr.net == "tcp"
                && meta.first(&["header", "mode", "path"]).is_empty()
                && n.number("idle-session-check-interval").unwrap_or(30) == 30
                && n.number("idle-session-timeout").unwrap_or(30) == 30
                && n.number("min-idle-session").unwrap_or(0) == 0
                && matches!(meta.s("security"), "" | "tls") =>
        {
            out["type"] = "anytls".into();
            out["password"] = pr.pass.into();
            tls(&mut out, pr, insecure)?;
        }
        "snell" => {
            let version = n.number("version")?;
            let opts = &n["obfs-opts"];
            if pr.pass.is_empty()
                || !(1..=5).contains(&version)
                || n.get("reuse").is_some()
                || !n.first(&["userkey", "network", "mode", "path"]).is_empty()
                || !opts.s("uri").is_empty()
                || n.number("udp-port").unwrap_or(0) != 0
                || version < 3 && udp == Some(true)
            {
                return None;
            }
            out["type"] = "snell".into();
            out["psk"] = pr.pass.into();
            out["version"] = version.into();
            match opts.s("mode") {
                "" | "none" => {}
                mode @ ("http" | "tls") => {
                    out["obfs-opts"]["mode"] = mode.into();
                    put(&mut out["obfs-opts"], "host", opts.s("host"));
                }
                _ => return None,
            }
        }
        "mieru" => {
            let transport = n.s("transport").trim().to_ascii_lowercase();
            let range = n.s("port-range");
            if pr.user.is_empty()
                || pr.pass.is_empty()
                || !matches!(transport.as_str(), "tcp" | "udp")
                || !matches!(meta.s("profile"), "" | "default")
                || n.number("mtu").unwrap_or(0) != 0
                || !matches!(n.s("multiplexing"), "" | "MULTIPLEXING_LOW")
                || !meta
                    .first(&["handshake-mode", "traffic-pattern"])
                    .is_empty()
                || meta["unknown"] == true
                || (pr.port == 0 && (!range.contains('-') || !quic::port_range(range)))
                || (pr.port != 0 && !range.is_empty())
            {
                return None;
            }
            out["type"] = "mieru".into();
            out["username"] = pr.user.into();
            out["password"] = pr.pass.into();
            out["transport"] = transport.into();
            put(&mut out, "port-range", range);
        }
        "wireguard" => wireguard(&mut out, pr)?,
        _ => return None,
    }
    if udp_switch && let Some(value) = udp {
        out["udp"] = value.into();
    }
    if pr.kind == "hysteria2"
        && let Some(value) = tfo
    {
        out["fast-open"] = value.into();
    }
    put(&mut out, "benchmark-url", n.s("test-url"));
    Some(out)
}

fn shadowsocks(out: &mut Value, pr: &Proxy, insecure: Option<bool>) -> Option<()> {
    let mut cipher = pr.cipher.trim().to_ascii_lowercase();
    if cipher == "aead_chacha20_poly1305" {
        cipher = "chacha20-ietf-poly1305".into();
    }
    if pr.pass.is_empty()
        || !matches!(
            cipher.as_str(),
            "aes-128-gcm"
                | "aes-192-gcm"
                | "aes-256-gcm"
                | "aes-128-cfb"
                | "aes-192-cfb"
                | "aes-256-cfb"
                | "aes-128-ctr"
                | "aes-192-ctr"
                | "aes-256-ctr"
                | "rc4-md5"
                | "chacha20"
                | "chacha20-ietf"
                | "xchacha20"
                | "chacha20-ietf-poly1305"
                | "xchacha20-ietf-poly1305"
                | "2022-blake3-aes-128-gcm"
                | "2022-blake3-aes-256-gcm"
        )
    {
        return None;
    }
    out["type"] = pr.kind.into();
    out["cipher"] = cipher.into();
    out["password"] = pr.pass.into();
    if pr.kind == "ssr" {
        let protocol = pr.n.s("protocol").trim().to_ascii_lowercase();
        let obfs = pr.n.s("obfs").trim().to_ascii_lowercase();
        if !matches!(
            protocol.as_str(),
            "" | "origin"
                | "auth_sha1_v4"
                | "auth_aes128_md5"
                | "auth_aes128_sha1"
                | "auth_chain_a"
                | "auth_chain_b"
        ) || !matches!(
            obfs.as_str(),
            "" | "plain"
                | "http_simple"
                | "http_post"
                | "random_head"
                | "tls1.2_ticket_auth"
                | "tls1.2_ticket_fastauth"
        ) {
            return None;
        }
        out["protocol"] = protocol.into();
        out["obfs"] = obfs.into();
        for key in ["protocol-param", "obfs-param"] {
            put(out, key, pr.n.s(key));
        }
        return Some(());
    }

    let (plugin, raw) = pr.plugin();
    if plugin.is_empty() {
        return (raw.is_empty() && insecure != Some(true)).then_some(());
    }
    if raw.is_empty() {
        return None;
    }
    let mut opts = HashMap::new();
    for arg in raw.split([';', '&']).filter(|s| !s.is_empty()) {
        let (key, value) = arg.split_once('=').unwrap_or((arg, ""));
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() || opts.insert(key, value).is_some() {
            return None;
        }
    }
    let get = |key: &str| opts.get(key).copied().unwrap_or_default();
    match plugin.to_ascii_lowercase().as_str() {
        "simple-obfs" | "obfs-local" => {
            let mode = sce_core::decode(get("obfs"));
            if !matches!(mode.as_str(), "tls" | "http")
                || opts
                    .keys()
                    .any(|k| !matches!(k.as_str(), "obfs" | "obfs-host"))
            {
                return None;
            }
            out["plugin"] = "obfs".into();
            out["plugin-opts"]["mode"] = mode.into();
            put(
                &mut out["plugin-opts"],
                "host",
                &sce_core::decode(get("obfs-host")),
            );
        }
        "v2ray-plugin" => {
            if !matches!(get("mode"), "" | "websocket")
                || opts.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "mode" | "host" | "path" | "tls" | "skip-cert-verify"
                    )
                })
            {
                return None;
            }
            out["plugin"] = "v2ray-plugin".into();
            let dst = &mut out["plugin-opts"];
            dst["mode"] = "websocket".into();
            put(dst, "host", get("host"));
            put(dst, "path", get("path"));
            for key in ["tls", "skip-cert-verify"] {
                if let Some(value) = opts.get(key) {
                    dst[key] = match value.trim().to_ascii_lowercase().as_str() {
                        "" | "true" | "1" => true,
                        "false" | "0" => false,
                        _ => return None,
                    }
                    .into();
                }
            }
            if let Some(flag) = insecure {
                if dst.flag("skip-cert-verify").is_some_and(|v| v != flag) {
                    return None;
                }
                dst["skip-cert-verify"] = flag.into();
            }
        }
        _ => return None,
    }
    Some(())
}

fn wireguard(out: &mut Value, pr: &Proxy) -> Option<()> {
    let n = pr.n;
    let safe = |text: &str| {
        !text.is_empty()
            && !text.contains([',', '"', '\'', '\r', '\n', '(', ')', '{', '}', '[', ']'])
    };
    let shared = n.first(&["pre-shared-key", "preshared-key"]);
    let addresses = pr.meta.texts("addresses");
    let allowed: HashSet<_> = n.texts("allowed-ips").into_iter().collect();
    if !safe(pr.server)
        || !safe(n.s("private-key"))
        || !safe(n.s("public-key"))
        || !shared.is_empty() && !safe(shared)
        || n["peers"].as_array().is_some_and(|a| a.len() != 1)
        || !n.s("interface-name").is_empty()
        || n["system"] == true
        || n.number("workers").unwrap_or(0) != 0
        || n.number("listen-port").unwrap_or(0) != 0
        || n.get("allowed-ips").is_some() && allowed != HashSet::from(["0.0.0.0/0", "::/0"])
        || n.texts("dns").iter().any(|s| !safe(s))
        || !(1..=2).contains(&addresses.len())
    {
        return None;
    }
    out["type"] = "wireguard".into();
    out["private-key"] = n["private-key"].clone();
    out["public-key"] = n["public-key"].clone();
    put(out, "preshared-key", shared);
    for addr in addresses {
        let (ip, prefix) = addr
            .split_once('/')
            .map_or((addr, None), |(ip, bits)| (ip, Some(bits)));
        let (key, max) = if ip.parse::<std::net::IpAddr>().ok()?.is_ipv4() {
            ("ip", 32)
        } else {
            ("ipv6", 128)
        };
        if out.get(key).is_some()
            || prefix.is_some_and(|p| !p.parse::<u8>().is_ok_and(|bits| bits <= max))
        {
            return None;
        }
        out[key] = ip.into();
    }
    out.get("ip")?;
    if let Some(dns) = n.get("dns") {
        out["dns"] = dns.clone();
    }
    if let Some(mtu) = n.number("mtu").filter(|v| *v > 0) {
        out["mtu"] = mtu.into();
    }
    if let Some(bytes) = n["reserved"].as_array() {
        if bytes.len() != 3 || !bytes.iter().all(|b| b.as_u64().is_some_and(|v| v <= 255)) {
            return None;
        }
        out["reserved"] = n["reserved"].clone();
    }
    if let Some(keepalive) = n.number("persistent-keepalive").filter(|v| *v > 0) {
        out["keepalive"] = keepalive.into();
    }
    Some(())
}
