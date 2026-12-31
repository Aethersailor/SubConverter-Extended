use super::*;

pub(super) fn parse(root: &Value, surge: bool) -> Option<Vec<Value>> {
    if !root["outbounds"].is_array() && !root["endpoints"].is_array() {
        return None;
    }
    let mut nodes: Vec<_> = entries(&root["outbounds"])
        .filter_map(|src| proxy(src, surge))
        .collect();
    nodes.extend(
        entries(&root["endpoints"])
            .filter(|s| s.s("type") == "wireguard")
            .filter_map(|s| wireguard::parse(s, wireguard::Schema::Endpoint)),
    );
    Some(nodes)
}

fn proxy(src: &Value, surge: bool) -> Option<Value> {
    let kind = match src.s("type") {
        "shadowsocks" => "ss",
        "socks" => "socks5",
        k @ ("vmess" | "vless" | "trojan" | "snell" | "wireguard" | "http" | "hysteria"
        | "hysteria2" | "anytls" | "naive" | "tuic") => k,
        _ => return None,
    };
    let tls = &src["tls"];
    if let Some(items) = tls.get("alpn")
        && (!items.is_array() || entries(items).any(|v| !v.is_string()))
    {
        return None;
    }
    if kind == "wireguard" {
        return wireguard::parse(src, wireguard::Schema::Outbound);
    }
    let reality = &tls["reality"];
    // The legacy importer distinguishes a missing TLS block ("false")
    // from an existing block with enabled=false ("") in Xray links.
    let sec = if !tls.is_object() {
        "false"
    } else if reality.is_object() && !(surge && kind == "vless" && reality["enabled"] == false) {
        "reality"
    } else if tls["enabled"] == true {
        "tls"
    } else {
        ""
    };
    let mut number = src.text("server_port");
    let mut ports = String::new();
    if matches!(kind, "hysteria" | "hysteria2")
        && let Some(value) = src.get("server_ports")
        && (kind == "hysteria" || value.is_array())
    {
        if !(value.is_string() || value.is_array()) || entries(value).any(|v| !v.is_string()) {
            return None;
        }
        if kind == "hysteria2"
            && entries(value)
                .any(|v| modern::port_range(&v.as_str().unwrap_or("").replace(':', "-")).is_none())
        {
            return None;
        }
        let (spec, first) = port_spec(&strings(value).join(","))?;
        number = first.to_string();
        ports = spec;
    }
    let mut n = profile_node(kind, src.s("server"), port(&number)?, src.s("tag"))?;
    let sni = tls.s("server_name");
    let skip = kind == "vless" && !surge;
    if matches!(kind, "trojan" | "anytls" | "naive") && !matches!(sec, "tls" | "reality") {
        return None;
    }
    if matches!(
        kind,
        "vmess" | "vless" | "trojan" | "tuic" | "anytls" | "naive"
    ) {
        let sni = if kind == "vless" && surge && tls["disable_sni"] == true {
            "off"
        } else {
            sni
        };
        let q = json!({"fp":tls["utls"].s("fingerprint")});
        xray::apply_tls(&mut n, &q, sec, sni);
        if sec == "reality" {
            n["reality-opts"].put("public-key", reality.s("public_key"));
            n["reality-opts"].put("short-id", reality.s("short_id"));
        }
    }
    if !skip
        && kind != "socks5"
        && let Some(flag) = tls["insecure"].as_bool()
    {
        n["skip-cert-verify"] = flag.into();
    }
    if !matches!(kind, "anytls" | "naive" | "tuic" | "socks5") {
        if skip {
            n["_sce"].put_flag("singbox-tfo", &src.text("tcp_fast_open"));
        } else {
            n.put_flag("tfo", &src.text("tcp_fast_open"));
        }
    }
    if !matches!(kind, "http" | "ss" | "socks5") && entries(&tls["alpn"]).next().is_some() {
        n["alpn"] = tls["alpn"].clone();
    }
    match kind {
        "ss" => {
            n["cipher"] = src.text("method").into();
            n["password"] = src.text("password").into();
            add_plugin(&mut n, src.s("plugin"), src.s("plugin_opts"));
        }
        "http" | "socks5" => {
            copy_text(&mut n, src, &["username", "password"]);
            if kind == "http" {
                n["tls"] = (sec == "tls").into();
                n["_sce"]["group"] = "".into();
            }
        }
        "vmess" | "vless" | "trojan" => xray_proxy(&mut n, src, surge)?,
        "snell" => snell(&mut n, src)?,
        "hysteria" | "hysteria2" => {
            n.put("ports", &ports);
            n.put("sni", sni);
            for k in ["up", "down"] {
                n.put(k, or(&src.text(k), &src.text(&format!("{k}_mbps"))));
            }
            if kind == "hysteria" {
                if sec != "tls"
                    || n.s("up").is_empty()
                    || n.s("down").is_empty()
                    || !modern::valid_interval(src.s("hop_interval"))
                {
                    return None;
                }
                copy_text(&mut n, src, &["auth", "obfs"]);
                n.put("auth-str", src.s("auth_str"));
                n.put("hop-interval", src.s("hop_interval"));
                n["protocol"] = "udp".into();
                n["tls"] = true.into();
                n.put("network", network(src, false)?);
            } else {
                n["password"] = src.text("password").into();
                n["_sce"]["host"] = reality.s("server_name").into();
                n.put("public-key", tls.s("certificate"));
                n.put("obfs", src["obfs"].s("type"));
                n.put("obfs-password", src["obfs"].s("password"));
            }
        }
        "anytls" => {
            n["password"] = src.text("password").into();
            anytls(&mut n, src, true);
        }
        "tuic" => {
            copy_text(&mut n, src, &["uuid", "password"]);
            n.put("congestion-controller", src.s("congestion_control"));
            n.put("udp-relay-mode", src.s("udp_relay_mode"));
            if let Some(v) = src["zero_rtt_handshake"].as_bool() {
                n["reduce-rtt"] = v.into();
            }
            if let Some(v) = tls["disable_sni"].as_bool() {
                n["disable-sni"] = v.into();
            }
        }
        "naive" => {
            if src.text("password").is_empty() {
                return None;
            }
            copy_text(&mut n, src, &["username", "password"]);
            for (from, to) in [("quic", "quic"), ("udp_over_tcp", "udp-over-tcp")] {
                if let Some(value) = src.get(from) {
                    n[to] = value.as_bool()?.into();
                }
            }
            if let Some(value) = src.get("insecure_concurrency") {
                n["insecure-concurrency"] = u32::try_from(value.as_u64()?).ok()?.into();
            }
            n.put("congestion-controller", src.s("quic_congestion_control"));
        }
        _ => return None,
    }
    Some(n)
}

fn xray_proxy(n: &mut Value, src: &Value, surge: bool) -> Option<()> {
    let kind = src.s("type");
    let t = &src["transport"];
    let net = if t.is_object() { t.s("type") } else { "tcp" };
    let reality_host = if t.is_object() {
        src["tls"]["reality"].s("server_name")
    } else {
        ""
    };
    let (host, path) = match net {
        "tcp" => (reality_host, ""),
        "http" => {
            let h = match t.get("host") {
                None => reality_host,
                Some(Value::String(v)) => v,
                Some(Value::Array(a)) => a.first()?.as_str()?,
                _ => return None,
            };
            (h, t.s("path"))
        }
        "ws" if t["headers"].is_object() => (t["headers"].s("Host"), t.s("path")),
        "ws" => (reality_host, t.s("path")),
        "grpc" => (reality_host, t.s("service_name")),
        "httpupgrade" => (t.s("host"), t.s("path")),
        _ => return None,
    };
    if kind == "trojan" {
        n["password"] = src.text("password").into();
    } else {
        let id = src.s("uuid");
        if kind == "vmess" && id.len() < 36 || kind == "vless" && surge && id.is_empty() {
            return None;
        }
        let aid = src.text("alter_id");
        xray_id(
            n,
            id,
            if kind == "vmess" { &aid } else { "0" },
            src.s("security"),
        );
    }
    xray::transport(
        n,
        net,
        if kind == "vless" { "none" } else { "" },
        host,
        if kind == "vless" { path.trim() } else { path },
        if net == "grpc" { "gun" } else { "" },
    );
    if kind == "vmess" && net == "ws" {
        n["_sce"].put("edge", t["headers"].s("Edge"));
    }
    if net == "grpc" && kind != "vless" {
        n["_sce"]["grpc-service-name"] = path.into();
    }
    if kind == "vless" {
        if net == "grpc" {
            n["grpc-opts"]["grpc-service-name"] = path.into();
        }
        n.put("flow", src.s("flow"));
        n.put("packet-encoding", src.s("packet_encoding"));
        if surge {
            if src["tls"].as_object().is_some_and(|m| {
                m.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "enabled"
                            | "server_name"
                            | "insecure"
                            | "alpn"
                            | "reality"
                            | "utls"
                            | "disable_sni"
                    )
                })
            }) || t.get("max_early_data").is_some() && t.text("max_early_data") != "0"
            {
                return None;
            }
            n.put("dialer-proxy", src.s("detour"));
            set_headers(n, "ws-opts", &t["headers"], true)?;
        }
    }
    Some(())
}

fn network(src: &Value, strict: bool) -> Option<&'static str> {
    let Some(raw) = src.get("network") else {
        return Some("");
    };
    let items = if let Some(s) = raw.as_str() {
        if !strict && s.trim().is_empty() {
            return Some("");
        }
        vec![s]
    } else {
        raw.as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?
    };
    let (mut tcp, mut udp) = (false, false);
    for item in items {
        let normalized;
        let value = if strict {
            item
        } else {
            normalized = item.trim().to_ascii_lowercase();
            &normalized
        };
        match value {
            "tcp" if !strict || !tcp => tcp = true,
            "udp" if !strict || !udp => udp = true,
            _ => return None,
        }
    }
    match (tcp, udp) {
        (true, true) => Some(""),
        (true, false) => Some("tcp"),
        (false, true) => Some("udp"),
        _ => None,
    }
}

fn snell(n: &mut Value, src: &Value) -> Option<()> {
    for (key, v) in src.as_object()? {
        let valid = match key.as_str() {
            "type" | "tag" | "server" | "psk" | "userkey" | "obfs_mode" | "obfs_host" | "mode" => {
                v.is_string()
            }
            "reuse" | "tcp_fast_open" => v.is_boolean(),
            "version" | "server_port" => v.is_u64(),
            "network" => true,
            _ => false,
        };
        if !valid {
            return None;
        }
    }
    let pass = src.s("psk");
    let (obfs, host, mode) = (src.s("obfs_mode"), src.s("obfs_host"), src.s("mode"));
    if pass.is_empty() || src.s("userkey").len() > 255 {
        return None;
    }
    let version = src["version"].as_u64()?;
    match version {
        4 if mode.is_empty()
            && (obfs == "http" || matches!(obfs, "" | "none") && host.is_empty()) =>
        {
            if obfs == "http" {
                n["obfs-opts"] = json!({"mode":"http","host":host});
            }
        }
        6 if (12..=255).contains(&pass.len())
            && obfs.is_empty()
            && host.is_empty()
            && matches!(mode, "" | "default" | "unshaped" | "unsafe-raw") =>
        {
            n.put("mode", mode)
        }
        _ => return None,
    }
    let networks = network(src, true)?;
    n["udp"] = (networks != "tcp").into();
    n.put("network", networks);
    n["version"] = version.into();
    copy_text(n, src, &["psk", "userkey"]);
    n.put_flag("reuse", &src.text("reuse"));
    Some(())
}
