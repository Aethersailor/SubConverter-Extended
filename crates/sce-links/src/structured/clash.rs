use super::*;

pub(super) fn parse(root: &Value, surge_vless: bool) -> Option<Vec<Value>> {
    let proxies = root.get("proxies").or_else(|| root.get("Proxy"))?;
    Some(
        entries(proxies)
            .filter_map(|v| proxy(v, surge_vless))
            .collect(),
    )
}

pub(super) fn proxy(src: &Value, surge_vless: bool) -> Option<Value> {
    let kind = src.s("type");
    if kind == "wireguard" {
        return wireguard::parse(src, wireguard::Schema::Clash);
    }
    if kind == "mieru" {
        return mieru_config(src);
    }
    let mut n = profile_node(
        kind,
        src.s("server"),
        port(&src.text("port"))?,
        &src.text("name"),
    )?;
    if kind == "vmess" && src.s("uuid").len() < 36 {
        // Legacy Clash import counts the source as parsed. Use the same
        // untyped placeholder as nullnode, never a usable VMess proxy.
        return Some(json!({}));
    }
    if !matches!(kind, "socks5" | "http" | "tuic") {
        n.put_flag("udp", &src.text("udp"));
    }
    if !matches!(kind, "socks5" | "vless") || kind == "vless" && surge_vless {
        n.put_flag("skip-cert-verify", &src.text("skip-cert-verify"));
    }
    if src["alpn"].is_array()
        && matches!(
            kind,
            "trojan" | "vmess" | "vless" | "anytls" | "tuic" | "hysteria" | "hysteria2"
        )
    {
        let protocols = strings(&src["alpn"]);
        if !protocols.is_empty() {
            n["alpn"] = protocols.into();
        }
    }
    match kind {
        "ss" => shadowsocks(&mut n, src),
        "ssr" => {
            copy_text(&mut n, src, &["password", "cipher", "protocol", "obfs"]);
            if n.s("cipher") == "dummy" {
                n["cipher"] = "none".into();
            }
            for (key, alias) in [
                ("obfs-param", "obfsparam"),
                ("protocol-param", "protocolparam"),
            ] {
                n.put(
                    key,
                    &src.text(if src.get(key).is_some() { key } else { alias }),
                );
            }
        }
        "socks5" | "http" => {
            copy_text(&mut n, src, &["username", "password"]);
            if kind == "http" {
                n["tls"] = (src.text("tls") == "true").into();
            }
        }
        "vmess" | "vless" | "trojan" => xray_proxy(&mut n, src, surge_vless)?,
        "snell" => {
            copy_text(&mut n, src, &["psk", "client-fingerprint"]);
            n["version"] = src.text("version").parse::<u16>().unwrap_or(0).into();
            if !src.text("reuse").is_empty() {
                n["reuse"] = tri(&src.text("reuse"))?.into();
            }
            let opts = &src["obfs-opts"];
            copy_text(&mut n["obfs-opts"], opts, &["mode", "host"]);
            if opts.s("mode") == "shadow-tls" {
                n.put("shadow-tls-password", &opts.text("password"));
                n.put("shadow-tls-sni", opts.s("host"));
                n["shadow-tls-version"] = opts.text("version").parse::<u16>().unwrap_or(0).into();
                if opts["alpn"].is_array() {
                    n["alpn"] = strings(&opts["alpn"]).into();
                }
            }
        }
        "hysteria" => {
            copy_text(&mut n, src, &["auth", "obfs"]);
            for (key, aliases) in [
                ("auth-str", &["auth_str", "auth-str", "password"][..]),
                ("up", &["up", "up_mbps"]),
                ("down", &["down", "down_mbps"]),
                ("sni", &["sni", "server-name"]),
                ("hop-interval", &["hop-interval", "hop_interval"]),
            ] {
                if let Some(value) = aliases.iter().map(|k| src.text(k)).find(|s| !s.is_empty()) {
                    n[key] = value.into();
                }
            }
            // The legacy Clash importer leaves an absent protocol as the
            // unsupported sentinel "none". An explicitly empty one means UDP.
            let protocol = or(src.get("protocol")?.as_str()?.trim(), "udp").to_ascii_lowercase();
            if !matches!(protocol.as_str(), "udp" | "wechat-video" | "faketcp")
                || n.s("up").is_empty()
                || n.s("down").is_empty()
                || !modern::valid_interval(n.s("hop-interval"))
            {
                return None;
            }
            n["protocol"] = protocol.into();
            let spec = src.first(&["ports", "port-range"]);
            if !spec.is_empty() {
                n["ports"] = port_spec(spec)?.0.into();
            }
            n["_sce"].put("insecure", &src.text("skip-cert-verify"));
            n["tls"] = true.into();
        }
        "hysteria2" => {
            copy_text(
                &mut n,
                src,
                &["up", "down", "sni", "obfs", "obfs-password", "fingerprint"],
            );
            n.put("ports", or(&src.text("ports"), src.s("port-range")));
            n.put("password", or(&src.text("password"), &src.text("auth")));
        }
        "anytls" => {
            copy_text(&mut n, src, &["password", "sni", "client-fingerprint"]);
            anytls(&mut n, src, false);
        }
        "tuic" => {
            copy_text(
                &mut n,
                src,
                &[
                    "password",
                    "uuid",
                    "congestion-controller",
                    "udp-relay-mode",
                    "sni",
                    "token",
                ],
            );
            for key in ["disable-sni", "reduce-rtt"] {
                n[key] = src.flag(key).into();
            }
            n["request-timeout"] = src
                .text("request-timeout")
                .parse::<u16>()
                .unwrap_or(0)
                .into();
        }
        _ => return None,
    }
    Some(n)
}

fn mieru_config(src: &Value) -> Option<Value> {
    let (server, range) = (src.s("server"), src.s("port-range"));
    let number = src.text("port");
    if server.is_empty()
        || !clean(server)
        || !range.is_empty() && !matches!(number.as_str(), "" | "0")
        || src.text("username").is_empty()
        || src.text("password").is_empty()
    {
        return None;
    }
    let transport = or(src.s("transport"), "TCP");
    let mux = or(src.s("multiplexing"), "MULTIPLEXING_LOW");
    mieru::validate(mux, src.s("handshake-mode"), src.s("traffic-pattern"))?;
    let binding = mieru::binding(or(range, &number), transport)?;
    let mut n = profile_node("mieru", server, port(&binding).unwrap_or(0), src.s("name"))?;
    if binding.contains('-') {
        n["port-range"] = binding.into();
    }
    n["multiplexing"] = mux.into();
    n["transport"] = transport.into();
    copy_text(&mut n, src, &["username", "password"]);
    copy_text(&mut n["_sce"], src, &["handshake-mode", "traffic-pattern"]);
    for key in ["udp", "skip-cert-verify"] {
        n.put_flag(key, &src.text(key));
    }
    Some(n)
}

fn shadowsocks(n: &mut Value, src: &Value) {
    let cipher = src.s("cipher");
    n["cipher"] = match cipher {
        "AEAD_CHACHA20_POLY1305" => "chacha20-ietf-poly1305".into(),
        c if c.contains("AEAD") => c
            .replace("AEAD_", "")
            .replace('_', "-")
            .to_ascii_lowercase()
            .into(),
        c => c.into(),
    };
    n["password"] = src.text("password").into();
    let opts = &src["plugin-opts"];
    match src.s("plugin") {
        "obfs" => simple_obfs(n, "obfs-local", opts.s("mode"), opts.s("host")),
        "v2ray-plugin" => {
            let mut raw = format!("mode={};", opts.s("mode"));
            if opts.flag("tls") {
                raw.push_str("tls;");
            }
            for key in ["host", "path"] {
                if !opts.s(key).is_empty() {
                    raw.push_str(&format!("{key}={};", opts.s(key)));
                }
            }
            if opts.flag("mux") {
                raw.push_str("mux=4;");
            }
            add_plugin(n, "v2ray-plugin", &raw);
        }
        "" if src.get("plugin").is_none() && src.get("obfs").is_some() => {
            simple_obfs(n, "obfs-local", src.s("obfs"), src.s("obfs-host"))
        }
        _ => {}
    }
}

fn xray_proxy(n: &mut Value, src: &Value, surge: bool) -> Option<()> {
    let kind = src.s("type");
    let vless = kind == "vless";
    let trojan = kind == "trojan";
    let id = src.s("uuid");
    if vless && surge && id.is_empty() {
        return None;
    }
    let net = match src.s("network") {
        "ws" => "ws",
        "grpc" => "grpc",
        _ if trojan => "tcp",
        "" | "tcp" => "tcp",
        "http" => "http",
        "h2" => "h2",
        "xhttp" if vless && surge => "xhttp",
        _ if vless => return None,
        other => other,
    };
    let sni = src.s(if trojan || vless && src.get("sni").is_some() {
        "sni"
    } else {
        "servername"
    });
    let ws = &src["ws-opts"];
    let grpc = &src["grpc-opts"];
    let xhttp = &src["xhttp-opts"];
    let headers = if net == "xhttp" {
        &xhttp["headers"]
    } else if !trojan && src.get("ws-opts").is_none() {
        &src["ws-headers"]
    } else {
        &ws["headers"]
    };
    let (mut host, path) = match net {
        "ws" => (
            headers.first(&["Host", "host"]),
            if !trojan && src.get("ws-opts").is_none() {
                src.s("ws-path")
            } else {
                ws.s("path")
            },
        ),
        "grpc" => (
            if trojan { "" } else { src.s("servername") },
            grpc.s("grpc-service-name"),
        ),
        "xhttp" if vless => (xhttp.s("host"), xhttp.s("path")),
        "http" | "tcp" if net == "http" || vless => (
            src["http-opts"]["headers"]["Host"][0]
                .as_str()
                .unwrap_or(""),
            src["http-opts"]["path"][0].as_str().unwrap_or(""),
        ),
        "h2" => (
            src["h2-opts"]["host"][0].as_str().unwrap_or(""),
            src["h2-opts"].s("path"),
        ),
        _ => ("", ""),
    };
    let reality = &src["reality-opts"];
    let mut mode = "";
    if trojan {
        n["password"] = src.text("password").into();
        n["client-fingerprint"] = src
            .get("client-fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("chrome")
            .into();
        host = or(host, sni);
    } else {
        xray_id(n, id, &src.text("alterId"), src.s("cipher"));
        if vless {
            copy_text(n, src, &["flow", "client-fingerprint", "packet-encoding"]);
            if src.get("reality-opts").is_some() {
                if !surge {
                    host = sni;
                }
                copy_text(&mut n["reality-opts"], reality, &["public-key", "short-id"]);
            }
            if surge {
                surge_options(n, src)?;
                mode = match net {
                    "xhttp" => xhttp.s("mode"),
                    "grpc" => grpc.s("grpc-mode"),
                    _ => "",
                };
            }
        } else if net == "ws" {
            n["_sce"].put("edge", headers.s("Edge"));
        }
    }
    let security = if trojan || src.text("tls") == "true" {
        "tls"
    } else {
        ""
    };
    xray::apply_tls(n, &Value::Null, security, sni);
    xray::transport(
        n,
        &xray::network(net),
        if vless { "none" } else { "" },
        host,
        if vless { path.trim() } else { path },
        mode,
    );
    if vless {
        if net == "ws" && ws.flag("v2ray-http-upgrade") {
            n["ws-opts"]["v2ray-http-upgrade"] = true.into();
        }
        if surge {
            set_headers(
                n,
                if net == "xhttp" {
                    "xhttp-opts"
                } else {
                    "ws-opts"
                },
                headers,
                false,
            )?;
        }
    }
    Some(())
}

fn surge_options(n: &mut Value, src: &Value) -> Option<()> {
    let ws = &src["ws-opts"];
    let grpc = &src["grpc-opts"];
    let reality = &src["reality-opts"];
    if [
        "certificate",
        "private-key",
        "jls-opts",
        "restls-opts",
        "shadow-tls-opts",
    ]
    .iter()
    .any(|k| src.get(k).is_some())
        || src["ech-opts"].flag("enable")
        || src["smux"].flag("enabled")
        || src.flag("packet-addr")
        || ws.text("max-early-data").parse::<u64>().unwrap_or(0) > 0
        || ws.flag("v2ray-http-upgrade-fast-open")
        || src.get("reality-opts").is_some() && reality.s("public-key").is_empty()
        || grpc.get("grpc-user-agent").is_some()
        || src["xhttp-opts"].as_object().is_some_and(|m| {
            m.keys()
                .any(|k| !matches!(k.as_str(), "path" | "host" | "mode" | "headers"))
        })
    {
        return None;
    }
    copy_text(n, src, &["encryption", "dialer-proxy"]);
    n.put_flag("tfo", &src.text("tfo"));
    for (key, value) in [
        ("pcs", src.s("fingerprint")),
        ("vcn", src.s("name-cert-verify")),
        ("pqv", reality.s("mldsa65-verify")),
        ("authority", grpc.s("grpc-authority")),
    ] {
        n["_sce"].put(key, value);
    }
    Some(())
}
