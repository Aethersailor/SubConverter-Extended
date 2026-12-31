use rquickjs::{Ctx, Function, Object, Result};
use sce_core::Node;
use serde_json::Value;

// The numbers and default groups are part of the legacy JS ABI.
fn protocol(name: &str, https: bool) -> (u32, &'static str) {
    match name {
        "ss" => (1, "SSProvider"),
        "ssr" => (2, "SSRProvider"),
        "vmess" => (3, "V2RayProvider"),
        "trojan" => (4, "TrojanProvider"),
        "snell" => (5, "SnellProvider"),
        "http" if !https => (6, "HTTPProvider"),
        "https" | "http" => (7, "HTTPProvider"),
        "socks5" => (8, "SocksProvider"),
        "wireguard" => (9, "WireGuardProvider"),
        "vless" => (10, "XRayProvider"),
        "hysteria" => (11, "HysteriaProvider"),
        "hysteria2" => (12, "Hysteria2Provider"),
        "tuic" => (13, "TuicProvider"),
        "anytls" => (14, "AnyTLSProvider"),
        "naive" => (15, "NaiveProvider"),
        "mieru" => (16, "MieruProvider"),
        _ => (0, ""),
    }
}

fn number(v: &Value) -> u32 {
    v.as_u64()
        .and_then(|v| v.try_into().ok())
        .or_else(|| v.as_str()?.parse().ok())
        .unwrap_or_default()
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => v.to_string(),
        _ => String::new(),
    }
}

fn list(v: &Value) -> Vec<&str> {
    match v {
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
        Value::String(s) => vec![s],
        _ => Vec::new(),
    }
}

fn tri<'js>(ctx: &Ctx<'js>, v: &Value) -> Result<Object<'js>> {
    let value = v.as_bool().or_else(|| match v.as_str() {
        Some("true" | "1" | "True" | "TRUE" | "t" | "T") => Some(true),
        Some("false" | "0" | "False" | "FALSE" | "f" | "F") => Some(false),
        _ => v.as_i64().map(|n| n > 0),
    });
    let o = Object::new(ctx.clone())?;
    o.set("value", value.unwrap_or_default())?;
    o.set("isDefined", value.is_some())?;
    Ok(o)
}

pub(super) fn visit<'js>(
    ctx: &Ctx<'js>,
    nodes: &[Node],
    mihomo: bool,
    limits: &super::Limits,
    mut apply: impl FnMut(usize, Object<'js>) -> Result<()>,
) -> Result<()> {
    // Legacy examples parse node.ProxyInfo. Keep it lazy and non-enumerable
    // so JSON.stringify(node) and Object.keys(node) retain their existing ABI.
    let decorate: Function = ctx.eval(
        r#"(node) => Object.defineProperty(node, "ProxyInfo", {
            get() { return JSON.stringify(this); }
        })"#,
    )?;
    let mut previous = None;
    let mut id = 0;
    for (i, n) in nodes.iter().enumerate() {
        if limits.check().is_err() {
            return Err(rquickjs::Error::Unknown);
        }
        if previous != Some(n.group) {
            previous = Some(n.group);
            id = 0;
        }
        let value = project(ctx, n, id, mihomo)?;
        decorate.call::<_, ()>((value.clone(),))?;
        apply(i, value)?;
        id += 1;
    }
    Ok(())
}

/// Construct a detached, null-prototype object with the same field names,
/// insertion order and types as js_traits<Proxy>::wrap. The Go parser exposes
/// only the subset populated by projectProxyOptions in mihomo_bridge.cpp.
pub(super) fn project<'js>(
    ctx: &Ctx<'js>,
    node: &Node,
    id: u32,
    mihomo: bool,
) -> Result<Object<'js>> {
    let n = &node.data;
    let null = &Value::Null;
    let legacy = if mihomo { null } else { n };
    let meta = &legacy["_sce"];
    let tls = legacy["tls"] == true;
    let (kind, default_group) = protocol(n["type"].as_str().unwrap_or_default(), tls);
    let group = if !node.tag.is_empty() || mihomo {
        &node.tag
    } else {
        meta["group"].as_str().unwrap_or(default_group)
    };
    let vless = if kind == 10 { n } else { legacy };
    let hy2 = if kind == 12 { n } else { legacy };
    let ws = &vless["ws-opts"];
    let headers = &ws["headers"];
    let snell = if kind == 5 { legacy } else { null };
    let obfs = &snell["obfs-opts"];
    let first = |values: &[&Value]| {
        values
            .iter()
            .map(|v| text(v))
            .find(|v| !v.is_empty())
            .unwrap_or_default()
    };
    // VLESS gRPC stores a service name, not a transport path. Its Edge
    // header is an ordinary Surge header, separate from the Edge property.
    let vless_legacy = kind == 10 && !mihomo;
    let path = first(&[
        if vless_legacy {
            null
        } else {
            &vless["grpc-opts"]["grpc-service-name"]
        },
        &ws["path"],
        &legacy["http-opts"]["path"][0],
        &meta["path"],
        &legacy["path"],
        &obfs["uri"],
    ]);
    let mut host = first(&[
        &headers["Host"],
        &headers["host"],
        &legacy["http-opts"]["headers"]["Host"][0],
        &meta["host"],
        &legacy["host"],
        &obfs["host"],
    ]);
    if host.is_empty() && !mihomo {
        let server = n["server"].as_str().unwrap_or_default();
        host = match kind {
            14 | 16 => server.to_owned(),
            11 | 12 if legacy["sni"].is_string() && !meta["host"].is_string() => {
                text(&legacy["sni"])
            }
            11 | 12 if server.parse::<std::net::IpAddr>().is_err() => server.to_owned(),
            _ => String::new(),
        };
    }
    let cipher = first(&[&n["method"], &n["cipher"]]);
    let o = Object::new_proto(ctx.clone(), None)?;
    o.set("Type", kind)?;
    o.set("Id", id)?;
    o.set("GroupId", node.group as u32)?;
    o.set("Group", group)?;
    o.set("Remark", node.name())?;
    o.set("Server", text(&n["server"]))?;
    o.set("Port", number(&n["port"]))?;
    o.set("Username", text(&legacy["username"]))?;
    o.set("Password", first(&[&n["password"], &snell["psk"]]))?;
    o.set(
        "EncryptMethod",
        if kind == 10 && !mihomo && cipher.is_empty() {
            "auto"
        } else {
            &cipher
        },
    )?;
    o.set("Plugin", first(&[&meta["plugin"], &legacy["plugin"]]))?;
    o.set("PluginOption", text(&meta["plugin-opts"]))?;
    o.set(
        "Protocol",
        if kind == 11 {
            String::new()
        } else {
            text(&legacy["protocol"])
        },
    )?;
    o.set("ProtocolParam", text(&legacy["protocol-param"]))?;
    o.set(
        "OBFS",
        match kind {
            5 => text(&obfs["mode"]),
            11 => text(&meta["obfs-mode"]),
            12 => String::new(),
            _ => text(&legacy["obfs"]),
        },
    )?;
    o.set(
        "OBFSParam",
        first(&[
            &legacy["obfs-param"],
            if matches!(kind, 11 | 12) {
                &hy2["obfs"]
            } else {
                null
            },
        ]),
    )?;
    o.set("UserId", text(&n["uuid"]))?;
    o.set("AlterId", number(&n["alterId"]))?;
    o.set(
        "TransferProtocol",
        if kind == 5 && !mihomo {
            String::new()
        } else {
            first(&[&n["network"], &legacy["transport"]])
        },
    )?;
    o.set(
        "FakeType",
        if kind == 11 {
            text(&legacy["protocol"])
        } else {
            text(&meta["header"])
        },
    )?;
    o.set(
        "TLSSecure",
        (tls && kind != 13) || meta["realm-url"].is_string(),
    )?;
    o.set("Host", host)?;
    o.set("Path", path)?;
    o.set(
        "Edge",
        if vless_legacy {
            text(&meta["edge"])
        } else {
            first(&[&headers["Edge"], &headers["edge"], &meta["edge"]])
        },
    )?;
    o.set("QUICSecure", text(&meta["quic-security"]))?;
    o.set("QUICSecret", text(&meta["quic-secret"]))?;
    o.set("UDP", tri(ctx, &n["udp"])?)?;
    o.set("TCPFastOpen", tri(ctx, &legacy["tfo"])?)?;
    let insecure = if mihomo && n["_sce"]["explicit_http"] == true {
        &n["skip-cert-verify"]
    } else {
        &hy2["skip-cert-verify"]
    };
    o.set("AllowInsecure", tri(ctx, insecure)?)?;
    o.set("TLS13", tri(ctx, &legacy["tls13"])?)?;
    o.set("SnellVersion", number(&legacy["version"]))?;
    o.set("SnellReuse", tri(ctx, &legacy["reuse"])?)?;
    o.set(
        "SnellUserKey",
        first(&[&snell["userkey"], &snell["user-key"]]),
    )?;
    o.set("SnellNetwork", text(&snell["network"]))?;
    o.set("SnellMode", text(&legacy["mode"]))?;
    o.set("SnellUDPPort", number(&legacy["udp-port"]))?;
    o.set("ShadowTLSPassword", text(&legacy["shadow-tls-password"]))?;
    o.set("ShadowTLSSNI", text(&legacy["shadow-tls-sni"]))?;
    o.set("ShadowTLSVersion", number(&legacy["shadow-tls-version"]))?;
    o.set("ServerName", first(&[&n["sni"], &n["servername"]]))?;
    o.set("SelfIP", text(&legacy["ip"]))?;
    o.set("SelfIPv6", text(&legacy["ipv6"]))?;
    o.set(
        "PublicKey",
        first(&[&vless["reality-opts"]["public-key"], &legacy["public-key"]]),
    )?;
    o.set("PrivateKey", text(&legacy["private-key"]))?;
    o.set("PreSharedKey", text(&legacy["pre-shared-key"]))?;
    o.set("DnsServers", list(&legacy["dns"]))?;
    o.set("Mtu", number(&legacy["mtu"]))?;
    let allowed = list(&legacy["allowed-ips"]);
    o.set(
        "AllowedIPs",
        if allowed.is_empty() {
            "0.0.0.0/0, ::/0".to_owned()
        } else {
            allowed.join(", ")
        },
    )?;
    o.set("KeepAlive", number(&legacy["persistent-keepalive"]))?;
    o.set("TestUrl", text(&legacy["test-url"]))?;
    let client_id = match legacy["reserved"].as_array() {
        Some(bytes) => bytes.iter().map(text).collect::<Vec<_>>().join(","),
        None => text(&legacy["client-id"]),
    };
    o.set("ClientId", client_id)?;
    let ports = first(&[&hy2["ports"], &legacy["port-range"]]);
    let ports = if kind == 12 && meta["additional-ports"] == true {
        ports
            .strip_prefix(&format!("{},", number(&n["port"])))
            .unwrap_or(&ports)
    } else {
        &ports
    };
    o.set("Ports", ports)?;
    o.set("Auth", text(&legacy["auth"]))?;
    o.set("AuthStr", text(&legacy["auth-str"]))?;
    let alpn = list(&vless["alpn"]);
    let raw_alpn = meta["alpn"].as_str();
    o.set(
        "Alpn",
        match kind {
            11..=13 => raw_alpn
                .or_else(|| alpn.first().copied())
                .unwrap_or_default(),
            _ => "",
        },
    )?;
    o.set(
        "AlpnList",
        if raw_alpn.is_some() { Vec::new() } else { alpn },
    )?;
    o.set("UpMbps", text(&legacy["up"]))?;
    o.set("DownMbps", text(&legacy["down"]))?;
    o.set("HysteriaHopInterval", text(&legacy["hop-interval"]))?;
    o.set("MieruProfile", text(&meta["profile"]))?;
    o.set("MieruSourceId", text(&meta["source-id"]))?;
    o.set("MieruSourceRemark", text(&meta["source-remark"]))?;
    o.set("MieruBindingIndex", number(&meta["index"]))?;
    o.set("MieruHasUnknownParameters", meta["unknown"] == true)?;
    o.set("MieruHandshakeMode", text(&meta["handshake-mode"]))?;
    o.set("MieruTrafficPattern", text(&meta["traffic-pattern"]))?;
    o.set("Insecure", first(&[&meta["insecure"], &legacy["insecure"]]))?;
    Ok(o)
}
