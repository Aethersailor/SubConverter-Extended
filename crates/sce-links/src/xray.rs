use crate::common::*;
use serde_json::{Value, json};
use std::net::IpAddr;

pub const EXTRA: [&str; 8] = [
    "authority",
    "extra",
    "fm",
    "ech",
    "pcs",
    "vcn",
    "pqv",
    "spx",
];
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

pub fn network(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "raw" => "tcp",
        "websocket" => "ws",
        "mkcp" => "kcp",
        "gun" => "grpc",
        "h2" => "http",
        "splithttp" => "xhttp",
        other => other,
    }
    .to_owned()
}

pub fn security(n: &Value) -> &str {
    if let Some(value) = n["_sce"]["security"].as_str() {
        return value;
    }
    if !n["reality-opts"].s("public-key").is_empty() {
        "reality"
    } else if n.flag("tls") || matches!(n.s("type"), "trojan" | "tuic" | "naive") {
        "tls"
    } else {
        ""
    }
}

pub fn host(n: &Value) -> &str {
    let direct = n["ws-opts"]["headers"].first(&["Host", "host"]);
    let http = n["http-opts"]["headers"]["Host"][0]
        .as_str()
        .unwrap_or_default();
    let fallback = if !matches!(n.s("type"), "trojan") && n.s("server").parse::<IpAddr>().is_err() {
        n.s("server")
    } else {
        ""
    };
    or(
        direct,
        or(http, or(n["_sce"].s("host"), or(n.s("host"), fallback))),
    )
}
pub fn path(n: &Value) -> &str {
    if n.s("network") == "grpc" && n.s("type") == "vless" {
        return n["grpc-opts"].s("grpc-service-name");
    }
    let fallback = if n.s("type") == "trojan" { "" } else { "/" };
    let http = n["http-opts"]["path"][0].as_str().unwrap_or_default();
    or(
        n["grpc-opts"].s("grpc-service-name"),
        or(
            n["ws-opts"].s("path"),
            or(http, or(n["_sce"].s("path"), or(n.s("path"), fallback))),
        ),
    )
}
pub fn fp(n: &Value) -> &str {
    n.first(&["client-fingerprint", "fingerprint"])
}
pub fn sni(n: &Value) -> &str {
    n.first(&["servername", "sni"])
}

pub fn apply_tls(n: &mut Value, q: &Value, sec: &str, sni: &str) {
    n["_sce"]["security"] = sec.into();
    n["tls"] = (matches!(sec, "tls" | "reality") || sec == "xtls" && n.s("type") == "vless").into();
    n.put(
        if matches!(n.s("type"), "vmess" | "vless") {
            "servername"
        } else {
            "sni"
        },
        sni,
    );
    n.put("client-fingerprint", q.s("fp"));
    alpn(n, &q.text("alpn"));
    for (k, v) in [("pbk", "public-key"), ("sid", "short-id")] {
        if !q.s(k).is_empty() {
            n["reality-opts"][v] = q[k].clone()
        }
    }
    if matches!(n.s("type"), "vmess" | "vless" | "trojan") {
        for k in EXTRA {
            n["_sce"].put(k, q.s(k))
        }
    }
}

pub(super) fn transport(
    n: &mut Value,
    net: &str,
    header: &str,
    host: &str,
    path: &str,
    mode: &str,
) {
    let trojan = n.s("type") == "trojan";
    let vless = n.s("type") == "vless";
    let grpc = vless && net == "grpc";
    n["network"] = net.into();
    n["_sce"].put("header", header);
    if vless && matches!(net, "ws" | "httpupgrade" | "xhttp") {
        n["_sce"]["explicit-host"] = (!host.is_empty()).into();
    }
    if net == "quic" && !trojan {
        n["_sce"].put("quic-security", host);
        n["_sce"].put("quic-secret", path);
        return;
    }
    let host = if !trojan && !grpc && host.is_empty() && n.s("server").parse::<IpAddr>().is_err() {
        n.s("server")
    } else if trojan {
        host
    } else {
        host.trim()
    }
    .to_owned();
    if net == "grpc" && !vless {
        // Stash needs the actual service name. The legacy VMess path
        // below defaults to "/" even when no service was supplied.
        n["_sce"].put("grpc-service-name", path);
    }
    let path = if trojan {
        path
    } else if vless {
        // A VLESS URI is decoded after trimming, preserving escaped spaces.
        or(path, "/")
    } else {
        or(path, "/").trim()
    };
    n["_sce"].put("mode", if grpc { or(mode, "gun") } else { mode });
    match net {
        "ws" | "httpupgrade" => {
            if !host.is_empty() {
                n["ws-opts"]["headers"]["Host"] = host.into()
            }
            n["ws-opts"]["path"] = path.into();
            if net == "httpupgrade" {
                n["ws-opts"]["v2ray-http-upgrade"] = true.into()
            }
        }
        "grpc" => {
            n["grpc-opts"]["grpc-service-name"] = path.into();
            n["_sce"]["host"] = host.into();
        }
        "http" => {
            if !host.is_empty() {
                n["http-opts"]["headers"]["Host"] = json!([host])
            }
            n["http-opts"]["path"] = json!([path]);
        }
        _ => {
            n["_sce"]["host"] = host.into();
            n["_sce"]["path"] = path.into();
        }
    }
}

pub fn parse(scheme: &str, uri: &Uri) -> Option<Value> {
    if scheme == "vmess1" && !uri.query.is_empty() {
        return kitsunebi(uri);
    }
    if matches!(scheme, "vmess" | "vmess1") && !uri.body.contains('@') {
        let raw = unbase64(uri.body)?;
        if !uri.query.is_empty() {
            return rocket(&raw, &uri.args);
        }
        if raw.contains(" = ") && !raw.trim_start().starts_with('{') {
            return quantumult(&raw);
        }
        return vmess_json(&serde_json::from_str(&raw).ok()?);
    }
    let (user, server, number) = uri.endpoint(true, "")?;
    let kind = if scheme == "trojan-go" {
        "trojan"
    } else {
        scheme
    };
    let mut n = node(kind, server, number, &uri.name);
    let q = &uri.args;
    if kind == "vmess" && !uuid(&user) {
        return legacy_vmess(n, &user, q);
    }
    let trojan = kind == "trojan";
    if user.is_empty() || (!trojan && !uuid(&user)) {
        return None;
    }
    let mut net = network(q.s("type"));
    let header = q.s("headerType");
    let (mut h, mut p) = match net.as_str() {
        "tcp" if header != "http" => ("", ""),
        "tcp" | "ws" | "http" | "httpupgrade" | "xhttp" => (q.s("host"), q.s("path")),
        "kcp" => ("", q.s("seed")),
        "grpc" => ("", q.s("serviceName")),
        "quic" => (q.s("quicSecurity"), q.s("key")),
        _ => return None,
    };
    let mut name = q.s("sni");
    let mut sec = q.s("security");
    if trojan {
        n["password"] = user.into();
        n.put_flag("tfo", uri.raw_arg("tfo"));
        n["_sce"].put("group", q.s("group"));
        if h.is_empty() {
            h = name
        }
        if h.is_empty() {
            name = q.s("peer");
            h = name
        }
        if q.s("ws") == "1" {
            net = "ws".into();
            p = q.s("wspath")
        }
        sec = or(sec, "tls");
    } else {
        n["uuid"] = user.into();
        if kind == "vless" {
            if sec == "reality" && q.get("sni").is_none() && server.parse::<IpAddr>().is_err() {
                name = server
            }
            n["encryption"] = or(q.s("encryption"), "none").into();
            n.put("flow", q.s("flow"));
            n.put("packet-encoding", q.s("packet-encoding"));
        } else {
            n["cipher"] = or(q.s("encryption"), "auto").into();
            n["alterId"] = 0.into();
        }
    }
    transport(
        &mut n,
        &net,
        header,
        h,
        p,
        if matches!(net.as_str(), "grpc" | "xhttp") {
            q.s("mode")
        } else {
            ""
        },
    );
    apply_tls(&mut n, q, sec, name);
    n.put_flag(
        "skip-cert-verify",
        or(uri.raw_arg("insecure"), uri.raw_arg("allowInsecure")),
    );
    // A Trojan share link always enables TLS. The security string is also
    // preserved independently for link round-trips.
    if trojan {
        n["tls"] = true.into();
    }
    Some(n)
}

fn vmess_json(j: &Value) -> Option<Value> {
    let server = j
        .s("add")
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if server.is_empty() || server.contains(['\r', '\n', '\0']) {
        return None;
    }
    let mut n = node("vmess", server, port(&j.text("port"))?, j.s("ps"));
    n["uuid"] = or(j.s("id"), NIL_UUID).into();
    n["alterId"] = j.text("aid").parse::<u32>().unwrap_or_default().into();
    n["cipher"] = or(j.first(&["scy", "encryption"]), "auto").into();
    let net = network(j.s("net"));
    let header = j.s("type");
    let host = j.s("host");
    let (h, p) = match j.text("v").as_str() {
        "" | "1" => host.split_once(';').unwrap_or((host, "")),
        _ => (host, j.s("path")),
    };
    transport(
        &mut n,
        &net,
        header,
        h,
        p,
        if matches!(net.as_str(), "grpc" | "xhttp") {
            header
        } else {
            ""
        },
    );
    apply_tls(&mut n, j, j.s("tls"), j.s("sni"));
    Some(n)
}

fn legacy_vmess(mut n: Value, user: &str, q: &Value) -> Option<Value> {
    let (transport_name, auth) = user.split_once(':')?;
    let (net, tls) = transport_name
        .split_once('+')
        .unwrap_or((transport_name, ""));
    let (id, alter) = auth.rsplit_once('-')?;
    if !uuid(id) {
        return None;
    }
    n["uuid"] = id.into();
    n["alterId"] = alter.parse::<u32>().ok()?.into();
    n["cipher"] = "auto".into();
    let (header, h, p) = match net {
        "tcp" | "kcp" => (q.s("type"), "", ""),
        "ws" | "http" => ("", q.s("host"), q.s("path")),
        "quic" => (q.s("security"), q.s("type"), q.s("key")),
        _ => return None,
    };
    transport(&mut n, net, header, h, p, "");
    apply_tls(&mut n, q, tls, "");
    Some(n)
}

fn rocket(body: &str, q: &Value) -> Option<Value> {
    let (cred, endpoint) = body.rsplit_once('@')?;
    let (cipher, id) = cred.split_once(':')?;
    let (host, number) = authority(endpoint, "", true)?;
    let mut n = node("vmess", host, port(number)?, q.s("remarks"));
    n["cipher"] = or(cipher, "auto").into();
    n["uuid"] = id.into();
    n["alterId"] = q.text("aid").parse::<u32>().unwrap_or_default().into();
    let (net, h, p) = match q.s("obfs") {
        "websocket" => ("ws", q.s("obfsParam"), q.s("path")),
        "" => (q.s("network"), q.s("wsHost"), q.s("wspath")),
        _ => ("tcp", "", ""),
    };
    transport(&mut n, &network(net), "", h, p, "");
    apply_tls(&mut n, q, if q.s("tls") == "1" { "tls" } else { "" }, "");
    Some(n)
}

fn kitsunebi(uri: &Uri) -> Option<Value> {
    let (id, endpoint) = uri.body.split_once('@')?;
    let (host, number) = authority(endpoint.split('/').next()?, "", true)?;
    let mut n = node("vmess", host, port(number)?, &uri.name);
    n["uuid"] = id.into();
    n["cipher"] = "auto".into();
    n["alterId"] = 0.into();
    let q = &uri.args;
    transport(
        &mut n,
        &network(q.s("network")),
        "",
        q.s("ws.host"),
        endpoint.find('/').map(|p| &endpoint[p..]).unwrap_or(""),
        "",
    );
    apply_tls(&mut n, q, if q.s("tls") == "true" { "tls" } else { "" }, "");
    Some(n)
}

fn quantumult(raw: &str) -> Option<Value> {
    let (name, params) = raw.split_once(" = ")?;
    let mut parts = params.split(',').map(str::trim);
    if parts.next()? != "vmess" {
        return None;
    }
    let mut n = node("vmess", parts.next()?, port(parts.next()?)?, name.trim());
    n["cipher"] = parts.next()?.into();
    n["uuid"] = parts.next()?.trim_matches('"').into();
    n["alterId"] = 0.into();
    let mut q = json!({});
    for (key, value) in parts.filter_map(|v| v.split_once('=')) {
        q[key.trim()] = value.trim().trim_matches('"').into()
    }
    n["_sce"].put("group", q.s("group"));
    let mut h = q.s("tls-host");
    let headers = q.s("obfs-header").replace("[Rr][Nn]", "|");
    for pair in headers.split('|') {
        if let Some((k, v)) = pair.split_once(':') {
            if k.eq_ignore_ascii_case("Host") {
                h = v.trim()
            }
            if k.eq_ignore_ascii_case("Edge") {
                n["_sce"].put("edge", v.trim())
            }
        }
    }
    transport(
        &mut n,
        if q.s("obfs") == "ws" { "ws" } else { "tcp" },
        "none",
        h,
        q.s("obfs-path"),
        "",
    );
    apply_tls(&mut n, &q, if q.flag("over-tls") { "tls" } else { "" }, "");
    Some(n)
}

pub fn netch(n: &mut Value, j: &Value) -> Option<()> {
    let trojan = n.s("type") == "trojan";
    let tls = ["TLSSecureType", "TLSSecure", "Security"]
        .iter()
        .map(|k| j.text(k))
        .find(|s| !s.is_empty())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let sec = match tls.as_str() {
        "true" | "1" => "tls",
        "false" | "0" => "none",
        "" if trojan => "tls",
        "" => "none",
        s => s,
    };
    let net = if trojan {
        or(j.s("TransferProtocol"), "tcp").to_owned()
    } else {
        network(j.s("TransferProtocol"))
    };
    let header = if trojan { "" } else { j.s("FakeType") };
    let (h, p) = if !trojan && net == "quic" {
        (j.s("QUICSecure"), j.s("QUICSecret"))
    } else {
        (j.s("Host"), j.s("Path"))
    };
    if trojan {
        if j.s("Password").is_empty() {
            return None;
        }
    } else {
        if !uuid(j.s("UserID")) {
            return None;
        }
        n["uuid"] = j["UserID"].clone();
        n["alterId"] = j.text("AlterID").parse::<u32>().unwrap_or_default().into();
        let default_cipher = if n.s("type") == "vless" {
            "none"
        } else {
            "auto"
        };
        n["cipher"] = or(j.s("EncryptMethod"), default_cipher).into();
        if n.s("type") == "vless" {
            n.put("flow", j.s("Flow"));
        }
        n["_sce"].put("edge", j.s("Edge"));
        n.put(
            "packet-encoding",
            j.first(&["PacketEncoding", "packetEncoding"]),
        );
    }
    transport(
        n,
        &net,
        header,
        h,
        if !trojan && net != "quic" {
            p.trim()
        } else {
            p
        },
        if net == "grpc" && !trojan {
            or(header, "gun")
        } else if net == "xhttp" && n.s("type") == "vless" {
            header
        } else {
            ""
        },
    );
    if net == "grpc" && n.s("type") == "vless" {
        n["grpc-opts"]["grpc-service-name"] = p.into();
    } else if net == "grpc" && !trojan {
        n["_sce"]["grpc-service-name"] = p.into();
    }
    apply_tls(
        n,
        &Value::Null,
        sec,
        if trojan {
            or(j.s("ServerName"), h)
        } else {
            j.s("ServerName")
        },
    );
    if trojan {
        n["tls"] = (sec != "none").into();
    }
    n.put(
        "client-fingerprint",
        j.first(&["FingerPrint", "Fingerprint"]),
    );
    Some(())
}
