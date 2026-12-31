//! v2rayN and v2rayNG profile version 4. A partially representable WireGuard
//! profile is dropped as a unit so its peers cannot silently change routing.
use crate::{
    ExportOptions,
    common::*,
    export::{idle_defaults, mbps},
    xray,
};
use serde_json::{Value, json};

pub fn links(n: &Value, android: bool, options: &ExportOptions) -> Option<String> {
    if !n.s("dialer-proxy").is_empty() {
        return None;
    }
    if n.s("type") == "wireguard"
        && let Some(peers) = n["peers"].as_array()
    {
        if peers.is_empty() {
            return None;
        }
        let mut lines = Vec::new();
        for (i, peer) in peers.iter().enumerate() {
            let name = if peers.len() > 1 {
                format!("{} [Peer {}]", n.s("name"), i + 1)
            } else {
                n.text("name")
            };
            lines.push(profile(n, peer, &name, android, options)?)
        }
        Some(lines.join("\n"))
    } else {
        profile(n, n, n.s("name"), android, options)
    }
}

fn profile(
    n: &Value,
    peer: &Value,
    name: &str,
    android: bool,
    options: &ExportOptions,
) -> Option<String> {
    let kind = n.s("type");
    let host = peer.s("server");
    let number = port(&peer.text("port"))?;
    if host.is_empty() {
        return None;
    }
    let (id, scheme) = match kind {
        "vmess" => (1, "vmess"),
        "ss" => (3, "shadowsocks"),
        "socks5" => (4, "socks"),
        "vless" => (5, "vless"),
        "trojan" => (6, "trojan"),
        "hysteria2" => (7, "hysteria2"),
        "tuic" if !android => (8, "tuic"),
        "wireguard" => (9, "wireguard"),
        "http" if !n.flag("tls") => (10, "http"),
        "anytls" if !android => (11, "anytls"),
        "naive" if !android => (12, "naive"),
        _ => return None,
    };
    let meta = &n["_sce"];
    let gecko = n.s("obfs").eq_ignore_ascii_case("gecko");
    let mut out = json!({"ConfigType":id,"ConfigVersion":4});
    if !android
        && (matches!(kind, "ss" | "tuic" | "anytls" | "naive")
            || kind == "hysteria2" && (gecko || !meta.s("realm-url").is_empty()))
    {
        out["CoreType"] = 24.into();
    }
    out.put("Remarks", name);
    out.put("Address", host);
    out["Port"] = number.into();
    let password = match kind {
        "vmess" | "vless" => n.s("uuid"),
        "wireguard" => n.s("private-key"),
        _ => n.s("password"),
    };
    if password.is_empty() && !matches!(kind, "socks5" | "http") {
        return None;
    }
    out.put("Password", password);
    out.put(
        "Username",
        if kind == "tuic" {
            n.s("uuid")
        } else {
            n.s("username")
        },
    );
    let mut obj = json!({});
    let allow = options
        .skip_cert_verify
        .or_else(|| n["skip-cert-verify"].as_bool());
    if matches!(kind, "vmess" | "vless" | "trojan") {
        let net = transport(n, android, &mut out)?;
        let sec = tls(n, allow, &mut out)?;
        let flow = n.s("flow");
        if !flow.is_empty()
            && (kind == "trojan" && !android
                || net != "raw"
                || !matches!(sec, "tls" | "reality")
                || !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443"))
        {
            return None;
        }
    } else if matches!(kind, "anytls" | "tuic" | "naive") {
        tls(n, allow, &mut out)?;
    }
    let congestion = n.s("congestion-controller").trim().to_ascii_lowercase();
    match kind {
        "vmess" => {
            let aid = or(&n.text("alterId"), "0").parse::<u32>().ok()?;
            let cipher = or(n.s("cipher"), "auto");
            if !uuid(password)
                || android && aid != 0
                || !matches!(
                    cipher.trim().to_ascii_lowercase().as_str(),
                    "aes-128-gcm" | "chacha20-poly1305" | "auto" | "none" | "zero"
                )
            {
                return None;
            }
            obj["AlterId"] = if android {
                aid.into()
            } else {
                aid.to_string().into()
            };
            obj.put("VmessSecurity", cipher);
        }
        "ss" => {
            let method = n.s("cipher");
            if !n.s("plugin").is_empty()
                || n.get("plugin-opts")
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                || !profile_cipher(&method.trim().to_ascii_lowercase(), android)
            {
                return None;
            }
            obj.put("SsMethod", method)
        }
        "vless" => {
            if !matches!(
                n.s("encryption").trim().to_ascii_lowercase().as_str(),
                "" | "none"
            ) || !matches!(n.s("packet-encoding"), "" | "none")
                || n.flag("xudp")
            {
                return None;
            }
            obj.put("Flow", n.s("flow"));
            obj["VlessEncryption"] = "none".into()
        }
        "trojan" => obj.put("Flow", n.s("flow")),
        "hysteria2" => hysteria2(n, android, allow, &mut out, &mut obj)?,
        "tuic" => {
            if !uuid(n.s("uuid"))
                || !n.s("token").is_empty()
                || !matches!(n.s("udp-relay-mode"), "" | "native")
                || n.flag("reduce-rtt")
                || n.flag("disable-sni")
                || !xray::fp(n).is_empty()
                || !matches!(congestion.as_str(), "" | "cubic" | "new_reno" | "bbr")
                || !matches!(n.text("request-timeout").as_str(), "" | "15000")
            {
                return None;
            }
            obj.put("CongestionControl", &congestion)
        }
        "wireguard" => {
            if !n
                .first(&["interface-name", "listen-port", "workers"])
                .is_empty()
                || n.get("system").is_some()
                || peer.s("public-key").is_empty()
                || !matches!(
                    peer.text("allowed-ips").replace(' ', "").as_str(),
                    "" | "0.0.0.0/0,::/0"
                )
                || !matches!(peer.text("persistent-keepalive").as_str(), "" | "0")
            {
                return None;
            }
            let mut addresses = meta.text("addresses");
            if addresses.is_empty() {
                addresses = [n.s("ip"), n.s("ipv6")]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            if addresses.is_empty() {
                return None;
            }
            if android {
                out.put("PublicKey", peer.s("public-key"))
            }
            obj.put("WgPublicKey", peer.s("public-key"));
            obj.put(
                "WgPresharedKey",
                peer.first(&["pre-shared-key", "preshared-key"]),
            );
            obj.put("WgInterfaceAddress", &addresses);
            let reserved = peer.get("reserved").unwrap_or(&n["reserved"]);
            if let Some(items) = reserved.as_array() {
                obj.put(
                    "WgReserved",
                    &items
                        .iter()
                        .map(|v| v.as_u64().map(|v| v.to_string()))
                        .collect::<Option<Vec<_>>>()?
                        .join(","),
                )
            } else {
                obj.put("WgReserved", reserved.as_str().unwrap_or_default())
            }
            if let Some(mtu) = n["mtu"].as_u64().filter(|v| *v > 0) {
                obj["WgMtu"] = mtu.into()
            }
        }
        "anytls" if !idle_defaults(n) => return None,
        "naive" => {
            if !n.text("alpn").is_empty()
                || !xray::fp(n).is_empty()
                || n.flag("skip-cert-verify")
                || allow == Some(true)
                || !matches!(congestion.as_str(), "" | "bbr" | "bbr2" | "cubic" | "reno")
            {
                return None;
            }
            obj.put("CongestionControl", &congestion);
            if let Some(v) = n["insecure-concurrency"].as_u64().filter(|v| *v > 0) {
                obj["InsecureConcurrency"] = v.into()
            }
            for (key, dest) in [("quic", "NaiveQuic"), ("uot", "Uot")] {
                if let Some(v) = n[key].as_bool() {
                    obj[dest] = v.into()
                }
            }
        }
        _ => {}
    }
    out["ProtoExtraObj"] = obj;
    Some(format!(
        "v2rayn://{scheme}/{}",
        base64_url(&out.to_string())
    ))
}

fn profile_cipher(method: &str, android: bool) -> bool {
    match method {
        "aes-256-gcm"
        | "aes-128-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305"
        | "none"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305" => true,
        "chacha20-poly1305" | "xchacha20-poly1305" | "plain" => android,
        "aes-192-gcm" | "aes-128-ctr" | "aes-192-ctr" | "aes-256-ctr" | "aes-128-cfb"
        | "aes-192-cfb" | "aes-256-cfb" | "rc4-md5" | "chacha20-ietf" | "xchacha20" => !android,
        _ => false,
    }
}

fn transport(n: &Value, android: bool, out: &mut Value) -> Option<String> {
    if n.s("network").trim().eq_ignore_ascii_case("websocket") {
        return None;
    }
    let mut net = xray::network(n.s("network"));
    if net == "tcp" {
        net = "raw".into()
    }
    let meta = &n["_sce"];
    if !meta.s("edge").is_empty()
        || !n["ws-opts"]["headers"].s("Edge").is_empty()
        || n["ws-opts"].flag("v2ray-http-upgrade") && net != "httpupgrade"
    {
        return None;
    }
    let header = or(meta.s("header"), "none");
    let mode = meta.s("mode");
    let mut obj = json!({});
    let host = xray::host(n);
    let path = xray::path(n);
    match net.as_str() {
        "raw" if matches!(header, "http" | "none") => {
            obj.put("RawHeaderType", header);
            if header == "http" {
                obj.put("Host", host);
                obj.put("Path", path)
            }
        }
        "kcp"
            if matches!(
                header,
                "none" | "srtp" | "utp" | "wechat-video" | "dtls" | "wireguard" | "dns"
            ) =>
        {
            obj.put("KcpHeaderType", header);
            obj.put("KcpSeed", path);
        }
        "ws" | "httpupgrade" | "http" if net != "http" || android => {
            obj.put("Host", host);
            obj.put("Path", path)
        }
        "grpc" if matches!(mode, "" | "gun" | "multi") => {
            obj.put("GrpcAuthority", meta.s("authority"));
            obj.put("GrpcServiceName", path);
            obj.put("GrpcMode", mode);
        }
        "xhttp" if matches!(mode, "" | "auto" | "packet-up" | "stream-up" | "stream-one") => {
            obj.put("Host", host);
            obj.put("Path", path);
            obj.put("XhttpMode", mode);
            obj.put("XhttpExtra", meta.s("extra"));
        }
        _ => return None,
    }
    out.put("Network", &net);
    out["TransportExtraObj"] = obj;
    Some(net)
}

fn tls(n: &Value, allow: Option<bool>, out: &mut Value) -> Option<&'static str> {
    let key = n["reality-opts"].s("public-key");
    let sid = n["reality-opts"].s("short-id");
    let sec = xray::security(n).trim().to_ascii_lowercase();
    let value = if !key.is_empty() {
        if n.s("type") == "vmess"
            || xray::sni(n).is_empty()
            || !matches!(sec.as_str(), "" | "tls" | "reality")
        {
            return None;
        }
        "reality"
    } else {
        if !sid.is_empty() {
            return None;
        }
        match sec.as_str() {
            "" | "none" => "",
            "tls" => "tls",
            _ => return None,
        }
    };
    out.put("StreamSecurity", value);
    if let Some(v) = allow {
        out.put("AllowInsecure", &v.to_string())
    }
    out.put("Sni", xray::sni(n));
    out.put("Alpn", or(n["_sce"].s("alpn"), &n.text("alpn")));
    out.put("Fingerprint", xray::fp(n));
    out.put("PublicKey", key);
    out.put("ShortId", sid);
    for (key, name) in [
        ("spx", "SpiderX"),
        ("pqv", "Mldsa65Verify"),
        ("pcs", "CertSha"),
        ("ech", "EchConfigList"),
        ("vcn", "VerifyPeerCertByName"),
        ("fm", "Finalmask"),
    ] {
        out.put(name, n["_sce"].s(key))
    }
    Some(value)
}

fn hysteria2(
    n: &Value,
    android: bool,
    allow: Option<bool>,
    out: &mut Value,
    obj: &mut Value,
) -> Option<()> {
    let meta = &n["_sce"];
    let obfs = n.s("obfs").trim().to_ascii_lowercase();
    if !matches!(obfs.as_str(), "" | "salamander" | "gecko")
        || obfs.is_empty() != n.s("obfs-password").is_empty()
        || !matches!(xray::security(n), "" | "tls")
        || !android && (!meta.s("alpn").is_empty() || !n.text("alpn").is_empty())
        || android
            && (!meta.s("realm-url").is_empty() || obfs == "gecko" || !n.s("public-key").is_empty())
    {
        return None;
    }
    out.put("StreamSecurity", "tls");
    if let Some(v) = allow {
        out.put("AllowInsecure", &v.to_string())
    }
    out.put("Sni", xray::sni(n));
    out.put("Alpn", or(meta.s("alpn"), &n.text("alpn")));
    if !android {
        out.put("Cert", n.s("public-key"))
    }
    out.put("CertSha", n.s("fingerprint"));
    out.put("EchConfigList", meta.s("ech"));
    obj.put("SalamanderPass", n.s("obfs-password"));
    obj.put("Hy2RealmUrl", meta.s("realm-url"));
    if obfs == "gecko" {
        let lo = or(meta.s("minPacketSize"), "512");
        let hi = or(meta.s("maxPacketSize"), "1200");
        if lo.starts_with('0') || hi.starts_with('0') || port(lo)? > port(hi)? || port(hi)? > 2048 {
            return None;
        }
        obj.put("GeckoMinPacketSize", lo);
        obj.put("GeckoMaxPacketSize", hi)
    } else if !meta.first(&["minPacketSize", "maxPacketSize"]).is_empty() {
        return None;
    }
    for (k, name) in [("up", "UpMbps"), ("down", "DownMbps")] {
        let value = n.text(k);
        if !value.is_empty() {
            let rate = mbps(&value)?;
            if rate > 0 {
                obj[name] = rate.into()
            }
        }
    }
    obj.put("Ports", &n.s("ports").replace(':', "-"));
    obj.put("HopInterval", &n.text("hop-interval"));
    Some(())
}
