use crate::{common::*, xray};
use serde_json::{Value, json};
use std::net::IpAddr;

pub fn parse(scheme: &str, uri: &Uri) -> Option<Value> {
    let kind = match scheme {
        "hy2" | "hysteria2" | "hysteria2+realm" | "hysteria2+realm+http" => {
            return hysteria2(scheme, uri);
        }
        "hy" | "hysteria" => "hysteria",
        "naive+quic" | "naive+https" => "naive",
        "tuic" | "wireguard" | "anytls" => scheme,
        _ => return None,
    };
    let q = &uri.args;
    let (user, host, number) = uri.endpoint(
        kind == "wireguard",
        if matches!(kind, "naive" | "anytls") {
            "443"
        } else {
            ""
        },
    )?;
    if kind != "hysteria" && user.is_empty() {
        return None;
    }
    let mut n = node(kind, host, number, &uri.name);
    if kind == "wireguard" {
        wireguard(&mut n, &user, q)?;
        return Some(n);
    }
    if kind == "hysteria" {
        n["tls"] = true.into();
        alpn(&mut n, q.s("alpn"));
    } else {
        xray::apply_tls(&mut n, q, or(q.s("security"), "tls"), q.s("sni"));
        if kind != "tuic" {
            n.put("client-fingerprint", q.first(&["fp", "fingerprint"]));
        }
    }
    n.put_flag(
        "skip-cert-verify",
        q.first(&["insecure", "allow_insecure", "allow-insecure"]),
    );
    let option = |a, b, default: u16| {
        let value = q.first(&[a, b]).trim();
        let raw = if a.starts_with("idle_") {
            value.strip_suffix('s').unwrap_or(value)
        } else {
            value
        };
        raw.parse::<u16>().unwrap_or(default)
    };
    match kind {
        "tuic" => {
            n["_sce"].put("alpn", q.s("alpn"));
            if let Some((id, password)) = user.split_once(':') {
                if !uuid(id) || password.is_empty() {
                    return None;
                }
                n["uuid"] = id.into();
                n["password"] = password.into();
            } else {
                n["token"] = user.into()
            }
            n.put("token", q.s("token"));
            n["udp-relay-mode"] =
                or(q.first(&["udp_relay_mode", "udp-relay-mode"]), "native").into();
            n.put(
                "congestion-controller",
                q.first(&["congestion_control", "congestion-controller"]),
            );
            n.put_flag(
                "reduce-rtt",
                q.first(&[
                    "zero_rtt_handshake",
                    "zero-rtt-handshake",
                    "reduce_rtt",
                    "reduce-rtt",
                ]),
            );
            n.put_flag("disable-sni", q.first(&["disable_sni", "disable-sni"]));
            n["request-timeout"] = option("request_timeout", "request-timeout", 15000).into();
        }
        "anytls" => {
            // v1 keeps the declared security type, but this URI importer
            // leaves the independent TLSSecure flag unset.
            n["tls"] = false.into();
            n["password"] = user.into();
            n["idle-session-check-interval"] = option(
                "idle_session_check_interval",
                "idle-session-check-interval",
                30,
            )
            .into();
            n["idle-session-timeout"] =
                option("idle_session_timeout", "idle-session-timeout", 30).into();
            n["min-idle-session"] = option("min_idle_session", "min-idle-session", 0).into();
            n.put_flag("udp", q.s("udp"));
            n.put_flag("tfo", q.s("tfo"));
        }
        "naive" => {
            n["tls"] = true.into();
            let (username, password) = user.split_once(':').unwrap_or(("", &user));
            if password.is_empty() {
                return None;
            }
            n.put("username", username);
            n["password"] = password.into();
            n["quic"] = (scheme == "naive+quic").into();
            let concurrency = q.s("insecure-concurrency");
            if !concurrency.is_empty() {
                if !concurrency.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                n["insecure-concurrency"] =
                    concurrency.parse::<u32>().ok().filter(|v| *v > 0)?.into();
            }
        }
        "hysteria" => {
            let protocol = or(q.s("protocol").trim(), "udp").to_ascii_lowercase();
            let obfs = q.s("obfs").trim().to_ascii_lowercase();
            if !matches!(protocol.as_str(), "udp" | "wechat-video" | "faketcp")
                || !matches!(obfs.as_str(), "" | "xplus")
            {
                return None;
            }
            n["protocol"] = protocol.into();
            n.put("auth-str", q.first(&["auth_str", "auth-str", "auth"]));
            n.put(
                "sni",
                q.first(&["peer", "sni", "server_name", "server-name"]),
            );
            let interval = q.first(&["hop_interval", "hop-interval"]);
            if !valid_interval(interval) {
                return None;
            }
            n.put("hop-interval", interval);
            n["_sce"].put("obfs-mode", &obfs);
            n["_sce"].put(
                "insecure",
                q.first(&["insecure", "allow_insecure", "allow-insecure"]),
            );
            n.put("obfs", q.first(&["obfsParam", "obfs-param"]));
            for (key, aliases) in [
                ("up", ["upmbps", "up_mbps", "up"]),
                ("down", ["downmbps", "down_mbps", "down"]),
            ] {
                let v = q.first(&aliases);
                if !v.bytes().all(|b| b.is_ascii_digit()) || v.parse::<i32>().ok()? <= 0 {
                    return None;
                }
                n[key] = v.into()
            }
        }
        _ => return None,
    }
    Some(n)
}

pub(super) fn valid_interval(mut value: &str) -> bool {
    while !value.is_empty() {
        if !matches!(value.as_bytes()[0], b'1'..=b'9') {
            return false;
        }
        value = value.trim_start_matches(|c: char| c.is_ascii_digit());
        let Some(rest) = ["ns", "us", "ms", "s", "m", "h"]
            .iter()
            .find_map(|unit| value.strip_prefix(unit))
        else {
            return false;
        };
        value = rest;
    }
    true
}

pub(super) fn port_range(token: &str) -> Option<(u16, u16)> {
    let (start, stop) = token.split_once('-').unwrap_or((token, token));
    let (a, b) = (port(start)?, port(stop)?);
    (a <= b).then_some((a, b))
}

fn hysteria2(scheme: &str, uri: &Uri) -> Option<Value> {
    let q = &uri.args;
    let mut n = if scheme.starts_with("hysteria2+realm") {
        let (user, rest) = uri.body.rsplit_once('@')?;
        let (server, name) = rest.split_once('/')?;
        if decode(user, false)?.is_empty()
            || name.is_empty()
            || name.contains('/')
            || q.s("auth").is_empty()
        {
            return None;
        }
        let (host, number) = authority(
            server,
            if scheme.ends_with("+http") {
                "80"
            } else {
                "443"
            },
            false,
        )?;
        let mut n = node("hysteria2", host, port(number)?, &uri.name);
        n["password"] = q["auth"].clone();
        let mut url = format!("{}://{}", scheme.strip_prefix("hysteria2+")?, uri.body);
        for part in uri.query.split('&') {
            if let Some((key, value)) = part.split_once('=')
                && decode(key, true)?.eq_ignore_ascii_case("stun")
            {
                if decode(value, true)?.is_empty() {
                    return None;
                }
                url.push(if url.contains('?') { '&' } else { '?' });
                url.push_str(part);
            }
        }
        n["_sce"]["realm-url"] = url.into();
        n
    } else {
        let raw = uri.body.strip_suffix('/').unwrap_or(uri.body);
        if raw.contains('/') {
            return None;
        }
        let (user, server) = match raw.rsplit_once('@') {
            Some(("", _)) => return None,
            Some((u, h)) => (decode(u, false)?, h),
            None => (String::new(), raw),
        };
        let (host, spec) = authority(server, "443", false)?;
        let mut tokens = spec.split_terminator(',');
        let (first, end) = port_range(tokens.next()?)?;
        let mut extra = Vec::new();
        if first < end {
            extra.push(format!("{}-{end}", first + 1))
        }
        for token in tokens {
            port_range(token)?;
            extra.push(token.to_owned())
        }
        let query_ports = q.s("ports");
        if !query_ports.is_empty() {
            for token in query_ports.split_terminator(',') {
                port_range(token)?;
            }
            extra.push(query_ports.to_owned());
        }
        let mut n = node("hysteria2", host, first, &uri.name);
        n["password"] = or(&user, q.s("password")).into();
        if !extra.is_empty() {
            n["ports"] = format!("{first},{}", extra.join(",")).into();
            n["_sce"]["additional-ports"] = true.into();
        }
        n
    };
    for key in ["sni", "up", "down", "obfs", "obfs-password"] {
        n.put(key, q.s(key))
    }
    alpn(&mut n, q.s("alpn"));
    n["_sce"].put("alpn", q.s("alpn"));
    let insecure = if scheme.starts_with("hysteria2+realm") {
        q.s("insecure")
    } else {
        uri.raw_arg("insecure")
    };
    n.put_flag("skip-cert-verify", insecure);
    n.put("fingerprint", q.first(&["pinSHA256", "pinsha256"]));
    n["_sce"].put("ech", q.s("ech"));
    if q.s("obfs").trim().eq_ignore_ascii_case("gecko") {
        n["_sce"].put(
            "minPacketSize",
            q.first(&["minPacketSize", "min_packet_size"]),
        );
        n["_sce"].put(
            "maxPacketSize",
            q.first(&["maxPacketSize", "max_packet_size"]),
        );
    }
    Some(n)
}

pub fn wireguard(n: &mut Value, user: &str, q: &Value) -> Option<()> {
    if q.s("publickey").is_empty() || user.is_empty() || q.s("address").is_empty() {
        return None;
    }
    n["private-key"] = user.into();
    n["public-key"] = q["publickey"].clone();
    n.put("pre-shared-key", q.s("presharedkey"));
    let mut addresses = Vec::new();
    for entry in q.s("address").split_terminator(',').map(str::trim) {
        let host = entry.split('/').next()?;
        let (field, max) = match host.parse::<IpAddr>().ok()? {
            IpAddr::V4(_) => ("ip", 32),
            IpAddr::V6(_) => ("ipv6", 128),
        };
        if n.get(field).is_some() {
            return None;
        }
        if let Some((_, prefix)) = entry.split_once('/') {
            if prefix.len() > 3
                || !prefix.bytes().all(|b| b.is_ascii_digit())
                || prefix.parse::<u8>().ok()? > max
            {
                return None;
            }
            addresses.push(entry.to_owned())
        } else {
            addresses.push(format!("{entry}/{max}"))
        }
        n[field] = host.into();
    }
    n["_sce"]["addresses"] = json!(addresses);
    if !q.s("mtu").is_empty() {
        n["mtu"] = port(q.s("mtu").trim())?.into()
    }
    if !q.s("reserved").is_empty() {
        let bytes = q
            .s("reserved")
            .trim()
            .trim_matches(['\'', '"'])
            .split_terminator([',', '/'])
            .map(|t| {
                let t = t.trim();
                if t.len() > 3 || !t.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                t.parse::<u8>().ok()
            })
            .collect::<Option<Vec<_>>>()?;
        if bytes.is_empty() {
            return None;
        }
        n["reserved"] = json!(bytes);
    }
    Some(())
}
