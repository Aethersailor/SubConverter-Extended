//! Loon positional forms and Quantumult X protocol assignments have a
//! closed option set. Invalid recognized forms must not fall back to Surge.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

pub(super) fn parse(name: &str, fields: &[&str]) -> Option<Option<Value>> {
    let kind = fields.first()?.to_ascii_lowercase();
    let positional = fields.len() >= if kind == "vmess" { 5 } else { 4 }
        && (fields[3].starts_with('"') || !fields[3].contains('='));
    if positional
        && matches!(
            kind.as_str(),
            "vmess" | "vless" | "trojan" | "hysteria2" | "anytls"
        )
    {
        return Some(loon(name, &kind, fields));
    }
    let key = name.to_ascii_lowercase();
    if matches!(key.as_str(), "vmess" | "vless" | "trojan" | "anytls")
        && !matches!(
            kind.as_str(),
            "vmess"
                | "vless"
                | "trojan"
                | "anytls"
                | "ss"
                | "socks5"
                | "http"
                | "wireguard"
                | "snell"
                | "custom"
                | "direct"
                | "reject"
                | "reject-tinygif"
        )
    {
        return Some(quanx(&key, fields));
    }
    None
}

fn quoted(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    (clean(inner) && !inner.contains(['\\', '"'])).then_some(inner)
}

fn plain(s: &str) -> Option<&str> {
    (!s.is_empty() && !s.starts_with('\'') && !s.ends_with('\'') && !s.contains('"') && clean(s))
        .then_some(s)
}

fn options(fields: &[&str], loon: bool) -> Option<Value> {
    let mut result = json!({});
    for field in fields {
        let (key, val) = field.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty()
            || !key.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
            || result.get(&key).is_some()
        {
            return None;
        }
        let value = val.trim();
        result[key.as_str()] =
            if loon && matches!(key.as_str(), "public-key" | "salamander-password") {
                quoted(value)?
            } else if loon && !value.is_empty() {
                plain(value)?
            } else {
                value
            }
            .into();
    }
    Some(result)
}

fn known(src: &Value, allowed: &str) -> Option<()> {
    src.as_object()?
        .keys()
        .all(|k| allowed.split_ascii_whitespace().any(|v| v == k))
        .then_some(())
}

fn alias<'a>(opts: &'a Value, k: &str, other: &str) -> Option<&'a str> {
    if opts.get(k).is_some() && opts.get(other).is_some() && opts.s(k) != opts.s(other) {
        return None;
    }
    Some(opts.first(&[k, other]))
}

fn flags(n: &mut Value, opts: &Value, loon: bool) -> Option<()> {
    let cert = if loon {
        "skip-cert-verify"
    } else {
        "tls-verification"
    };
    for (src, alias_key, target) in [
        ("udp-relay", if loon { "udp" } else { "udp-relay" }, "udp"),
        ("fast-open", if loon { "tfo" } else { "fast-open" }, "tfo"),
        (cert, cert, "skip-cert-verify"),
    ] {
        if opts.get(src).is_some() || opts.get(alias_key).is_some() {
            let val = alias(opts, src, alias_key)?.parse::<bool>().ok()?;
            n[target] = (if src == "tls-verification" { !val } else { val }).into();
        }
    }
    Some(())
}

fn loon(name: &str, kind: &str, fields: &[&str]) -> Option<Value> {
    let name = if name.starts_with('"') {
        quoted(name)?
    } else {
        plain(name)?
    };
    let mut n = endpoint(kind, plain(fields[1])?, fields[2], name)?;
    let index = if kind == "vmess" { 4 } else { 3 };
    let pass = quoted(fields[index])?;
    if pass.is_empty() {
        return None;
    }
    let opts = options(&fields[index + 1..], true)?;
    let sni = alias(&opts, "sni", "tls-name")?;
    let fp = opts.s("tls-profile");
    flags(&mut n, &opts, true)?;
    let (net, host, path) = (opts.s("transport"), opts.s("host"), opts.s("path"));
    if !matches!(net, "" | "tcp" | "ws" | "http")
        || matches!(net, "" | "tcp") && (!host.is_empty() || !path.is_empty())
    {
        return None;
    }
    let mut sec = "tls";
    if matches!(kind, "vmess" | "vless") {
        let tls = opts.s("over-tls").parse::<bool>().ok()?;
        if !uuid(pass) || net.is_empty() || !tls && !fp.is_empty() {
            return None;
        }
        if !tls {
            sec = "";
        }
        if kind == "vmess" {
            known(
                &opts,
                "transport alterid path host over-tls sni tls-name skip-cert-verify tls-profile fast-open tfo udp udp-relay",
            )?;
            let aid = opts.get("alterid").and_then(Value::as_str).unwrap_or("0");
            if aid.len() > 5
                || !aid.bytes().all(|b| b.is_ascii_digit())
                || aid.parse::<u16>().is_err()
                || !sni.is_empty() && !tls
            {
                return None;
            }
            xray_id(&mut n, pass, aid, plain(fields[3])?);
        } else {
            known(
                &opts,
                "transport path host flow public-key short-id over-tls sni tls-name skip-cert-verify tls-profile fast-open tfo udp udp-relay",
            )?;
            let (key, sid, flow) = (opts.s("public-key"), opts.s("short-id"), opts.s("flow"));
            if !key.is_empty() || !sid.is_empty() || !flow.is_empty() {
                if net != "tcp"
                    || !tls
                    || flow != "xtls-rprx-vision"
                    || key.is_empty()
                    || sni.is_empty()
                {
                    return None;
                }
                sec = "reality";
                n["reality-opts"]["public-key"] = key.into();
                n["reality-opts"].put("short-id", sid);
                n["flow"] = flow.into();
            }
            xray_id(&mut n, pass, "0", "auto");
            n["packet-encoding"] = "none".into();
        }
        xray::transport(&mut n, net, "", host, path, "");
    } else {
        n["password"] = pass.into();
        match kind {
            "trojan" => {
                known(
                    &opts,
                    "transport path host alpn sni tls-name skip-cert-verify tls-profile fast-open tfo udp udp-relay",
                )?;
                if !opts.s("alpn").is_empty() {
                    n["alpn"] = json!([opts.s("alpn")]);
                }
                xray::transport(&mut n, or(net, "tcp"), "", host, path, "");
            }
            "anytls" => {
                known(
                    &opts,
                    "sni tls-name skip-cert-verify tls-profile fast-open tfo udp udp-relay block-quic",
                )?;
                if opts.get("block-quic").is_some() && opts.s("block-quic") != "false" {
                    return None;
                }
                anytls(&mut n, &Value::Null, false);
                sec = "";
            }
            "hysteria2" => {
                known(
                    &opts,
                    "sni tls-name skip-cert-verify tls-cert-sha256 download-bandwidth salamander-password fast-open tfo udp udp-relay",
                )?;
                let (down, certificate, obfs) = (
                    opts.s("download-bandwidth"),
                    opts.s("tls-cert-sha256"),
                    opts.s("salamander-password"),
                );
                if !down.is_empty()
                    && (!down.bytes().all(|b| b.is_ascii_digit()) || down.parse::<i32>().ok()? <= 0)
                    || !certificate.is_empty() && n.flag("skip-cert-verify")
                {
                    return None;
                }
                n.put("down", down);
                n.put("fingerprint", certificate);
                n.put("sni", sni);
                if !obfs.is_empty() {
                    n["obfs"] = "salamander".into();
                    n["obfs-password"] = obfs.into();
                }
                return Some(n);
            }
            _ => return None,
        }
    }
    xray::apply_tls(&mut n, &Value::Null, sec, sni);
    n.put("client-fingerprint", fp);
    Some(n)
}

fn alpn_hex(hex: &str) -> Option<Vec<String>> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|v| v.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    let mut rest = bytes.as_slice();
    let mut result = Vec::new();
    while let Some((&size, tail)) = rest.split_first() {
        if size == 0 {
            return None;
        }
        let (value, next) = tail.split_at_checked(size.into())?;
        result.push(std::str::from_utf8(value).ok()?.to_owned());
        rest = next;
    }
    Some(result)
}

fn quanx(kind: &str, fields: &[&str]) -> Option<Value> {
    let (server, port) = authority(fields[0], "", true)?;
    let opts = options(&fields[1..], false)?;
    let name = opts.s("tag");
    let pass = opts.s("password");
    if name.is_empty() || pass.is_empty() {
        return None;
    }
    let mut n = endpoint(kind, server, port, name)?;
    flags(&mut n, &opts, false)?;
    let protocols = alpn_hex(opts.s("tls-alpn"))?;
    let tls_fields = !protocols.is_empty() || opts.get("tls-verification").is_some();
    if !protocols.is_empty() {
        n["alpn"] = protocols.into();
    }
    let key = opts.s("reality-base64-pubkey");
    let sid = opts.s("reality-hex-shortid");
    let reality = !key.is_empty() || !sid.is_empty();
    if reality {
        if key.len() != 43
            || URL_SAFE_NO_PAD.decode(key).ok()?.len() != 32
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
            || n.flag("tfo")
            || tls_fields
        {
            return None;
        }
        n["reality-opts"]["public-key"] = key.into();
        n["reality-opts"].put("short-id", sid);
    }
    let (obfs, host, path) = (opts.s("obfs"), opts.s("obfs-host"), opts.s("obfs-uri"));
    let mut sni = opts.s("tls-host");
    let mut sec = if reality { "reality" } else { "tls" };
    if matches!(kind, "vmess" | "vless") {
        let vmess = kind == "vmess";
        known(
            &opts,
            if vmess {
                "method password aead obfs obfs-host obfs-uri reality-base64-pubkey reality-hex-shortid tls-alpn fast-open udp-relay tls-verification tag"
            } else {
                "method password obfs obfs-host obfs-uri reality-base64-pubkey reality-hex-shortid vless-flow tls-alpn fast-open udp-relay tls-verification tag"
            },
        )?;
        let (method, flow) = (opts.s("method"), opts.s("vless-flow"));
        if !uuid(pass)
            || method.is_empty()
            || !vmess && method != "none"
            || !flow.is_empty() && (!reality || flow != "xtls-rprx-vision" || obfs != "over-tls")
        {
            return None;
        }
        let aead = tri(or(opts.s("aead"), "true"))?;
        let (net, header, h) = match obfs {
            "" if host.is_empty() && path.is_empty() && !reality => ("tcp", "", ""),
            "http" if !reality => ("tcp", "http", host),
            "ws" if !reality => ("ws", "", host),
            "over-tls" if !host.is_empty() && path.is_empty() => ("tcp", "", ""),
            "wss" if !host.is_empty() => ("ws", "", host),
            _ => return None,
        };
        if matches!(obfs, "over-tls" | "wss") {
            sni = host;
        } else if tls_fields {
            return None;
        } else {
            sec = "";
        }
        xray_id(&mut n, pass, if aead { "0" } else { "1" }, method);
        if !vmess {
            n["cipher"] = method.into();
            n.put("flow", flow);
            n["packet-encoding"] = "none".into();
        }
        xray::transport(&mut n, net, header, h, path, "");
    } else {
        n["password"] = pass.into();
        if kind == "trojan" {
            known(
                &opts,
                "password over-tls tls-host obfs obfs-host obfs-uri reality-base64-pubkey reality-hex-shortid tls-alpn fast-open udp-relay tls-verification tag",
            )?;
            match obfs {
                "" if opts.s("over-tls") == "true" && !sni.is_empty() => {
                    xray::transport(&mut n, "tcp", "", "", "", "")
                }
                "wss" if opts.s("over-tls").is_empty() && sni.is_empty() && !host.is_empty() => {
                    sni = host;
                    xray::transport(&mut n, "ws", "", host, path, "");
                }
                _ => return None,
            }
        } else {
            known(
                &opts,
                "password over-tls tls-host reality-base64-pubkey reality-hex-shortid tls-alpn fast-open udp-relay tls-verification tag",
            )?;
            if opts.s("over-tls") != "true" || reality && sni.is_empty() {
                return None;
            }
            anytls(&mut n, &Value::Null, false);
        }
    }
    xray::apply_tls(&mut n, &Value::Null, sec, sni);
    Some(n)
}
