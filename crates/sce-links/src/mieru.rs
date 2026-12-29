use crate::common::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicUsize, Ordering},
};

static SOURCE_ID: AtomicUsize = AtomicUsize::new(1);

fn decode_strict(text: &str, form: bool) -> Option<String> {
    for (index, _) in text.match_indices('%') {
        if !text
            .as_bytes()
            .get(index + 1..index + 3)?
            .iter()
            .all(u8::is_ascii_hexdigit)
        {
            return None;
        }
    }
    let raw = if form {
        text.replace('+', " ")
    } else {
        text.to_owned()
    };
    let value = percent_decode_str(&raw).decode_utf8().ok()?;
    (!value.bytes().any(|b| b.is_ascii_control())).then(|| value.into_owned())
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && !host.contains(['/', '?', '#', '@', '[', ']'])
        && !host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && (!host.contains(':')
            || host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.')))
}

pub(super) fn binding(spec: &str, protocol: &str) -> Option<String> {
    if !matches!(protocol, "UDP" | "TCP") {
        return None;
    }
    if let Some((first, last)) = spec.split_once('-') {
        let (first, last) = (port(first)?, port(last)?);
        (first <= last).then(|| format!("{first}-{last}"))
    } else {
        Some(port(spec)?.to_string())
    }
}

// The traffic-pattern value is an opaque protobuf. Check its wire framing
// before accepting it, without requiring a specific protobuf schema.
fn varint(raw: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = raw.split_first()?;
        *raw = rest;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn pattern(text: &str) -> Option<()> {
    let bytes = STANDARD.decode(text).ok()?;
    let mut raw = bytes.as_slice();
    while !raw.is_empty() {
        let tag = varint(&mut raw)?;
        if !(1..=0x1fff_ffff).contains(&(tag >> 3)) {
            return None;
        }
        let length = match tag & 7 {
            0 => {
                varint(&mut raw)?;
                0
            }
            1 => 8,
            2 => usize::try_from(varint(&mut raw)?).ok()?,
            5 => 4,
            _ => return None,
        };
        raw = raw.get(length..)?;
    }
    Some(())
}

pub(super) fn validate(mux: &str, handshake: &str, traffic: &str) -> Option<()> {
    if !matches!(
        mux,
        "MULTIPLEXING_OFF" | "MULTIPLEXING_LOW" | "MULTIPLEXING_MIDDLE" | "MULTIPLEXING_HIGH"
    ) || !matches!(handshake, "" | "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT")
    {
        return None;
    }
    pattern(traffic)
}

pub fn parse(raw: &str) -> Option<Vec<Value>> {
    let (body, remark) = raw.split_once('#').unwrap_or((raw, ""));
    let remark = decode_strict(remark, false)?;
    let (addr, query) = body.split_once('?')?;
    if addr.contains('/') {
        return None;
    }
    let (user, host) = addr.rsplit_once('@')?;
    let (username, password) = user.split_once(':')?;
    let (username, password) = (
        decode_strict(username, false)?,
        decode_strict(password, false)?,
    );
    if username.is_empty() || password.is_empty() {
        return None;
    }
    let host = if let Some(inner) = host.strip_prefix('[') {
        decode_strict(inner.strip_suffix(']')?, false)?
    } else {
        let h = decode_strict(host, false)?;
        if h.contains(':') {
            return None;
        }
        h
    };
    if !valid_host(&host) {
        return None;
    }
    let mut single = HashMap::new();
    let (mut ports, mut protocols) = (Vec::new(), Vec::new());
    let mut unknown = false;
    for entry in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
        let key = decode_strict(key, true)?;
        let value = decode_strict(value, true)?;
        match key.as_str() {
            "port" => ports.push(value),
            "protocol" => protocols.push(value),
            "profile" | "mtu" | "multiplexing" | "handshake-mode" | "traffic-pattern" => {
                if value.is_empty() || single.insert(key, value).is_some() {
                    return None;
                }
            }
            _ => unknown = true,
        }
    }
    if ports.is_empty() || ports.len() != protocols.len() {
        return None;
    }
    let profile = single.get("profile")?;
    let get = |k: &str| single.get(k).map(String::as_str).unwrap_or_default();
    let mux = or(get("multiplexing"), "MULTIPLEXING_LOW");
    validate(mux, get("handshake-mode"), get("traffic-pattern"))?;
    let mut n = node("mieru", &host, 0, "");
    n["username"] = username.into();
    n["password"] = password.into();
    n["udp"] = true.into();
    n["multiplexing"] = mux.into();
    if let Some(mtu) = single.get("mtu") {
        n["mtu"] = port(mtu).filter(|v| (1280..=1400).contains(v))?.into();
    }
    n["_sce"]["profile"] = profile.as_str().into();
    n["_sce"]["source-id"] = SOURCE_ID.fetch_add(1, Ordering::Relaxed).into();
    n["_sce"]["source-remark"] = remark.as_str().into();
    n["_sce"]["unknown"] = unknown.into();
    for key in ["handshake-mode", "traffic-pattern"] {
        n["_sce"].put(key, get(key))
    }
    let mut result = Vec::with_capacity(ports.len());
    for (index, (spec, protocol)) in ports.iter().zip(protocols).enumerate() {
        let normalized = binding(spec, &protocol)?;
        let mut part = n.clone();
        part["name"] = format!("{}:{normalized}/{protocol}", or(&remark, profile)).into();
        if normalized.contains('-') {
            part["port-range"] = normalized.into()
        } else {
            part["port"] = port(&normalized)?.into()
        }
        part["transport"] = protocol.into();
        part["_sce"]["index"] = json!(index);
        result.push(part)
    }
    Some(result)
}

pub fn export(mut nodes: Vec<&Value>) -> Option<String> {
    nodes.sort_by_key(|n| n["_sce"]["index"].as_u64());
    let first = *nodes.first()?;
    let meta = &first["_sce"];
    let (h, u, p) = (first.s("server"), first.s("username"), first.s("password"));
    if !valid_host(h)
        || u.is_empty()
        || p.is_empty()
        || meta.s("profile").is_empty()
        || meta.flag("unknown")
    {
        return None;
    }
    validate(
        first.s("multiplexing"),
        meta.s("handshake-mode"),
        meta.s("traffic-pattern"),
    )?;
    let mut q = Query::default();
    q.add("profile", meta.s("profile"));
    if let Some(mtu) = first["mtu"].as_u64() {
        if !(1280..=1400).contains(&mtu) {
            return None;
        }
        q.add("mtu", &mtu.to_string());
    }
    q.add("multiplexing", first.s("multiplexing"));
    for key in ["handshake-mode", "traffic-pattern"] {
        q.add(key, meta.s(key))
    }
    let mut previous = None;
    let mut common_name = None;
    for n in &nodes {
        let id = n["_sce"]["index"].as_u64()?;
        if previous == Some(id)
            || !n.flag("udp")
            || !n.s("dialer-proxy").is_empty()
            || ["tfo", "skip-cert-verify", "tls13", "xudp"]
                .iter()
                .any(|key| n.flag(key))
            || ["username", "password", "server", "multiplexing", "mtu"]
                .iter()
                .any(|k| n[*k] != first[*k])
            || [
                "profile",
                "source-remark",
                "unknown",
                "handshake-mode",
                "traffic-pattern",
            ]
            .iter()
            .any(|k| n["_sce"][*k] != meta[*k])
        {
            return None;
        }
        previous = Some(id);
        let protocol = n.s("transport");
        let spec = binding(or(n.s("port-range"), &n.text("port")), protocol)?;
        let name = n.s("name");
        let base = name
            .strip_suffix(&format!(":{spec}/{protocol}"))
            .unwrap_or(name);
        if common_name.is_some_and(|s| s != base) {
            return None;
        }
        common_name = Some(base);
        q.add("port", &spec)
    }
    for n in &nodes {
        q.add("protocol", n.s("transport"))
    }
    let source = meta.s("source-remark");
    let name = if common_name? == or(source, meta.s("profile")) {
        source
    } else {
        common_name?
    };
    let host = if h.contains(':') {
        bracket(h)
    } else {
        encode(h)
    };
    let mut uri = format!("mierus://{}:{}@{host}{}", encode(u), encode(p), q.finish());
    if !name.is_empty() {
        uri.push('#');
        uri.push_str(&encode(name))
    }
    Some(uri)
}
