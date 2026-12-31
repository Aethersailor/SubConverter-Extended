use super::{Fields, Proxy, Value, json, put, tls};

pub(super) fn port_range(token: &str) -> bool {
    let parse = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|v| *v > 0 && s.bytes().all(|b| b.is_ascii_digit()))
    };
    let (a, b) = token.split_once('-').unwrap_or((token, token));
    parse(a).zip(parse(b)).is_some_and(|(a, b)| a <= b)
}

// The source duration may combine units. Stash accepts positive integral
// seconds only, so subsecond components must add up without rounding.
fn seconds(mut text: &str) -> Option<i32> {
    if text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().ok().filter(|v| *v > 0);
    }
    const SECOND: u64 = 1_000_000_000;
    let mut ns = 0u64;
    while !text.is_empty() {
        let end = text.find(|c: char| !c.is_ascii_digit())?;
        let amt = text[..end].parse::<u64>().ok()?;
        let (rest, unit) = [
            ("ns", 1),
            ("us", 1_000),
            ("ms", 1_000_000),
            ("s", SECOND),
            ("m", 60 * SECOND),
            ("h", 3600 * SECOND),
        ]
        .into_iter()
        .find_map(|(suffix, unit)| text[end..].strip_prefix(suffix).map(|s| (s, unit)))?;
        ns = ns.checked_add(amt.checked_mul(unit)?)?;
        text = rest;
    }
    if ns == 0 || !ns.is_multiple_of(SECOND) {
        return None;
    }
    i32::try_from(ns / SECOND).ok()
}

fn speed(text: &str) -> Option<i32> {
    let text = text.trim_matches(' ');
    let number = text.strip_suffix("Mbps").unwrap_or(text).trim_matches(' ');
    number
        .parse()
        .ok()
        .filter(|v| *v > 0 && number.bytes().all(|b| b.is_ascii_digit()))
}

fn tuic(out: &mut Value, pr: &Proxy) -> Option<()> {
    let n = pr.n;
    if !matches!(n.s("congestion-controller"), "" | "cubic")
        || !matches!(n.s("udp-relay-mode"), "" | "native")
        || n.flag("reduce-rtt") == Some(true)
        || n.flag("disable-sni") == Some(true)
        || !pr.key.is_empty()
        || !pr.sid.is_empty()
        || !pr.fp.is_empty()
        || n.number("request-timeout").unwrap_or(15000) != 15000
    {
        return None;
    }
    match (
        n.s("token").is_empty(),
        pr.id.is_empty(),
        pr.pass.is_empty(),
    ) {
        (false, true, true) => {
            out["version"] = 4.into();
            out["token"] = n["token"].clone();
        }
        (true, false, false) => {
            out["version"] = 5.into();
            out["uuid"] = pr.id.into();
            out["password"] = pr.pass.into();
        }
        _ => return None,
    }
    Some(())
}

fn hysteria(out: &mut Value, pr: &Proxy) -> Option<()> {
    let n = pr.n;
    let protocol = n.s("protocol");
    if !matches!(protocol, "" | "udp" | "wechat-video")
        || !pr.fp.is_empty()
        || !matches!(pr.meta.s("obfs-mode"), "" | "xplus")
    {
        return None;
    }
    out["up-speed"] = speed(n.s("up"))?.into();
    out["down-speed"] = speed(n.s("down"))?.into();
    let auth = n.s("auth");
    let plain = n.s("auth-str");
    if !auth.is_empty() {
        let data = auth.trim_end_matches('=');
        if !plain.is_empty()
            || !auth.len().is_multiple_of(4)
            || data.is_empty()
            || auth.len() - data.len() > 2
            || !data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        {
            return None;
        }
        out["auth"] = auth.into();
    }
    put(out, "auth-str", plain);
    put(out, "protocol", protocol);
    put(out, "obfs", n.s("obfs"));
    Some(())
}

fn hysteria2(out: &mut Value, pr: &Proxy) -> Option<()> {
    let n = pr.n;
    let obfs = n.s("obfs");
    let password = n.s("obfs-password");
    if pr.pass.is_empty()
        || !pr
            .meta
            .first(&["realm-url", "ech", "minPacketSize", "maxPacketSize"])
            .is_empty()
        || !n.s("public-key").is_empty()
        || !pr.fp.is_empty()
        || !pr.key.is_empty()
        || !matches!(obfs, "" | "salamander" | "gecko")
        || obfs.is_empty() != password.is_empty()
    {
        return None;
    }
    out["auth"] = pr.pass.into();
    put(out, "obfs", obfs);
    put(out, "obfs-password", password);
    for (src, dst) in [("up", "up-speed"), ("down", "down-speed")] {
        if !n.s(src).is_empty() {
            out[dst] = speed(n.s(src))?.into();
        }
    }
    Some(())
}

pub(super) fn render(out: &mut Value, pr: &Proxy, insecure: Option<bool>) -> Option<()> {
    if !matches!(pr.meta.s("security"), "" | "tls") {
        return None;
    }
    out["type"] = pr.kind.into();
    match pr.kind {
        "tuic" => tuic(out, pr)?,
        "hysteria" => hysteria(out, pr)?,
        "hysteria2" => hysteria2(out, pr)?,
        _ => return None,
    }
    tls(out, pr, insecure)?;
    if pr.kind == "tuic" && out.get("alpn").is_none() {
        out["alpn"] = json!(["h3"]);
    }
    let ports = pr.n.s("ports");
    if !ports.is_empty() {
        if !ports
            .split_terminator(',')
            .all(|s| port_range(s.trim_matches(' ')))
        {
            return None;
        }
        out["ports"] = ports.into();
    }
    let hop = pr.n.s("hop-interval");
    if !hop.is_empty() {
        out["hop-interval"] = seconds(hop)?.into();
    }
    Some(())
}
