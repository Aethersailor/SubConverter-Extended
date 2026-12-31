use crate::{Options, fields::*, prepare_name, renamed, rules, wireguard::WireGuard};
use sce_core::{Node, Query, group::Group};
use serde_json::{Value, json};
use std::collections::HashSet;

fn put(obj: &mut Value, key: &str, value: &str) {
    if !value.is_empty() {
        obj[key] = value.into();
    }
}
fn flag(obj: &mut Value, key: &str, value: Option<bool>) {
    if let Some(value) = value {
        obj[key] = value.into();
    }
}

fn transport(x: &Proxy, out: &mut Value) -> Option<()> {
    let path = or(x.path, "/");
    let net = if x.net == "tcp" && x.meta.s("header") == "http" {
        "http"
    } else {
        x.net
    };
    out["transport"] = match net {
        "tcp" => return Some(()),
        "http" | "h2" => {
            let mut t = json!({"type":"http"});
            if !x.host.is_empty() {
                t["host"] = json!([x.host]);
            }
            t["path"] = path.into();
            t
        }
        "ws" => {
            let mut headers = json!({});
            put(&mut headers, "Host", x.host);
            put(&mut headers, "Edge", x.edge);
            json!({"type":"ws","path":path,"headers":headers})
        }
        "grpc" => {
            let mut t = json!({"type":"grpc"});
            put(&mut t, "service_name", x.path);
            t
        }
        "httpupgrade" => json!({"type":"httpupgrade","host":x.host,"path":path}),
        _ => return None,
    };
    Some(())
}

fn tls(x: &Proxy) -> Value {
    let mut tls = json!({"enabled":true});
    let alpn = |tls: &mut Value| {
        // Scalar ALPN from TUIC and Hysteria 2 URIs keeps interior empty
        // elements here, unlike the preference lists used by other clients.
        let scalar = x.meta.s("alpn");
        let split;
        let protocols = if scalar.is_empty() {
            &x.alpn
        } else {
            split = scalar.split_terminator(',').collect::<Vec<_>>();
            &split
        };
        if !protocols.is_empty() {
            tls["alpn"] = json!(
                protocols
                    .iter()
                    .map(|s| or(s.trim_matches(' '), s))
                    .collect::<Vec<_>>()
            )
        }
    };
    if x.kind == "hysteria" {
        alpn(&mut tls);
        put(&mut tls, "server_name", x.sni);
        tls["insecure"] = x.scv.unwrap_or(false).into();
        return tls;
    }
    if x.kind == "tuic" {
        flag(&mut tls, "insecure", x.scv);
        put(&mut tls, "server_name", x.sni);
        alpn(&mut tls);
        flag(&mut tls, "disable_sni", x.n.flag("disable-sni"));
        return tls;
    }
    let any = x.kind == "anytls";
    put(
        &mut tls,
        "server_name",
        if any { or(x.n.s("sni"), x.sni) } else { x.sni },
    );
    alpn(&mut tls);
    if x.kind == "hysteria2" && !x.tls {
        put(&mut tls, "certificate", x.n.s("public-key"));
        tls["insecure"] = x.scv.unwrap_or(false).into();
        return tls;
    }
    if !any || x.scv.is_some() {
        tls["insecure"] = x.scv.unwrap_or(false).into();
    }
    let reality = !x.key.is_empty() || !x.sid.is_empty();
    if !x.fp.is_empty() || reality {
        tls["utls"] = json!({"enabled":true,"fingerprint":or(x.fp,"chrome")});
    }
    if reality {
        let mut options = json!({"enabled":true});
        put(&mut options, "public_key", x.key);
        options["short_id"] = x.sid.into();
        tls["reality"] = options;
    }
    tls
}

fn ports(spec: &str) -> Option<Vec<String>> {
    spec.split_terminator(',')
        .map(|v| {
            let v = v.trim();
            let (lo, hi) = v.split_once(['-', ':']).unwrap_or((v, v));
            let lower = lo.parse::<u16>().ok()?;
            let upper = hi.parse::<u16>().ok()?;
            (lower > 0 && lower <= upper).then(|| format!("{lower}:{upper}"))
        })
        .collect()
}
fn hysteria(x: &Proxy, out: &mut Value) -> Option<()> {
    let n = x.n;
    let new = x.kind == "hysteria2";
    if new {
        if !x.hy2_supported() {
            return None;
        }
        out["password"] = x.pass.into();
    } else if !matches!(n.s("protocol"), "" | "udp") || !matches!(x.net, "tcp" | "udp") {
        return None;
    }
    if !n.s("ports").is_empty() {
        out.as_object_mut()?.remove("server_port");
        out["server_ports"] = json!(ports(n.s("ports"))?);
    }
    if new {
        if !x.tls {
            out["tls"] = tls(x);
        }
    } else {
        let interval = n.s("hop-interval");
        if !interval.is_empty()
            && !sce_core::group::pattern(r"^([1-9][0-9]*(?:ns|us|ms|s|m|h))+$")?
                .is_match(interval.as_bytes())
                .ok()?
        {
            return None;
        }
        put(out, "hop_interval", interval);
        if !n.s("auth-str").is_empty() {
            put(out, "auth_str", n.s("auth-str"));
        } else {
            put(out, "auth", n.s("auth"));
        }
    }
    for field in ["up", "down"] {
        if let Some(bw) = x.mbps(field) {
            if bw == 0 && !new {
                return None;
            }
            out[format!("{field}_mbps")] = bw.into();
        } else if !new {
            let raw = n.s(field).trim();
            let (amount, unit) = raw.split_once(' ')?;
            if amount.parse::<u64>().ok()? == 0
                || !matches!(
                    unit,
                    "bps"
                        | "Bps"
                        | "Kbps"
                        | "KBps"
                        | "Mbps"
                        | "MBps"
                        | "Gbps"
                        | "GBps"
                        | "Tbps"
                        | "TBps"
                )
            {
                return None;
            }
            out[field] = raw.into();
        }
    }
    if new {
        if !n.s("obfs").is_empty() {
            out["obfs"] = json!({"type":n.s("obfs")});
            put(&mut out["obfs"], "password", n.s("obfs-password"));
        }
    } else {
        out["tls"] = tls(x);
        put(out, "network", n.s("network"));
        put(out, "obfs", n.s("obfs"));
    }
    Some(())
}

fn snell(x: &Proxy, out: &mut Value, override_udp: Option<bool>) -> Option<()> {
    let n = x.n;
    let version = match n.number("version")? {
        4 | 5 => 4,
        6 => 6,
        _ => return None,
    };
    let obfs = or(n["obfs-opts"].s("mode"), n.s("obfs"));
    let host = or(n["obfs-opts"].s("host"), x.host);
    let userkey = n.first(&["userkey", "user-key"]);
    let network = n.s("network");
    let mode = n.s("mode");
    if x.pass.is_empty()
        || n.number("udp-port").unwrap_or_default() != 0
        || n.number("shadow-tls-version").unwrap_or_default() != 0
        || !n
            .first(&[
                "shadow-tls-password",
                "shadow-tls-sni",
                "public-key",
                "private-key",
                "pre-shared-key",
                "obfs-param",
            ])
            .is_empty()
        || !x.path.is_empty()
        || !n["obfs-opts"].s("uri").is_empty()
        || !x.via.is_empty()
        || x.tls
        || !x.sni.is_empty()
        || !x.fp.is_empty()
        || !x.alpn.is_empty()
        || userkey.len() > 255
        || !matches!(network, "" | "tcp" | "udp")
    {
        return None;
    }
    if version == 4 {
        if !mode.is_empty()
            || !matches!(obfs, "" | "none" | "http")
            || !host.is_empty() && obfs != "http"
        {
            return None;
        }
    } else if !(12..=255).contains(&x.pass.len())
        || !host.is_empty()
        || !obfs.is_empty()
        || !matches!(mode, "" | "default" | "unshaped" | "unsafe-raw")
    {
        return None;
    }
    out["version"] = version.into();
    out["psk"] = x.pass.into();
    put(out, "userkey", userkey);
    flag(out, "reuse", n.flag("reuse"));
    let network = match override_udp {
        Some(true) => "",
        Some(false) => "tcp",
        None if network.is_empty() && x.udp == Some(false) => "tcp",
        None => network,
    };
    put(out, "network", network);
    if obfs == "http" {
        out["obfs_mode"] = "http".into();
        put(out, "obfs_host", host);
    }
    put(out, "mode", mode);
    Some(())
}

fn outbound(x: &Proxy, options: &Options, udp: Option<bool>) -> Option<Value> {
    let n = x.n;
    let kind = match x.kind {
        "ss" => "shadowsocks",
        "https" => "http",
        "socks5" => "socks",
        other => other,
    };
    if kind != "wireguard" && (x.server.is_empty() || x.port == 0 || x.port > 65535) {
        return None;
    }
    let mut out = json!({"type":kind,"tag":x.name,"server":x.server,"server_port":x.port});
    match kind {
        "shadowsocks" => {
            out["method"] = x.cipher.into();
            out["password"] = x.pass.into();
            let (plugin, opts) = x.plugin();
            if !plugin.is_empty() && !opts.is_empty() {
                out["plugin"] = match plugin {
                    "simple-obfs" | "obfs-local" => "obfs-local",
                    "v2ray-plugin" => plugin,
                    _ => return None,
                }
                .into();
                out["plugin_opts"] = opts.into();
            }
        }
        "vmess" | "vless" => {
            let packet = n.s("packet-encoding");
            if !matches!(packet, "" | "xudp" | "none") {
                return None;
            }
            out["uuid"] = x.id.into();
            if kind == "vmess" {
                out["alter_id"] = x.aid.into();
                out["security"] = x.cipher.into();
            }
            if packet == "xudp"
                || kind == "vless"
                    && packet.is_empty()
                    && x.xudp == Some(true)
                    && x.udp == Some(true)
            {
                out["packet_encoding"] = "xudp".into();
            }
            if kind == "vless" {
                put(&mut out, "flow", n.s("flow"));
            }
            transport(x, &mut out)?;
        }
        "trojan" => {
            out["password"] = x.pass.into();
            transport(x, &mut out)?;
        }
        "wireguard" => {
            out = WireGuard::parse(n)?.singbox(x.name, options.wireguard_endpoint);
            if options.wireguard_endpoint {
                return Some(out);
            }
        }
        "http" | "socks" => {
            if kind == "socks" {
                out["version"] = "5".into();
            }
            out["username"] = x.user.into();
            out["password"] = x.pass.into();
        }
        "hysteria" | "hysteria2" => hysteria(x, &mut out)?,
        "tuic" => {
            if x.id.is_empty() || x.pass.is_empty() {
                return None;
            }
            out["password"] = x.pass.into();
            out["uuid"] = x.id.into();
            out["tls"] = tls(x);
            put(&mut out, "congestion_control", n.s("congestion-controller"));
            put(&mut out, "udp_relay_mode", n.s("udp-relay-mode"));
            flag(&mut out, "zero_rtt_handshake", n.flag("reduce-rtt"));
        }
        "anytls" => {
            out["password"] = x.pass.into();
            for key in ["idle-session-check-interval", "idle-session-timeout"] {
                if let Some(seconds) = n.number(key).filter(|seconds| *seconds != 30) {
                    out[key.replace('-', "_")] = format!("{seconds}s").into();
                }
            }
            if let Some(v) = n.number("min-idle-session").filter(|v| *v > 0) {
                out["min_idle_session"] = v.into();
            }
        }
        "snell" if options.snell_outbound => snell(x, &mut out, udp)?,
        _ => return None,
    }
    if kind == "anytls" || x.tls && !matches!(kind, "hysteria" | "snell" | "tuic") {
        out["tls"] = tls(x);
    }
    if kind != "anytls" {
        if x.udp == Some(false)
            && kind != "snell"
            && (kind != "hysteria" || n.s("network").is_empty())
        {
            out["network"] = "tcp".into();
        }
        let tfo = x.tfo.or_else(|| {
            if kind == "vless" {
                n["_sce"]["singbox-tfo"].as_bool()
            } else {
                None
            }
        });
        flag(&mut out, "tcp_fast_open", tfo);
    }
    Some(out)
}

fn duration(seconds: u32) -> String {
    let mut out = String::new();
    for (amount, unit) in [
        (seconds / 3600, "h"),
        (seconds % 3600 / 60, "m"),
        (seconds % 60, "s"),
    ] {
        if amount > 0 {
            out += &format!("{amount}{unit}")
        }
    }
    out
}

pub(crate) fn render(
    q: &Query,
    base: &str,
    nodes: &[Node],
    groups: &[Group],
    lines: &[String],
    opt: &Options,
    unsupported: &mut std::collections::BTreeMap<String, usize>,
) -> Result<String, String> {
    let list = q.yes("list");
    let mut config = if list {
        json!({})
    } else {
        serde_json::from_str(base).map_err(|_| "Invalid sing-box template")?
    };
    if !config.is_object() {
        return Err("Invalid sing-box template".into());
    }
    let mut outputs = Vec::new();
    let mut global = Vec::new();
    if !list {
        outputs.push(json!({"type":"direct","tag":"DIRECT"}));
        global.push("DIRECT".to_string());
    }
    let mut endpoints = if opt.wireguard_endpoint {
        config
            .get_mut("endpoints")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default()
    } else {
        vec![]
    };
    let mut used = HashSet::new();
    let mut emitted = Vec::new();
    for n in nodes {
        let name = prepare_name(n.name(), &used, false);
        let x = Proxy::new(&n.data, &name, q);
        let Some(proxy) = outbound(&x, opt, q.flag("udp")) else {
            *unsupported.entry(x.kind.to_owned()).or_default() += 1;
            continue;
        };
        if opt.wireguard_endpoint && x.kind == "wireguard" {
            endpoints.push(proxy);
        } else {
            outputs.push(proxy);
        }
        if !list && !groups.is_empty() {
            emitted.push(renamed(n, &name));
        }
        if !list && opt.singbox_add_clash_modes {
            global.push(name.clone());
        }
        used.insert(name);
    }
    if used.is_empty() && !nodes.is_empty() {
        return Ok(String::new());
    }
    if !list {
        for g in groups {
            let kind = match g.kind {
                "select" => "selector",
                "url-test" | "fallback" | "load-balance" => "urltest",
                _ => continue,
            };
            let mut names = g.members(&emitted);
            if names.is_empty() {
                names.push("DIRECT".into());
            }
            let mut group = json!({"type":kind,"tag":g.name,"outbounds":names});
            if g.kind == "url-test" {
                group["url"] = g.url.unwrap_or_default().into();
                group["interval"] = duration(g.times.first().copied().unwrap_or_default()).into();
                if let Some(t) = g.times.get(2).filter(|t| **t > 0) {
                    group["tolerance"] = (*t).into();
                }
            }
            outputs.push(group);
        }
        if opt.singbox_add_clash_modes {
            outputs.push(json!({"type":"selector","tag":"GLOBAL","outbounds":global}));
        }
    }
    config["outbounds"] = Value::Array(outputs);
    if opt.wireguard_endpoint {
        config["endpoints"] = Value::Array(endpoints);
    }
    if !list && opt.enable_rule_generator {
        rules::singbox(&mut config, lines, opt);
    }
    serde_json::to_string(&config).map_err(|e| e.to_string())
}
