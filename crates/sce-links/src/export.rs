use crate::{ExportOptions, common::*, mieru, profile, xray};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Local, TimeZone};
use serde_json::{Value, json};
use std::collections::HashMap;

const SSSUB_BASE: &str = include_str!("../../../base/base/shadowsocks_base.json");
const LIMIT: &str = "Subscription output limit exceeded";

pub fn export_with_options(
    target: &str,
    nodes: &[Value],
    options: &ExportOptions,
) -> Result<String, String> {
    export_counted(target, nodes, options, &mut Default::default())
}

pub fn export_counted(
    target: &str,
    nodes: &[Value],
    options: &ExportOptions,
    unsupported: &mut std::collections::BTreeMap<String, usize>,
) -> Result<String, String> {
    match target {
        "sssub" | "ssd" => {
            for n in nodes.iter().filter(|n| !as_ss(n)) {
                *unsupported.entry(n.s("type").to_string()).or_default() += 1;
            }
            return documents(target, nodes, options);
        }
        "ss" | "ssr" | "v2ray" | "trojan" | "vless" | "hysteria2" | "mixed" | "shadowrocket"
        | "v2rayn" | "v2rayng" => {}
        _ => return Err("Unsupported link target".into()),
    }
    let mut groups: HashMap<u64, Vec<&Value>> = HashMap::new();
    if target == "shadowrocket" {
        for n in nodes {
            if n.s("type") == "mieru"
                && let Some(id) = n["_sce"]["source-id"].as_u64()
            {
                groups.entry(id).or_default().push(n)
            }
        }
    }
    let mut out = String::new();
    for n in nodes {
        let line = if matches!(target, "v2rayn" | "v2rayng") {
            profile::links(n, target == "v2rayng", options)
        } else if n.s("type") == "mieru" && target == "shadowrocket" {
            if n["_sce"]["source-id"]
                .as_u64()
                .is_some_and(|key| !groups.contains_key(&key))
            {
                continue;
            }
            n["_sce"]["source-id"]
                .as_u64()
                .and_then(|id| groups.remove(&id))
                .and_then(mieru::export)
        } else {
            single(target, n)
        };
        if let Some(line) = line {
            check_size(
                out.len().saturating_add(line.len()).saturating_add(1),
                0,
                !options.list,
                options,
            )?;
            out.push_str(&line);
            out.push('\n');
        } else {
            *unsupported.entry(n.s("type").to_string()).or_default() += 1;
        }
    }
    if options.list {
        Ok(out)
    } else {
        Ok(STANDARD.encode(out))
    }
}

fn check_size(
    size: usize,
    prefix: usize,
    base64: bool,
    options: &ExportOptions,
) -> Result<(), String> {
    let bytes = if base64 {
        size.div_ceil(3).saturating_mul(4)
    } else {
        size
    };
    if options.max_output_bytes != 0 && bytes.saturating_add(prefix) > options.max_output_bytes {
        Err(LIMIT.into())
    } else {
        Ok(())
    }
}

fn as_ss(n: &Value) -> bool {
    n.s("type") == "ss"
        || n.s("type") == "ssr"
            && n.s("protocol") == "origin"
            && n.s("obfs") == "plain"
            && ss_cipher(n.s("cipher"))
}
fn ssr_cipher(method: &str) -> bool {
    matches!(
        method,
        "none"
            | "table"
            | "rc4"
            | "rc4-md5"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "bf-cfb"
            | "camellia-128-cfb"
            | "camellia-192-cfb"
            | "camellia-256-cfb"
            | "cast5-cfb"
            | "des-cfb"
            | "idea-cfb"
            | "rc2-cfb"
            | "seed-cfb"
            | "salsa20"
            | "chacha20"
            | "chacha20-ietf"
    )
}

fn plugin(n: &Value) -> (&str, String) {
    let private = &n["_sce"];
    if !private.s("plugin").is_empty() {
        return (private.s("plugin"), private.text("plugin-opts"));
    }
    let opts = &n["plugin-opts"];
    let plugin = n.s("plugin");
    if opts.is_string() {
        return (plugin, n.text("plugin-opts"));
    }
    match plugin {
        "obfs" | "simple-obfs" | "obfs-local" => {
            let mut value = format!("obfs={}", opts.s("mode"));
            if !opts.s("host").is_empty() {
                value.push_str(&format!(";obfs-host={}", opts.s("host")))
            }
            (
                if plugin == "obfs" {
                    "obfs-local"
                } else {
                    plugin
                },
                value,
            )
        }
        "v2ray-plugin" => {
            let mut value = format!("mode={};", opts.s("mode"));
            if opts.flag("tls") {
                value.push_str("tls;")
            }
            for k in ["host", "path"] {
                if !opts.s(k).is_empty() {
                    value.push_str(&format!("{k}={};", opts.s(k)))
                }
            }
            if opts.flag("mux") {
                value.push_str("mux=4;")
            }
            (plugin, value)
        }
        _ => (plugin, String::new()),
    }
}

fn single(target: &str, n: &Value) -> Option<String> {
    let mixed = matches!(target, "mixed" | "shadowrocket");
    let kind = n.s("type");
    let password = n.s("password");
    let host = bracket(n.s("server"));
    let number = port(&n.text("port"))?;
    let endpoint = format!("{host}:{number}");
    let name = encode(n.s("name"));
    let method = n.s("cipher");
    let meta = &n["_sce"];
    if host.is_empty() || host.contains(['\r', '\n']) {
        return None;
    }
    match kind {
        "ss" | "ssr" if (target == "ss" || mixed && kind == "ss") && as_ss(n) => {
            let user = if method.starts_with("2022-") {
                format!("{}:{}", encode(method), encode(password))
            } else {
                base64_url(&format!("{method}:{password}"))
            };
            let mut link = format!("ss://{user}@{endpoint}");
            let (plugin, opts) = plugin(n);
            if !plugin.is_empty() {
                link.push_str("/?plugin=");
                link.push_str(&encode(&if opts.is_empty() {
                    plugin.into()
                } else {
                    format!("{plugin};{opts}")
                }));
            }
            if !name.is_empty() {
                link.push('#');
                link.push_str(&name)
            }
            Some(link)
        }
        "ss" | "ssr" if target == "ssr" || mixed => {
            if kind == "ss" && (!ssr_cipher(method) || !n.s("plugin").is_empty()) {
                return None;
            }
            let proto = or(n.s("protocol"), "origin");
            let obfs = or(n.s("obfs"), "plain");
            let group = meta["group"].as_str().unwrap_or(if kind == "ss" {
                "SSProvider"
            } else {
                "SSRProvider"
            });
            let payload = format!(
                "{endpoint}:{proto}:{method}:{obfs}:{}/?group={}&remarks={}&obfsparam={}&protoparam={}",
                base64_url(password),
                base64_url(group),
                base64_url(n.s("name")),
                base64_url(n.s("obfs-param")),
                base64_url(n.s("protocol-param"))
            );
            Some(format!("ssr://{}", base64_url(&payload)))
        }
        "vmess" if target == "v2ray" || mixed => Some(vmess(n)),
        "vless" | "trojan" if target == kind || mixed => xray_link(n, &endpoint, &name),
        "hysteria2" if target == kind || mixed => {
            let mut q = Query::default();
            q.add(
                "insecure",
                if n.flag("skip-cert-verify") { "1" } else { "0" },
            );
            for k in ["obfs", "obfs-password", "sni"] {
                q.add(k, n.s(k))
            }
            q.add("pinSHA256", n.s("fingerprint"));
            for k in ["ech", "minPacketSize", "maxPacketSize"] {
                q.add(k, meta.s(k))
            }
            let realm = meta.s("realm-url");
            if !realm.is_empty() {
                q.add("auth", password);
                let joiner = if realm.contains('?') { "&" } else { "?" };
                return Some(format!(
                    "hysteria2+{realm}{joiner}{}#{name}",
                    q.finish().trim_start_matches('?')
                ));
            }
            let auth = if password.is_empty() {
                String::new()
            } else {
                format!("{}@", encode(password))
            };
            let ports = or(n.s("ports"), &number.to_string()).replace(':', "-");
            if !ports
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b',' | b'-'))
            {
                return None;
            }
            Some(format!(
                "hysteria2://{auth}{host}:{ports}/{}#{name}",
                q.finish()
            ))
        }
        "hysteria" | "anytls" if target == "shadowrocket" => shadowrocket(n, &endpoint, &name),
        _ => None,
    }
}

fn vmess(n: &Value) -> String {
    let net = xray::network(n.s("network"));
    let meta = &n["_sce"];
    let header = if matches!(net.as_str(), "grpc" | "xhttp") {
        meta.s("mode")
    } else {
        meta.s("header")
    };
    let sec = xray::security(n);
    let (host, path) = if net == "quic" {
        (meta.s("quic-security"), meta.s("quic-secret"))
    } else {
        (xray::host(n), xray::path(n))
    };
    let mut j = json!({"v":"2","ps":n.s("name"),"add":n.s("server"),"port":n.text("port"),"type":or(header,"none"),"id":n.s("uuid"),
        "aid":or(&n.text("alterId"),"0"),"scy":or(n.s("cipher"),"auto"),"net":net,"path":path,"host":host,
        "tls":if matches!(sec,"tls"|"reality"){sec}else{""}});
    j.put("sni", xray::sni(n));
    j.put("alpn", &n.text("alpn"));
    j.put("fp", xray::fp(n));
    j.put("pbk", n["reality-opts"].s("public-key"));
    j.put("sid", n["reality-opts"].s("short-id"));
    for key in xray::EXTRA {
        j.put(key, meta.s(key))
    }
    format!("vmess://{}", STANDARD.encode(j.to_string()))
}

fn xray_link(n: &Value, endpoint: &str, name: &str) -> Option<String> {
    let kind = n.s("type");
    let vless = kind == "vless";
    let net = if vless {
        xray::network(n.s("network"))
    } else {
        or(n.s("network"), "tcp").to_owned()
    };
    let meta = &n["_sce"];
    let sec = xray::security(n);
    let sni = xray::sni(n);
    let pbk = n["reality-opts"].s("public-key");
    let sid = n["reality-opts"].s("short-id");
    let insecure = n.flag("skip-cert-verify");
    let host = xray::host(n);
    let path = xray::path(n);
    let mut q = Query::default();
    let auth = if vless {
        q.add("encryption", or(n.s("encryption"), "none"));
        q.add("security", if !pbk.is_empty() { "reality" } else { sec });
        q.add("flow", n.s("flow"));
        q.add("pbk", pbk);
        q.add("sid", sid);
        q.add("fp", xray::fp(n));
        q.add("packet-encoding", n.s("packet-encoding"));
        if insecure {
            q.add("insecure", "1")
        }
        q.add("alpn", &n.text("alpn"));
        q.add("sni", sni);
        let id = or(n.s("uuid"), "00000000-0000-0000-0000-000000000000");
        if id.contains(['\r', '\n']) {
            return None;
        }
        id.to_owned()
    } else {
        q.add("security", or(sec, "tls"));
        q.add("allowInsecure", if insecure { "1" } else { "0" });
        if insecure {
            q.add("insecure", "1")
        }
        q.add(
            "sni",
            if sni.is_empty() && net != "ws" {
                host
            } else {
                sni
            },
        );
        q.add("fp", xray::fp(n));
        q.add("pbk", pbk);
        q.add("sid", sid);
        q.add("alpn", &n.text("alpn"));
        encode(n.s("password"))
    };
    q.add("type", &net);
    let header = meta.s("header");
    match net.as_str() {
        "tcp" => {
            q.add("headerType", header);
            if header == "http" {
                q.add("host", host);
                q.add("path", or(path, "/"))
            }
        }
        "kcp" => {
            q.add("headerType", header);
            q.add("seed", path)
        }
        "ws" | "http" | "httpupgrade" => {
            if vless {
                q.add("headerType", header)
            }
            q.add("host", host);
            q.add("path", or(path, "/"))
        }
        "grpc" => {
            q.add("serviceName", path);
            q.add("mode", meta.s("mode"));
            q.add("authority", meta.s("authority"))
        }
        "xhttp" => {
            q.add("host", host);
            q.add("path", or(path, "/"));
            q.add("mode", meta.s("mode"));
            q.add("extra", meta.s("extra"))
        }
        "quic" => {
            q.add("headerType", header);
            q.add(
                "quicSecurity",
                if vless { meta.s("quic-security") } else { host },
            );
            q.add("key", if vless { meta.s("quic-secret") } else { path })
        }
        _ => {}
    }
    for key in ["fm", "ech", "pcs", "vcn"] {
        q.add(key, meta.s(key))
    }
    if vless {
        q.add("pqv", meta.s("pqv"));
        q.add("spx", meta.s("spx"))
    }
    Some(format!("{kind}://{auth}@{endpoint}{}#{name}", q.finish()))
}

pub fn mbps(value: &str) -> Option<i32> {
    let value = value.trim();
    let number = value.strip_suffix("Mbps").unwrap_or(value).trim();
    if !number.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

pub fn idle_defaults(n: &Value) -> bool {
    [
        ("idle-session-check-interval", 30),
        ("idle-session-timeout", 30),
        ("min-idle-session", 0),
    ]
    .iter()
    .all(|(key, default)| {
        n.get(*key).is_none() || n.text(key).trim_end_matches('s').parse::<u16>() == Ok(*default)
    })
}

fn shadowrocket(n: &Value, endpoint: &str, name: &str) -> Option<String> {
    if !n.s("dialer-proxy").is_empty()
        || !xray::fp(n).is_empty()
        || n.get("reality-opts").is_some()
        || ["udp", "tfo", "tls13"].iter().any(|k| n.get(*k).is_some())
    {
        return None;
    }
    let mut q = Query::default();
    let insecure = n.flag("skip-cert-verify");
    if n.s("type") == "anytls" {
        let security = xray::security(n).trim();
        if n.s("password").is_empty()
            || !(security.is_empty() || security.eq_ignore_ascii_case("tls"))
            || !n.text("alpn").is_empty()
            || !idle_defaults(n)
            || n.get("xudp").is_some()
        {
            return None;
        }
        q.add("sni", xray::sni(n));
        if insecure {
            q.add("insecure", "1")
        }
        return Some(format!(
            "anytls://{}@{endpoint}/{}#{name}",
            encode(n.s("password")),
            q.finish()
        ));
    }
    let protocol = or(n.s("protocol"), "udp");
    let up = mbps(&n.text("up"))?;
    let down = mbps(&n.text("down"))?;
    let meta = &n["_sce"];
    if up <= 0
        || down <= 0
        || !matches!(protocol, "udp" | "wechat-video" | "faketcp")
        || !n
            .first(&["auth", "ports", "hop-interval", "network"])
            .is_empty()
        || n.text("alpn").contains(',')
        || !matches!(meta.s("insecure"), "" | "1" | "0" | "true" | "false")
    {
        return None;
    }
    q.add("protocol", protocol);
    q.add("auth", n.s("auth-str"));
    q.add("peer", xray::sni(n));
    if insecure {
        q.add("insecure", "1")
    }
    q.add("upmbps", &up.to_string());
    q.add("downmbps", &down.to_string());
    q.add("alpn", &n.text("alpn"));
    q.add(
        "obfs",
        if n.s("obfs").is_empty() {
            meta.s("obfs-mode")
        } else {
            "xplus"
        },
    );
    q.add("obfsParam", n.s("obfs"));
    Some(format!("hysteria://{endpoint}{}#{name}", q.finish()))
}

fn documents(target: &str, nodes: &[Value], options: &ExportOptions) -> Result<String, String> {
    let ssd = target == "ssd";
    let mut output = if ssd {
        let mut root = json!({"airport":or(&options.group,"SSD"),"port":1,"encryption":"aes-128-gcm","password":"password"});
        if !options.userinfo.is_empty() {
            let fields: HashMap<_, _> = options
                .userinfo
                .split(';')
                .filter_map(|s| s.trim().split_once('='))
                .map(|(k, v)| (k.trim(), v.trim()))
                .collect();
            let value = |k: &str| {
                fields
                    .get(k)
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or_default()
            };
            root["traffic_used"] = json!((value("upload") + value("download")) / 1073741824.0);
            root["traffic_total"] = json!(value("total") / 1073741824.0);
            if let Some(expiry) = fields
                .get("expire")
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|t| *t > 0)
                && let Some(date) = Local.timestamp_opt(expiry, 0).single()
            {
                root["expiry"] = date.format("%Y-%m-%d %H:%M").to_string().into()
            }
        }
        let mut prefix = root.to_string();
        prefix.pop();
        prefix.push_str(",\"servers\":[");
        prefix
    } else {
        "[".to_owned()
    };
    let base = if ssd {
        json!({})
    } else {
        serde_json::from_str::<Value>(options.sssub_base.as_deref().unwrap_or(SSSUB_BASE))
            .ok()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}))
    };
    for (index, n) in nodes.iter().filter(|n| as_ss(n)).enumerate() {
        let (name, opts) = plugin(n);
        let number = port(&n.text("port")).ok_or("Invalid server port")?;
        let mut item = base.clone();
        if !ssd {
            item["remarks"] = n["name"].clone()
        }
        item["server"] = n["server"].clone();
        item[if ssd { "port" } else { "server_port" }] = number.into();
        item[if ssd { "encryption" } else { "method" }] = n["cipher"].clone();
        item["password"] = n["password"].clone();
        if !ssd || n.s("type") == "ss" {
            item["plugin"] = match (ssd, name) {
                (true, "obfs-local") => "simple-obfs",
                (false, "simple-obfs") => "obfs-local",
                _ => name,
            }
            .into();
            item[if ssd { "plugin_options" } else { "plugin_opts" }] = opts.into();
        }
        if ssd {
            item["remarks"] = n["name"].clone();
            item["id"] = index.into()
        }
        if index > 0 {
            output.push(',')
        }
        let line = item.to_string();
        check_size(
            output.len().saturating_add(line.len()),
            if ssd { 6 } else { 0 },
            ssd,
            options,
        )?;
        output.push_str(&line);
    }
    output.push_str(if ssd { "]}" } else { "]" });
    check_size(output.len(), if ssd { 6 } else { 0 }, ssd, options)?;
    if ssd {
        Ok(format!("ssd://{}", STANDARD.encode(output)))
    } else {
        Ok(output)
    }
}
