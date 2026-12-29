use crate::{common::*, mieru, modern, xray};
use serde_json::{Value, json};

/// Parse a plain or Base64 link list, SSD, or SIP008 document. Invalid entries
/// are ignored independently. No network I/O or fallback to remote fetching.
pub fn parse_subscription(input: &str) -> Result<Vec<Value>, String> {
    let mut nodes = parse_with_target(input, false)?;
    nodes.retain(|node| node.get("type").is_some());
    if nodes.is_empty() {
        return Err("No valid nodes found".into());
    }
    Ok(nodes)
}

/// Includes untyped placeholders for the application's legacy source stage.
/// They are discarded before generating any output.
pub fn parse_with_target(input: &str, surge_vless: bool) -> Result<Vec<Value>, String> {
    let text = input.trim().trim_start_matches('\u{feff}');
    let structured = |s: &str| {
        crate::structured::parse(s, surge_vless).map(|nodes| {
            if nodes.is_empty() {
                Err("No valid nodes found".to_owned())
            } else {
                Ok(nodes)
            }
        })
    };
    if let Some(nodes) = structured(text) {
        return nodes;
    }
    let decoded;
    let body = if !text.starts_with(['[', '{']) && !text.contains("://") {
        decoded = unbase64(&text.split_ascii_whitespace().collect::<String>())
            .ok_or_else(|| "Invalid subscription encoding".to_owned())?;
        // Only Surge documents get another structured pass inside a Base64
        // envelope. YAML and JSON were already considered at the outer level.
        let ini = decoded.contains("[Proxy]")
            || decoded.match_indices('=').any(|(pos, _)| {
                let prefix = decoded[..pos].trim_end();
                [
                    "vmess",
                    "vless",
                    "shadowsocks",
                    "hysteria2",
                    "anytls",
                    "http",
                    "trojan",
                ]
                .iter()
                .any(|key| {
                    prefix
                        .get(prefix.len().saturating_sub(key.len())..)
                        .is_some_and(|s| s.eq_ignore_ascii_case(key))
                })
            });
        if ini && let Some(nodes) = structured(decoded.trim()) {
            return nodes;
        }
        decoded.trim()
    } else {
        text
    };
    let mut nodes = Vec::new();
    if let Some(data) = body.strip_prefix("ssd://") {
        if let Some(source) = unbase64(data)
            && let Ok(doc) = serde_json::from_str::<Value>(&source)
        {
            parse_ss_document(&doc, true, &mut nodes);
        }
    } else if body.starts_with(['[', '{']) {
        if let Ok(doc) = serde_json::from_str::<Value>(body) {
            parse_ss_document(&doc, false, &mut nodes);
        }
    } else {
        let delimiter = if body.contains('\n') {
            '\n'
        } else if body.contains('\r') {
            '\r'
        } else {
            ' '
        };
        for line in body
            .split(delimiter)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some((scheme, raw)) = line.split_once("://") else {
                continue;
            };
            if scheme == "mierus" {
                if let Some(group) = mieru::parse(raw) {
                    nodes.extend(group)
                }
            } else if let Some(proxy) = parse_link(scheme, raw) {
                nodes.push(proxy)
            }
        }
    }
    if nodes.is_empty() {
        Err("No valid nodes found".into())
    } else {
        Ok(nodes)
    }
}

fn parse_link(scheme: &str, raw: &str) -> Option<Value> {
    if matches!(scheme, "http" | "https" | "socks" | "tg") {
        return proxy(scheme, &Uri::proxy(raw, scheme == "socks")?);
    }
    let uri = Uri::new(
        raw,
        matches!(
            scheme,
            "vmess"
                | "vless"
                | "trojan"
                | "trojan-go"
                | "wireguard"
                | "hysteria2+realm"
                | "hysteria2+realm+http"
        ),
    )?;
    match scheme {
        "ss" => shadowsocks(&uri),
        "ssr" => ssr(raw),
        "vmess" | "vmess1" | "trojan" | "trojan-go" | "vless" => xray::parse(scheme, &uri),
        "Netch" => netch(raw),
        _ => modern::parse(scheme, &uri),
    }
}

fn credentials(raw: &str) -> Option<(String, String)> {
    let pair = if raw.contains(':') {
        decode(raw, false)?
    } else {
        unbase64(raw)?
    };
    let (a, b) = pair.split_once(':')?;
    if pair.contains(['\r', '\n']) {
        return None;
    }
    Some((a.into(), b.into()))
}

pub(super) fn add_plugin(n: &mut Value, plugin: &str, options: &str) {
    if plugin.is_empty() {
        return;
    }
    n["_sce"]["plugin"] = plugin.into();
    n["_sce"]["plugin-opts"] = options.into();
    n["plugin"] = match plugin {
        "simple-obfs" | "obfs-local" => "obfs",
        other => other,
    }
    .into();
    let mut opts = json!({});
    for item in options.split(';').filter(|s| !s.is_empty()) {
        let (key, value) = item.split_once('=').unwrap_or((item, "true"));
        let key = match key {
            "obfs" => "mode",
            "obfs-host" => "host",
            k => k,
        };
        opts[key] = if matches!(key, "tls" | "mux" | "skip-cert-verify") {
            Value::Bool(tri(value).unwrap_or(false))
        } else {
            value.into()
        };
    }
    n["plugin-opts"] = opts;
}

fn shadowsocks(uri: &Uri) -> Option<Value> {
    let body = uri.body.strip_suffix('/').unwrap_or(uri.body);
    let decoded;
    let ((method, password), endpoint) = if let Some((raw, end)) = body.rsplit_once('@') {
        (credentials(raw)?, end)
    } else {
        decoded = unbase64(body)?;
        let (auth, server) = decoded.rsplit_once('@')?;
        let (m, p) = auth.split_once(':')?;
        ((m.to_owned(), p.to_owned()), server)
    };
    if method.is_empty()
        || password.is_empty()
        || method.contains(['\r', '\n'])
        || password.contains(['\r', '\n'])
    {
        return None;
    }
    let (h, p) = authority(endpoint, "", false)?;
    let mut n = node("ss", h, port(p)?, &uri.name);
    n["cipher"] = method.into();
    n["password"] = password.into();
    let plugin = uri.args.s("plugin");
    let (name, opts) = plugin.split_once(';').unwrap_or((plugin, ""));
    add_plugin(&mut n, name, opts);
    if let Some(group) = unbase64(uri.args.s("group")) {
        if group.contains(['\r', '\n']) {
            return None;
        }
        n["_sce"]["group"] = group.into();
    }
    Some(n)
}

fn ssr(text: &str) -> Option<Value> {
    let raw = unbase64(text)?;
    let (body, query) = raw.split_once("/?").unwrap_or((&raw, ""));
    let mut parts = body.rsplitn(5, ':');
    let password = unbase64(parts.next()?)?;
    let obfs = parts.next()?;
    let cipher = parts.next()?;
    let protocol = parts.next()?;
    let (host, p) = authority(parts.next()?, "", false)?;
    let get = |key: &str| {
        query
            .split('&')
            .rev()
            .filter_map(|s| s.split_once('='))
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| unbase64(v))
            .unwrap_or_default()
    };
    let (group, remark) = (get("group"), get("remarks"));
    if [protocol, cipher, obfs].contains(&"")
        || [protocol, cipher, obfs, &password, &group, &remark]
            .iter()
            .any(|s| s.contains(['\n', '\r']))
    {
        return None;
    }
    let mut n = node("ssr", host, port(p)?, &remark);
    n["cipher"] = cipher.into();
    n["password"] = password.into();
    n["_sce"].put("group", &group);
    if protocol == "origin" && obfs == "plain" && ss_cipher(cipher) {
        n["type"] = "ss".into();
    } else {
        n["obfs"] = obfs.into();
        n["protocol"] = protocol.into();
        for (key, field) in [
            ("obfsparam", "obfs-param"),
            ("protoparam", "protocol-param"),
        ] {
            n.put(field, &get(key).split_whitespace().collect::<String>())
        }
    }
    Some(n)
}

fn parse_ss_document(doc: &Value, ssd: bool, nodes: &mut Vec<Value>) {
    let servers = if doc.is_array() && !ssd {
        doc
    } else if !ssd && !doc["servers"].is_array() {
        &doc["configs"]
    } else {
        &doc["servers"]
    };
    let group = doc.s(if ssd { "airport" } else { "remarks" });
    let mut append = |item: &Value| {
        let key = |a, b| if ssd { a } else { b };
        let field = |k: &str| {
            if ssd && item.get(k).is_none() {
                doc.text(k)
            } else {
                item.text(k)
            }
        };
        let host = item.s("server");
        let Some(number) = port(&field(key("port", "server_port"))) else {
            return;
        };
        let password = field("password");
        let cipher = field(key("encryption", "method"));
        let plugin = field("plugin");
        let options = field(key("plugin_options", "plugin_opts"));
        if host.is_empty()
            || password.is_empty()
            || cipher.is_empty()
            || [
                host,
                &password,
                &cipher,
                &plugin,
                &options,
                item.s("remarks"),
                group,
            ]
            .iter()
            .any(|s| s.contains(['\r', '\n', '\0']))
        {
            return;
        }
        let mut n = node("ss", host, number, item.s("remarks"));
        n["password"] = password.into();
        n["cipher"] = cipher.into();
        n["_sce"].put("group", group);
        add_plugin(&mut n, &plugin, &options);
        nodes.push(n)
    };
    match servers {
        Value::Array(a) => a.iter().for_each(&mut append),
        Value::Object(o) if ssd => o.values().for_each(&mut append),
        _ => {}
    }
}

fn proxy(scheme: &str, uri: &Uri) -> Option<Value> {
    let args = &uri.args;
    if scheme == "tg" || scheme == "https" && uri.body.starts_with("t.me/") {
        let kind = match uri.body.trim_start_matches("t.me/") {
            "http" | "https" => "http",
            "socks" => "socks5",
            _ => return None,
        };
        let host = args.s("server");
        if host.is_empty() {
            return None;
        }
        let mut n = node(kind, host, port(args.s("port"))?, args.s("remarks"));
        n.put("username", args.s("user"));
        n.put("password", args.s("pass"));
        n["_sce"].put("group", args.s("group"));
        if uri.body.ends_with("https") {
            n["tls"] = true.into()
        }
        return Some(n);
    }
    let socks = scheme == "socks";
    let decoded;
    let raw = if socks {
        uri.body.strip_suffix('/').unwrap_or(uri.body)
    } else {
        uri.body
    };
    let body = if socks && (raw.contains('@') || raw.contains(':')) {
        raw
    } else {
        decoded = unbase64(raw)?;
        &decoded
    };
    let (auth, server) = body
        .rsplit_once('@')
        .map_or((None, body), |(a, h)| (Some(a), h));
    let (host, p) = authority(server, "", false)?;
    let mut n = node(
        if socks { "socks5" } else { "http" },
        host,
        port(p)?,
        if socks { &uri.name } else { args.s("remarks") },
    );
    if let Some(raw) = auth {
        let (username, password) = if socks {
            credentials(raw)?
        } else {
            let (a, b) = raw.split_once(':')?;
            if raw.contains(['\r', '\n']) {
                return None;
            }
            (a.into(), b.into())
        };
        n.put("username", &username);
        n.put("password", &password);
    }
    if !socks {
        n["_sce"].put("group", args.s("group"));
        n["tls"] = (scheme == "https").into()
    }
    Some(n)
}

fn netch(raw: &str) -> Option<Value> {
    let j: Value = serde_json::from_str(&unbase64(raw)?).ok()?;
    netch_node(&j)
}

pub(super) fn netch_node(j: &Value) -> Option<Value> {
    let typ = j.s("Type").trim().to_ascii_lowercase();
    let kind = match typ.as_str() {
        "socks" | "socks5" if matches!(j.text("Version").as_str(), "" | "5") => "socks5",
        "http" | "https" => "http",
        "ssr"
            if ss_cipher(j.s("EncryptMethod"))
                && matches!(j.s("Protocol"), "" | "origin")
                && matches!(j.s("OBFS"), "" | "plain") =>
        {
            "ss"
        }
        "ss" | "ssr" | "trojan" | "vmess" | "vless" | "wireguard" | "snell" => &typ,
        _ => return None,
    };
    let host = j.s("Hostname").trim();
    if host.is_empty() || host.contains(['\r', '\n']) {
        return None;
    }
    let mut n = node(kind, host, port(&j.text("Port"))?, j.s("Remark"));
    n["_sce"].put("group", j.s("Group"));
    n.put("password", j.s("Password"));
    for (src, key) in [
        ("EnableUDP", "udp"),
        ("EnableTFO", "tfo"),
        ("AllowInsecure", "skip-cert-verify"),
    ] {
        n.put_flag(key, &j.text(src));
    }
    match kind {
        "ss" | "ssr" => {
            if j.s("EncryptMethod").is_empty() || j.s("Password").is_empty() {
                return None;
            }
            n["cipher"] = j["EncryptMethod"].clone();
            if kind == "ss" {
                add_plugin(&mut n, j.s("Plugin"), j.s("PluginOption"))
            } else {
                if j.s("Protocol").is_empty() || j.s("OBFS").is_empty() {
                    return None;
                }
                for (a, b) in [
                    ("Protocol", "protocol"),
                    ("OBFS", "obfs"),
                    ("OBFSParam", "obfs-param"),
                    ("ProtocolParam", "protocol-param"),
                ] {
                    n.put(b, j.s(a))
                }
            }
        }
        "vmess" | "vless" | "trojan" => xray::netch(&mut n, j)?,
        "wireguard" => {
            let params = json!({"publickey":j.s("PeerPublicKey"),"address":j.s("LocalAddresses"),
                "presharedkey":j.s("PreSharedKey"),"mtu":j.text("MTU")});
            if [j.s("PrivateKey"), j.s("PeerPublicKey")]
                .iter()
                .any(|s| s.contains(['\r', '\n']))
            {
                return None;
            }
            modern::wireguard(&mut n, j.s("PrivateKey"), &params)?;
        }
        "snell" => {
            if j.s("Password").is_empty() {
                return None;
            }
            n["psk"] = j["Password"].clone();
            n["version"] = j
                .text("SnellVersion")
                .parse::<u16>()
                .unwrap_or_default()
                .into();
            if !j.s("OBFS").is_empty() {
                n["obfs-opts"] = json!({"mode":j.s("OBFS"),"host":j.s("Host")});
            }
        }
        _ => {
            n.put("username", j.first(&["Username", "UserName"]));
            if typ == "https" {
                n["tls"] = true.into()
            }
        }
    }
    Some(n)
}
