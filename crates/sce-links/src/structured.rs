//! Import the legacy configuration formats in their original detection order.
//! Only fields with an importer are projected. In particular, incoming objects
//! must never be able to set private exporter metadata via an "_sce" member.
use crate::{
    common::*,
    mieru, modern,
    parse::{add_plugin, netch_node},
    xray,
};
use serde_json::{Value, json};

mod clash;
mod ini;
mod legacy;
mod line;
mod singbox;
pub(super) mod wireguard;

pub(super) fn parse(input: &str, surge_vless: bool) -> Option<Vec<Value>> {
    let text = input.trim_start();
    if text.starts_with('{')
        && let Ok(root) = serde_json::from_str::<Value>(text)
    {
        if let Some(nodes) = legacy::parse(&root) {
            return Some(nodes);
        }
        if !root["outbounds"].is_array()
            && !root["endpoints"].is_array()
            && (root.get("version").is_some()
                || ["servers", "configs"].iter().any(|key| {
                    entries(&root[key]).any(|s| {
                        ["server", "server_port", "method", "password"]
                            .iter()
                            .all(|field| s.get(field).is_some())
                    })
                }))
        {
            // SSD, SIP008 and traditional SS lists are handled by parse_subscription.
            return None;
        }
        return clash::parse(&root, surge_vless).or_else(|| singbox::parse(&root, surge_vless));
    }
    if (text.contains("proxies:")
        || text.contains("Proxy:")
        || text.contains("\"proxies\":")
        || text.contains("\"Proxy\":"))
        && let Some(nodes) = clash_yaml(text, surge_vless)
    {
        return Some(nodes);
    }
    if text.contains(',') && text.contains('=') {
        return ini::parse(text);
    }
    None
}

fn clash_yaml(text: &str, surge_vless: bool) -> Option<Vec<Value>> {
    // Parse the full document first so anchors outside the proxy list work.
    // v1 also accepted a top-level proxy block surrounded by other documents
    // or plain text. Once selected, a bad block must not expose unrelated URIs.
    let (mut yaml, document) = match serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) {
        Ok(yaml) => (yaml, text),
        Err(_) => {
            let section = proxy_section(text)?;
            let Ok(yaml) = serde_yaml_ng::from_str(section) else {
                return Some(Vec::new());
            };
            (yaml, section)
        }
    };
    if yaml.apply_merge().is_err() {
        // apply_merge may have changed only part of the document. Retry
        // from the original mappings, keeping explicitly specified fields
        // on a node with a bad merge, just as the legacy reader did.
        yaml = serde_yaml_ng::from_str(document).ok()?;
        for key in ["proxies", "Proxy"] {
            if let Some(nodes) = yaml
                .get_mut(key)
                .and_then(serde_yaml_ng::Value::as_sequence_mut)
            {
                for node in nodes {
                    let mut merged = node.clone();
                    if merged.apply_merge().is_ok() {
                        *node = merged;
                    } else if let Some(fields) = node.as_mapping_mut() {
                        fields.remove("<<");
                    }
                }
            }
        }
    }
    let proxies = yaml.get("proxies").or_else(|| yaml.get("Proxy"))?;
    Some(
        proxies
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(serde_yaml_ng::Value::as_mapping)
            .filter_map(|v| serde_json::to_value(v).ok())
            .filter_map(|v| clash::proxy(&v, surge_vless))
            .collect(),
    )
}

fn proxy_section(text: &str) -> Option<&str> {
    let mut start = None;
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        let row = line.trim_end_matches(['\r', '\n']);
        if start.is_none() {
            if let Some(("proxies" | "Proxy" | "\"proxies\"" | "\"Proxy\"", value)) =
                row.split_once(':')
                && (value.is_empty() || value.starts_with([' ', '\t']))
            {
                start = Some(end);
            }
        } else if !row.is_empty()
            && !row.starts_with([' ', '#'])
            && !matches!(row, "-" | "]")
            && !row.starts_with("- ")
        {
            break;
        }
        end += line.len();
    }
    start.map(|start| &text[start..end])
}

fn entries(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => value.to_string(),
        _ => String::new(),
    }
}

fn strings(value: &Value) -> Vec<String> {
    if value.is_array() {
        entries(value)
            .map(scalar)
            .filter(|v| !v.is_empty())
            .collect()
    } else {
        value.as_str().into_iter().map(str::to_owned).collect()
    }
}

fn clean(raw: &str) -> bool {
    !raw.contains(['\r', '\n', '\0'])
}

fn checked_host<'a>(server: &'a str, name: &str) -> Option<&'a str> {
    let host = server
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(server);
    (!host.is_empty() && clean(host) && clean(name)).then_some(host)
}

fn endpoint(kind: &str, server: &str, number: &str, name: &str) -> Option<Value> {
    Some(node(kind, checked_host(server, name)?, port(number)?, name))
}

// Clash and sing-box preserve missing labels. The URI and older JSON
// importers instead synthesize a host:port label for an unnamed node.
fn profile_node(kind: &str, server: &str, number: u16, name: &str) -> Option<Value> {
    let mut n = node(kind, checked_host(server, name)?, number, name);
    if name.is_empty() {
        n["name"] = "".into();
    }
    Some(n)
}

fn copy_text(n: &mut Value, src: &Value, keys: &[&str]) {
    for &key in keys {
        n.put(key, &scalar(&src[key]));
    }
}

fn anytls(n: &mut Value, source: &Value, snake: bool) {
    for (key, fallback) in [
        ("idle-session-check-interval", 30),
        ("idle-session-timeout", 30),
        ("min-idle-session", 0),
    ] {
        let text = if snake {
            source.text(&key.replace('-', "_"))
        } else {
            source.text(key)
        };
        let value = text.trim();
        let value = if fallback == 30 {
            value.strip_suffix('s').unwrap_or(value)
        } else {
            value
        };
        n[key] = value.parse::<u16>().unwrap_or(fallback).into();
    }
}

fn simple_obfs(n: &mut Value, plugin: &str, mode: &str, host: &str) {
    let mut opts = format!("obfs={mode}");
    if !host.is_empty() {
        opts.push_str(&format!(";obfs-host={host}"))
    }
    add_plugin(n, plugin, &opts);
}

fn port_spec(raw: &str) -> Option<(String, u16)> {
    let mut first = None;
    let mut parts = Vec::new();
    for item in raw.split_terminator(',') {
        let range = item.trim().replace(':', "-");
        let (start, _) = modern::port_range(&range)?;
        first.get_or_insert(start);
        parts.push(range);
    }
    Some((parts.join(","), first?))
}

fn xray_id(n: &mut Value, id: &str, aid: &str, cipher: &str) {
    n["uuid"] = or(id, "00000000-0000-0000-0000-000000000000").into();
    n["alterId"] = aid.parse::<u32>().unwrap_or(0).into();
    if n.s("type") == "vless" {
        n["encryption"] = "none".into();
    } else {
        n["cipher"] = cipher.into();
    }
}

fn set_headers(n: &mut Value, key: &str, headers: &Value, strings_only: bool) -> Option<()> {
    if let Some(map) = headers.as_object() {
        for (name, value) in map {
            if name.is_empty()
                || name.contains([':', '|', ' ', '\t', '\n', '\r'])
                || !value.is_string() && (strings_only || !value.is_boolean() && !value.is_number())
            {
                return None;
            }
            let text = scalar(value);
            if name.eq_ignore_ascii_case("host") {
                n["_sce"]["explicit-host"] = true.into();
                if key == "xhttp-opts" {
                    n["_sce"]["host"] = text.into();
                } else {
                    n[key]["headers"]["Host"] = text.into();
                }
            } else {
                n[key]["headers"][name] = text.into();
            }
        }
    }
    Some(())
}
