use crate::convert::Plan;
use sce_core::{
    Node,
    group::{Selector, pattern},
};
use serde_json::Value;

pub fn replace(input: &str, expr: &str, replacement: &str) -> String {
    if input.is_empty() || expr.is_empty() {
        return input.to_owned();
    }
    let Some(regex) = pattern(expr) else {
        return input.to_owned();
    };
    let mut result = String::new();
    let mut last = 0;
    for capture in regex.captures_iter(input.as_bytes()) {
        let Ok(c) = capture else {
            return input.to_owned();
        };
        let Some(hit) = c.get(0) else { continue };
        let Some(before) = input.get(last..hit.start()) else {
            return input.to_owned();
        };
        result.push_str(before);
        let mut rest = replacement;
        while let Some((prefix, tail)) = rest.split_once('$') {
            result.push_str(prefix);
            if let Some(t) = tail.strip_prefix('$') {
                result.push('$');
                rest = t;
                continue;
            }
            let (index, after) =
                if let Some((num, t)) = tail.strip_prefix('{').and_then(|t| t.split_once('}')) {
                    (num, t)
                } else {
                    let len = tail.bytes().take_while(u8::is_ascii_digit).count();
                    tail.split_at(len)
                };
            if index.is_empty() {
                result.push('$');
                rest = tail;
                continue;
            }
            let group = match index.parse::<usize>() {
                Ok(i) => c.get(i),
                Err(_) => c.name(index),
            };
            if let Some(m) = group
                && let Some(text) = input.get(m.start()..m.end())
            {
                result.push_str(text)
            }
            if result.len() > 1024 * 1024 {
                return input.to_owned();
            }
            rest = after;
        }
        result.push_str(rest);
        if result.len() > 1024 * 1024 {
            return input.to_owned();
        }
        last = hit.end();
    }
    result.push_str(&input[last..]);
    result
}

fn transformations(lines: &[String], delimiter: char) -> Vec<(Selector<'_>, &str)> {
    lines
        .iter()
        .filter(|s| !s.starts_with("script:"))
        .filter_map(|s| {
            let (expr, value) = s.rsplit_once(delimiter)?;
            Some((Selector::new(expr), value))
        })
        .collect()
}
pub fn preprocess(p: &Plan, nodes: &mut [Node]) {
    let s = p.settings;
    let ext = p.ext.as_ref();
    let q = p.q;
    let rename;
    let entries = if !q.get("rename").is_empty() {
        rename = q
            .get("rename")
            .split('`')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        &rename
    } else {
        ext.map(|e| &e.rename)
            .filter(|v| !v.is_empty())
            .unwrap_or(&s.rename)
    };
    let renames = transformations(entries, '@');
    let enabled = s.document.tribool("emojis", "enabled").unwrap_or(false);
    let add = enabled
        && q.flag("emoji")
            .or(q.flag("add_emoji"))
            .or_else(|| ext.and_then(|e| e.add_emoji))
            .or_else(|| s.document.tribool("emojis", "add_emoji"))
            .unwrap_or(false);
    let remove = enabled
        && (q.flag("emoji").is_some()
            || q.flag("remove_emoji")
                .or_else(|| ext.and_then(|e| e.remove_old_emoji))
                .or_else(|| s.document.tribool("emojis", "remove_old_emoji"))
                .unwrap_or(false));
    let emojis = if add {
        transformations(
            ext.map(|e| &e.emoji)
                .filter(|v| !v.is_empty())
                .unwrap_or(&s.emoji),
            ',',
        )
    } else {
        Vec::new()
    };
    let append = q
        .flag("append_type")
        .or_else(|| s.document.tribool("common", "append_proxy_type"))
        .unwrap_or(false);
    for n in nodes.iter_mut() {
        let original = n.name().to_owned();
        if remove {
            let clean = original
                .trim_start_matches(|c: char| ('\u{1f000}'..='\u{1ffff}').contains(&c))
                .trim();
            if !clean.is_empty() {
                n.data["name"] = Value::from(clean)
            }
        }
        for (sel, replacement) in &renames {
            if sel.matches(n) {
                n.data["name"] = Value::from(replace(n.name(), sel.filter, replacement))
            }
        }
        if n.name().is_empty() {
            n.data["name"] = Value::from(original)
        }
        if let Some((_, emoji)) = emojis
            .iter()
            .find(|(sel, v)| !v.is_empty() && sel.matches(n))
        {
            n.data["name"] = Value::from(format!("{emoji} {}", n.name()));
        }
        if append {
            let protocol = n.data["type"].as_str().unwrap_or_default();
            let ty = match protocol {
                "vmess" => "VMess",
                "ss" => "SS",
                "ssr" => "SSR",
                "http" if n.data["tls"] == true => "HTTPS",
                "http" => "HTTP",
                "vless" => "Vless",
                "tuic" => "Tuic",
                "trojan" => "Trojan",
                "snell" => "Snell",
                "hysteria" => "Hysteria",
                "hysteria2" => "Hysteria2",
                "naive" => "Naive",
                "mieru" => "Mieru",
                "socks5" => "SOCKS5",
                "wireguard" => "WireGuard",
                "anytls" => "AnyTLS",
                _ => protocol,
            };
            n.data["name"] = Value::from(format!("[{ty}] {}", n.name()));
        }
    }
    if q.flag("sort")
        .or_else(|| s.document.tribool("node_pref", "sort_flag"))
        .unwrap_or(false)
    {
        nodes.sort_by(|a, b| a.name().cmp(b.name()))
    }
}
