use crate::convert::Plan;
use sce_core::{Node, group::Selector};
use serde_json::Value;
use std::{cell::RefCell, rc::Rc, sync::Weak};

struct OperatorRenames {
    settings: Weak<sce_config::Settings>,
    patterns: Vec<(sce_core::group::Regex, String)>,
}

// Keep mutable PCRE2 match data on the conversion thread. Only unqualified
// patterns from the operator's settings can take this path. Selectors and
// caller-supplied substitutions always go through normal source selection.
fn operator_renames(p: &Plan, entries: &Vec<String>) -> Option<Rc<OperatorRenames>> {
    if p.settings.resource_control != "force_max"
        || entries.is_empty()
        || !std::ptr::eq(entries, &p.settings.rename)
    {
        return None;
    }
    thread_local! {
        static LAST: RefCell<Option<Rc<OperatorRenames>>> = const { RefCell::new(None) };
    }
    LAST.with_borrow_mut(|last| {
        if let Some(rules) = last.as_ref()
            && std::ptr::eq(rules.settings.as_ptr(), std::sync::Arc::as_ptr(p.settings))
        {
            return Some(rules.clone());
        }
        let mut patterns = Vec::new();
        for entry in entries {
            if entry.starts_with("script:") {
                continue;
            }
            let (expr, value) = sce_config::split_replacement(entry, '@').unwrap_or((entry, ""));
            if expr.starts_with("!!") || expr.contains("(*LIMIT_") {
                return None;
            }
            if !expr.is_empty()
                && let Some(mut regex) = sce_core::group::pattern(expr)
            {
                regex.prepare_reuse();
                patterns.push((regex, value.to_owned()));
            }
        }
        let rules = Rc::new(OperatorRenames {
            settings: std::sync::Arc::downgrade(p.settings),
            patterns,
        });
        *last = Some(rules.clone());
        Some(rules)
    })
}

fn transformations(lines: &[String], delimiter: char) -> Vec<(Selector<'_>, &str)> {
    lines
        .iter()
        .filter(|s| !s.starts_with("script:"))
        .map(|s| {
            let (expr, value) = sce_config::split_replacement(s, delimiter).unwrap_or((s, ""));
            (Selector::new(expr), value)
        })
        .collect()
}
pub(crate) fn emoji_options(p: &Plan) -> (bool, bool) {
    let doc = &p.settings.document;
    if doc.tribool("emojis", "enabled") != Some(true) {
        return (false, false);
    }
    if let Some(add) = p.q.flag("emoji") {
        return (add, true);
    }
    let add =
        p.q.flag("add_emoji")
            .or_else(|| p.ext.as_ref()?.add_emoji)
            .or_else(|| doc.tribool("emojis", "add_emoji"))
            .unwrap_or(false);
    let remove =
        p.q.flag("remove_emoji")
            .or_else(|| p.ext.as_ref()?.remove_old_emoji)
            .or_else(|| doc.tribool("emojis", "remove_old_emoji"))
            .unwrap_or(false);
    (add, remove)
}

#[derive(PartialEq, Eq)]
pub(crate) enum Sort {
    Disabled,
    Name,
    Script,
}

pub(crate) fn sorting(p: &Plan) -> Sort {
    let doc = &p.settings.document;
    if !p
        .q
        .flag("sort")
        .or_else(|| doc.tribool("node_pref", "sort_flag"))
        .unwrap_or(false)
    {
        Sort::Disabled
    } else if p.q.flag("sort_script") != Some(false)
        && doc
            .get("node_pref", "sort_script")
            .is_some_and(|v| !v.is_empty())
    {
        Sort::Script
    } else {
        Sort::Name
    }
}

pub fn preprocess(p: &Plan, nodes: &mut [Node]) -> Result<(), sce_script::Error> {
    if nodes.is_empty() {
        return Ok(());
    }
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
    let compiled = operator_renames(p, entries);
    let renames = if compiled.is_none() {
        transformations(entries, '@')
    } else {
        Vec::new()
    };
    let (add, remove) = emoji_options(p);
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
        if remove {
            let name = n.name();
            let suffix =
                name.trim_start_matches(|c: char| ('\u{1f000}'..='\u{1ffff}').contains(&c));
            let rest = if suffix.is_empty() { name } else { suffix };
            let clean = rest.trim_matches(' ');
            if clean.is_empty() {
                n.data["name"] = Value::from(rest)
            } else if clean != name {
                n.data["name"] = Value::from(clean)
            }
        }
        if let Some(rules) = &compiled {
            let mut updated = None;
            for (regex, replacement) in &rules.patterns {
                let input = updated.as_deref().unwrap_or_else(|| n.name());
                if !matches!(regex.is_match(input.as_bytes()), Ok(false))
                    && let Some(value) = regex.replace(input, replacement)
                {
                    updated = Some(value);
                }
            }
            if let Some(value) = updated.filter(|s| !s.is_empty()) {
                n.data["name"] = Value::from(value);
            }
        }
        let original = (!renames.is_empty()).then(|| n.name().to_owned());
        for (sel, replacement) in &renames {
            if let Some(value) = sel.rename(n, replacement) {
                n.data["name"] = Value::from(value)
            }
        }
        if n.name().is_empty()
            && let Some(original) = original
        {
            n.data["name"] = Value::from(original)
        }
        if let Some((_, emoji)) = emojis
            .iter()
            .find(|(sel, v)| !v.is_empty() && !sel.filter.is_empty() && sel.matches(n))
        {
            n.data["name"] = Value::from(format!("{emoji} {}", n.name()));
        }
    }
    let sort_by_name = match sorting(p) {
        Sort::Disabled => false,
        Sort::Name => true,
        Sort::Script => match sce_script::sort(s, nodes, p.deadline, p.target.mihomo()) {
            Ok(()) => false,
            Err(sce_script::Error::Script) => {
                crate::log("SORT_SCRIPT_FAILED action=sort-by-name");
                true
            }
            Err(error) => return Err(error),
        },
    };
    if sort_by_name {
        nodes.sort_by(|a, b| a.name().cmp(b.name()));
    }
    if append && !p.target.simple() {
        for n in nodes {
            let protocol = n.protocol();
            let ty = match protocol {
                "vmess" => "VMess",
                "ss" => "SS",
                "ssr" => "SSR",
                "https" => "HTTPS",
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
    Ok(())
}
