use crate::convert::Plan;
use sce_core::{
    Node, Provider,
    group::{Group, Selector},
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

fn clash_selection<'a>(group: &Group<'a>, providers: &'a [Provider]) -> (Vec<&'a str>, String) {
    let mut filter = String::new();
    let mut requested = Vec::new();
    let mut selected = Vec::new();
    for &rule in &group.selectors {
        if let Some(names) = rule.strip_prefix("!!PROVIDER=") {
            requested.extend(names.split_terminator(','));
        }
    }
    for &rule in &group.selectors {
        if providers.is_empty() {
            break;
        }
        if rule.starts_with('[')
            || rule.starts_with("!!PROVIDER=")
            || matches!(rule, "" | "DIRECT" | "REJECT")
        {
            continue;
        }
        // An explicit source selector wins only before the first ordinary
        // regex. Mihomo uses backticks between independent filter patterns.
        let special = rule.starts_with("!!") || rule.starts_with("script:");
        if !filter.is_empty() {
            if !special {
                filter.push('`');
                filter.push_str(rule);
            }
            continue;
        }
        if rule.starts_with("!!GROUPID=") || rule.starts_with("!!GROUP=") {
            let sel = Selector::new(rule);
            if (sel.kind == "GROUPID" && !sel.valid_range()) || sel.value.is_empty() {
                filter.push_str(rule);
                break;
            }
            selected.extend(
                providers
                    .iter()
                    .filter(|pr| {
                        let eligible = if sel.kind == "GROUPID" {
                            pr.group >= 0
                        } else {
                            !pr.source.tag.is_empty()
                        };
                        eligible && sel.source(pr.group, &pr.source.tag)
                    })
                    .map(|pr| pr.name.as_str()),
            );
            if !selected.is_empty() {
                filter.push_str(sel.filter);
                break;
            }
            if sel.kind == "GROUPID" {
                continue;
            }
        }
        filter.push_str(rule);
        if special {
            break;
        }
    }
    if !requested.is_empty() {
        selected = requested;
    } else if selected.is_empty() && !filter.is_empty() {
        selected.extend(
            providers
                .iter()
                .filter(|pr| pr.group >= 0)
                .map(|pr| pr.name.as_str()),
        );
    }
    (selected, filter)
}

fn generate_one(
    p: &Plan,
    line: &str,
    group: &Group<'_>,
    nodes: &[Node],
    providers: &[Provider],
    aliases: Option<&super::stash::Aliases>,
) -> Result<Value, String> {
    let stash = aliases.is_some();
    let kind = if group.kind == "smart" {
        "url-test"
    } else {
        group.kind
    };
    let mut fields = serde_json::Map::with_capacity(if kind == "select" { 5 } else { 8 });
    fields.insert("name".into(), Value::from(group.name));
    fields.insert("type".into(), Value::from(kind));
    let mut v = Value::Object(fields);
    let doc = p
        .ext
        .as_ref()
        .filter(|e| !p.q.yes("list") && !e.custom_proxy_groups.is_empty())
        .map_or(&p.settings.document, |e| &e.document);
    let option = |k: &str| doc.group_options.get(line)?.get(k).map(String::as_str);
    let interval = group.times.first().copied().unwrap_or(0);
    let tolerance = group.times.get(2).copied().unwrap_or(0);
    if kind == "load-balance" {
        let strategy = option("strategy").unwrap_or("consistent-hashing");
        v["strategy"] = if stash && strategy != "round-robin" {
            json!("consistent-hashing")
        } else {
            json!(strategy)
        };
    }
    let mut members = group.members(nodes);
    let (selected, filter) = if let Some(aliases) = aliases {
        if matches!(group.kind, "ssid" | "smart") {
            return Err("Invalid request: the selected Stash target cannot represent a Smart or SSID custom proxy group without changing its semantics.\n无效请求：Stash 目标无法在不改变语义的前提下表示 Smart 或 SSID 自定义策略组。".into());
        }
        if option("disable-udp") == Some("true")
            || kind == "load-balance" && option("persistent") == Some("true")
            || matches!(kind, "url-test" | "fallback")
                && option("evaluate-before-use") == Some("true")
        {
            return Err("Invalid request: the selected Stash target cannot represent one or more enabled custom proxy-group options.\n无效请求：Stash 目标无法表示一个或多个已启用的自定义策略组选项。".into());
        }
        if group.kind == "relay"
            && let Some(timeout) = option("timeout")
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| *n > 0)
        {
            v["benchmark-timeout"] = json!(timeout);
        }
        let selected = super::stash::selection(group, providers, aliases)?;
        if !members.is_empty() {
            v["proxies"] = super::strings(std::mem::take(&mut members));
        } else if selected.0.is_empty() {
            v["proxies"] = json!(["DIRECT"]);
        }
        selected
    } else {
        if matches!(kind, "url-test" | "load-balance")
            && let Some(lazy) = option("lazy")
        {
            v["lazy"] = json!(lazy == "true");
        }
        if let Some(url) = option("url").or(group.url) {
            v["url"] = json!(url);
        }
        if interval > 0 {
            v["interval"] = json!(interval);
        }
        if tolerance > 0 {
            v["tolerance"] = json!(tolerance);
        }
        if let Some(disable) = option("disable-udp") {
            v["disable-udp"] = json!(disable == "true");
        }
        clash_selection(group, providers)
    };
    if !selected.is_empty() {
        v["use"] = json!(selected);
        if !filter.is_empty() {
            v["filter"] = Value::String(filter);
        }
    }
    if stash {
        if interval != 0 {
            v["interval"] = json!(interval);
        }
        if kind == "url-test"
            && let Some(lazy) = option("lazy")
        {
            v["lazy"] = json!(lazy == "true");
        }
    } else if !members.is_empty() {
        v["proxies"] = super::strings(members);
    } else if !selected.is_empty() {
        v["empty-fallback"] = json!("REJECT");
    }
    Ok(v)
}

// Propagate empty groups through the reverse references without recursion
// or reevaluating selectors. Relay hops must never be silently removed.
fn prune(groups: &mut [Value]) {
    if groups
        .iter()
        .all(|g| g.get("use").is_some() || g.get("proxies").is_some())
    {
        return;
    }
    let indexes: HashMap<_, _> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| (g["name"].as_str().unwrap_or_default().to_owned(), i))
        .collect();
    let mut parents = vec![Vec::new(); groups.len()];
    let mut counts = vec![0; groups.len()];
    let mut empty = Vec::new();
    for (i, g) in groups.iter().enumerate() {
        let members = g["proxies"].as_array().map_or(&[][..], Vec::as_slice);
        counts[i] = members.len() + usize::from(g.get("use").is_some());
        if counts[i] == 0 {
            empty.push(i);
        } else if g["type"] != "relay" {
            for member in members {
                if let Some(child) = member.as_str().and_then(|s| indexes.get(s)) {
                    parents[*child].push(i);
                }
            }
        }
    }
    while let Some(child) = empty.pop() {
        for &i in &parents[child] {
            counts[i] -= 1;
            if counts[i] == 0 {
                empty.push(i);
            }
        }
    }
    for (i, g) in groups.iter_mut().enumerate() {
        if counts[i] == 0 {
            g["proxies"] = json!(["REJECT"]);
        } else if g["type"] != "relay"
            && let Some(members) = g.get_mut("proxies").and_then(Value::as_array_mut)
        {
            members.retain(|m| {
                m.as_str()
                    .and_then(|s| indexes.get(s))
                    .is_none_or(|child| counts[*child] != 0)
            });
            if members.is_empty() {
                g.as_object_mut().unwrap().shift_remove("proxies");
                g["empty-fallback"] = json!("REJECT");
            }
        }
    }
}

// Resolve just the five inherited fields. Local values (including null)
// precede all merge sources, and earlier sources in a sequence win.
fn health_fields(base: &Value) -> Option<Value> {
    let mut stack = vec![(base, 0)];
    let mut fields = json!({});
    let mut visits = 0;
    while let Some((node, depth)) = stack.pop() {
        visits += 1;
        if depth >= 32 || visits > 256 || !node.is_object() {
            return None;
        }
        for key in ["name", "type", "expected-status", "timeout", "lazy"] {
            if fields.get(key).is_none()
                && let Some(value) = node.get(key)
            {
                if value.is_object() || value.is_array() {
                    fields[key] = Value::Null;
                } else {
                    fields[key] = value.clone();
                }
            }
        }
        match node.get("<<") {
            Some(Value::Array(sources)) if sources.len() <= 256 => {
                stack.extend(sources.iter().rev().map(|v| (v, depth + 1)));
            }
            Some(source) => stack.push((source, depth + 1)),
            None => {}
        }
    }
    Some(fields)
}

// Mihomo accepts Go's base-zero integers, including legacy leading-zero
// octal. Quoted timeouts require digit separators in valid positions.
fn integer(text: &str) -> Option<Value> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (base, digits, explicit) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &digits[2..], true),
        [b'0', b'o' | b'O', ..] => (8, &digits[2..], true),
        [b'0', b'b' | b'B', ..] => (2, &digits[2..], true),
        [b'0', _, ..] => (8, digits, false),
        _ => (10, digits, false),
    };
    if digits.starts_with(['+', '-'])
        || (!explicit && digits.starts_with('_'))
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return None;
    }
    let n = u64::from_str_radix(&digits.replace('_', ""), base).ok()?;
    if text.starts_with('-') {
        Some(Value::from(i64::try_from(-i128::from(n)).ok()?))
    } else if text.starts_with('+') {
        Some(Value::from(i64::try_from(n).ok()?))
    } else {
        Some(Value::from(n))
    }
}

pub(super) fn health_number(text: &str) -> Option<Value> {
    if !matches!(
        text.as_bytes().first(),
        Some(b'0'..=b'9' | b'+' | b'-' | b'.')
    ) {
        return None;
    }
    let text = text.replace('_', "");
    integer(&text).or_else(|| text.parse::<f64>().ok().map(Value::from))
}

fn valid_status(text: &str) -> bool {
    let text = text.trim();
    if text == "*" {
        return true;
    }
    let endpoint = |s: &str| {
        let s = s.trim_matches(['[', ' ', ']']);
        s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
    };
    text.split([',', '/']).enumerate().all(|(i, term)| {
        let term = term.trim();
        i < 28
            && (term.is_empty()
                || match term.split_once('-') {
                    Some((start, end)) => endpoint(start) && endpoint(end),
                    None => endpoint(term),
                })
    })
}

fn expected_status(text: &str) -> Value {
    let trimmed = text.trim();
    if let Ok(code) = trimmed.parse::<u64>() {
        return code.into();
    }
    if text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return text.into();
    }
    // Keep a whitespace-only term distinct from a genuinely empty term,
    // while removing line separators ignored by the client's range parser.
    let mut normalized = String::new();
    for item in trimmed.split_inclusive([',', '/']) {
        let term = item.strip_suffix([',', '/']).unwrap_or(item);
        normalized.push_str(if !term.is_empty() && term.trim().is_empty() {
            " "
        } else {
            term.trim()
        });
        normalized.push_str(&item[term.len()..]);
    }
    Value::String(normalized)
}

fn inherit_health(group: &mut Value, base: &Value) {
    if base["type"] != group["type"] {
        return;
    }
    let status = &base["expected-status"];
    if status.is_u64() {
        group["expected-status"] = status.clone();
    } else if let Some(text) = status.as_str()
        && valid_status(text)
    {
        group["expected-status"] = expected_status(text);
    }
    let timeout = &base["timeout"];
    if let Some(n) = timeout
        .as_f64()
        .map(f64::trunc)
        .or_else(|| integer(timeout.as_str()?)?.as_f64())
        && (0.0..=f64::from(i32::MAX)).contains(&n)
    {
        group["timeout"] = json!(n as i32);
    }
    let lazy = &base["lazy"];
    if group.get("lazy").is_none()
        && let Some(flag) = lazy
            .as_bool()
            .or_else(|| lazy.as_i64().map(|n| n != 0))
            .or_else(|| lazy.as_u64().map(|n| n != 0))
    {
        group["lazy"] = json!(flag);
    }
}

pub(super) fn generate(
    p: &Plan,
    nodes: &[Node],
    providers: &[Provider],
    base: Value,
    aliases: Option<&super::stash::Aliases>,
) -> Result<Value, String> {
    let stash = aliases.is_some();
    let mut groups = Vec::with_capacity(p.groups().len());
    let mut seen = HashSet::with_capacity(p.groups().len());
    let mut defaults = HashMap::new();
    if !stash && let Some(items) = base.as_array() {
        for item in items.iter().filter_map(health_fields) {
            let name = match &item["name"] {
                Value::String(name) => name.clone(),
                value @ (Value::Number(_) | Value::Bool(_)) => value.to_string(),
                _ => continue,
            };
            defaults
                .entry(name)
                .and_modify(|v| *v = None)
                .or_insert(Some(item));
        }
    }
    for line in p.groups() {
        let Some(group) = Group::parse(line) else {
            continue;
        };
        if (!stash && group.kind == "ssid") || !seen.insert(group.name) {
            continue;
        }
        let mut entry = generate_one(p, line, &group, nodes, providers, aliases)?;
        if let Some(Some(default)) = defaults.get(group.name) {
            inherit_health(&mut entry, default);
        }
        groups.push(entry);
    }
    if stash {
        return super::stash::attach(groups, base, nodes, providers, p.groups());
    }
    if groups.is_empty() {
        return Ok(Value::Null);
    }
    prune(&mut groups);
    Ok(Value::Array(groups))
}
