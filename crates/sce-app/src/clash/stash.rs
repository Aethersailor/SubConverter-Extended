use sce_core::{
    Node, Provider,
    group::{Group, Selector},
};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

const BUILTINS: [&str; 4] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"];

fn sequence(item: Option<&Value>) -> Result<&[Value], String> {
    match item {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        _ => Err("invalid Stash sequence".into()),
    }
}

fn name(item: &Value) -> Result<&str, String> {
    item["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "invalid Stash name".into())
}

pub(super) fn reserved(
    root: &Map<String, Value>,
    groups: &[String],
) -> Result<HashSet<String>, String> {
    let mut used: HashSet<_> = BUILTINS.into_iter().map(str::to_owned).collect();
    for proxy in sequence(root.get("proxies"))? {
        if !used.insert(name(proxy)?.to_owned()) {
            return Err("duplicate Stash node".into());
        }
    }
    let mut custom = HashSet::new();
    for group in groups.iter().filter_map(|s| Group::parse(s)) {
        if !custom.insert(group.name) || used.contains(group.name) {
            return Err("conflicting Stash group".into());
        }
    }
    for group in sequence(root.get("proxy-groups"))? {
        if !used.insert(name(group)?.to_owned()) || !group["type"].is_string() {
            return Err("invalid Stash group".into());
        }
        for key in ["proxies", "use"] {
            if !sequence(group.get(key))?.iter().all(Value::is_string) {
                return Err("invalid Stash group members".into());
            }
        }
    }
    if !sequence(root.get("rules"))?.iter().all(Value::is_string) {
        return Err("invalid Stash rule".into());
    }
    used.extend(custom.into_iter().map(str::to_owned));
    Ok(used)
}

pub(super) fn selection<'a>(
    group: &Group<'_>,
    providers: &'a [Provider],
) -> Result<(Vec<&'a str>, String), String> {
    let mut selected = Vec::new();
    let mut filter = None;
    if providers.is_empty() {
        return Ok((selected, String::new()));
    }
    let explicit = group
        .selectors
        .iter()
        .find_map(|s| s.strip_prefix("!!PROVIDER="));
    let mut seen = HashSet::new();
    for &rule in &group.selectors {
        if rule.starts_with("[]")
            || rule.starts_with("script:")
            || matches!(rule, "DIRECT" | "REJECT")
            || rule.to_ascii_lowercase().starts_with("http://")
            || rule.to_ascii_lowercase().starts_with("https://")
        {
            continue;
        }
        let selector = Selector::new(rule);
        if explicit.is_some() && selector.kind != "PROVIDER" {
            continue;
        }
        if !matches!(selector.kind, "" | "GROUPID" | "GROUP" | "PROVIDER") {
            continue;
        }
        if filter
            .replace(selector.filter)
            .is_some_and(|s| s != selector.filter)
        {
            return Err("incompatible Stash provider filters".into());
        }
        for pr in providers {
            let matches = match explicit {
                Some(names) => names
                    .split(',')
                    .any(|s| s == pr.name || s == pr.source.provider),
                None => {
                    (selector.kind != "GROUP" || !pr.source.tag.is_empty())
                        && selector.source(pr.group, &pr.source.tag)
                }
            };
            if matches && seen.insert(&pr.name) {
                selected.push(pr.name.as_str());
            }
        }
    }
    if !selected.is_empty() && group.kind == "relay" {
        return Err("dynamic Stash relay".into());
    }
    Ok((selected, filter.unwrap_or_default().to_owned()))
}

fn extend<'a>(entry: &mut Value, key: &str, names: impl Iterator<Item = &'a str>) {
    let mut members = match entry.get_mut(key).map(Value::take) {
        Some(Value::Array(items)) => items,
        _ => Vec::new(),
    };
    let mut seen: HashSet<_> = members
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    members.extend(
        names
            .filter(|s| seen.insert((*s).to_owned()))
            .map(Value::from),
    );
    if !members.is_empty() || entry.get(key).is_some() {
        entry[key] = Value::Array(members);
    }
}

pub(super) fn attach(
    mut groups: Vec<Value>,
    base: Value,
    nodes: &[Node],
    providers: &[Provider],
) -> Result<Value, String> {
    if groups.is_empty() {
        if let Value::Array(items) = base {
            groups = items;
        }
        let idx = groups
            .iter()
            .position(|g| g["name"] == "Proxy")
            .unwrap_or_else(|| {
                groups.push(json!({"name":"Proxy","type":"select","proxies":["DIRECT"]}));
                groups.len() - 1
            });
        let entry = &mut groups[idx];
        if entry["type"] != "select" {
            return Err("invalid Stash entry group".into());
        }
        extend(entry, "proxies", nodes.iter().map(Node::name));
        extend(entry, "use", providers.iter().map(|pr| pr.name.as_str()));
    } else if !groups.iter().any(|g| g["name"] == "Proxy") {
        if groups.iter().any(|g| {
            g["proxies"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "Proxy"))
        }) {
            return Err("cyclic Stash entry group".into());
        }
        let entry = groups
            .iter()
            .find(|g| g.get("use").is_some())
            .unwrap_or(&groups[0]);
        groups.push(json!({"name":"Proxy","type":"select","proxies":[entry["name"]]}));
    }
    Ok(Value::Array(groups))
}

// Check references after all rewrites, including user-supplied template
// members and nested rule expressions. Never recurse on the group graph.
pub(super) fn validate(root: &Map<String, Value>) -> Result<(), String> {
    let mut policies = HashSet::from(BUILTINS);
    for proxy in sequence(root.get("proxies"))? {
        policies.insert(name(proxy)?);
    }
    let groups = sequence(root.get("proxy-groups"))?;
    let mut indexes = HashMap::new();
    for (idx, group) in groups.iter().enumerate() {
        let key = name(group)?;
        if !policies.insert(key) {
            return Err("duplicate Stash policy".into());
        }
        indexes.insert(key, idx);
    }
    let mut edges = vec![Vec::new(); groups.len()];
    let mut incoming = vec![0; groups.len()];
    for (i, group) in groups.iter().enumerate() {
        for provider in sequence(group.get("use"))? {
            if !provider
                .as_str()
                .is_some_and(|s| root["proxy-providers"].get(s).is_some())
            {
                return Err("unknown Stash provider".into());
            }
        }
        let ssid = group["ssid-policy"]
            .as_object()
            .into_iter()
            .flat_map(Map::values);
        for member in sequence(group.get("proxies"))?.iter().chain(ssid) {
            let key = member
                .as_str()
                .filter(|s| policies.contains(s))
                .ok_or("unknown Stash policy")?;
            if let Some(&child) = indexes.get(key) {
                edges[i].push(child);
                incoming[child] += 1;
            }
        }
    }
    let mut pending: Vec<_> = incoming
        .iter()
        .enumerate()
        .filter_map(|(i, n)| (*n == 0).then_some(i))
        .collect();
    while let Some(i) = pending.pop() {
        for &child in &edges[i] {
            incoming[child] -= 1;
            if incoming[child] == 0 {
                pending.push(child);
            }
        }
    }
    if incoming.iter().any(|&n| n != 0) {
        return Err("Stash group cycle".into());
    }
    let sub = root.get("sub-rules").filter(|v| !v.is_null());
    if sub.is_some_and(|s| !s.is_object()) {
        return Err("invalid Stash sub-rules".into());
    }
    for items in root.get("rules").into_iter().chain(
        sub.and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::values),
    ) {
        for rule in sequence(Some(items))? {
            let text = rule.as_str().ok_or("invalid Stash rule")?;
            for part in text.split('(') {
                let Some((kind, rest)) = part.split_once(',') else {
                    continue;
                };
                let key = rest.split([',', ')']).next().unwrap_or_default().trim();
                let found = match kind.trim().to_ascii_uppercase().as_str() {
                    "RULE-SET" => root.get("rule-providers").and_then(|map| map.get(key)),
                    "SCRIPT" => root
                        .get("script")
                        .and_then(|s| s.get("shortcuts"))
                        .and_then(|s| s.get(key)),
                    _ => continue,
                };
                if key.is_empty() || found.is_none() {
                    return Err("unknown Stash rule reference".into());
                }
            }
            let mut fields = text.split(',').map(str::trim);
            let kind = fields.next().unwrap_or_default();
            let policy = fields
                .rev()
                .find(|s| {
                    !s.eq_ignore_ascii_case("no-resolve") && !s.eq_ignore_ascii_case("no-track")
                })
                .ok_or("missing Stash policy")?;
            if !policies.contains(policy)
                && !(kind.eq_ignore_ascii_case("SUB-RULE")
                    && sub.is_some_and(|s| s.get(policy).is_some()))
            {
                return Err("unknown Stash rule policy".into());
            }
        }
    }
    Ok(())
}
