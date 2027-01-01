mod proxy;
pub(super) use proxy::proxies;

use crate::convert::Plan;
use sce_core::{
    Node, Provider, Source,
    group::{Group, Selector, pattern},
};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

const BUILTINS: [&str; 4] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"];
const OLD_PROVIDER: &str = "SubConverter_Provider_";

pub(crate) fn stash_provider_names(sources: &[Source]) -> Vec<String> {
    provider_names(
        sources.iter().filter(|s| s.native_remote()),
        "SCE_Provider_",
    )
}

fn provider_names<'a>(sources: impl Iterator<Item = &'a Source>, prefix: &str) -> Vec<String> {
    let mut used = HashSet::new();
    let mut unique = |base: String| {
        let mut name = base.clone();
        let mut n = 0;
        while !used.insert(name.to_ascii_lowercase()) {
            n += 1;
            let suffix = format!("_{n}");
            name = format!(
                "{}{suffix}",
                &base[..base.floor_char_boundary(64 - suffix.len())]
            );
        }
        name
    };
    // Reserve explicit names before numbering unnamed sources in URL order.
    let names: Vec<_> = sources
        .map(|s| {
            s.explicit_provider_name()
                .map(|name| unique(name.replace([',', '='], "_")))
        })
        .collect();
    let mut generated = 0;
    names
        .into_iter()
        .map(|name| {
            name.unwrap_or_else(|| {
                generated += 1;
                unique(format!("{prefix}{generated}"))
            })
        })
        .collect()
}

// The client can apply just one name filter to all providers in a group.
// A node-level predicate, or a second filter, requires local expansion.
struct RemoteSelection<'a> {
    names: Vec<&'a str>,
    selector: Option<Selector<'a>>,
}

impl<'a> RemoteSelection<'a> {
    fn parse(group: &Group<'a>) -> Option<Self> {
        let mut names = Vec::new();
        let mut selector = None;
        for &rule in &group.selectors {
            if rule.starts_with("[]")
                || matches!(rule, "DIRECT" | "REJECT")
                || rule.split_once("://").is_some_and(|(scheme, _)| {
                    scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
                })
            {
                continue;
            }
            if let Some(list) = rule.strip_prefix("!!PROVIDER=") {
                names.extend(list.split(','));
                continue;
            }
            if selector.is_some() || rule.starts_with("script:") {
                return None;
            }
            let sel = Selector::new(rule);
            match sel.kind {
                "" if !rule.starts_with("!!") => {}
                "GROUPID" if sel.valid_range() => {}
                "GROUP" if !sel.value.is_empty() && pattern(sel.value).is_some() => {}
                _ => return None,
            }
            if sel
                .filter
                .bytes()
                .any(|b| b == b',' || b.is_ascii_control())
                || pattern(sel.filter).is_none()
            {
                return None;
            }
            selector = Some(sel);
        }
        if matches!(group.kind, "smart" | "ssid")
            || group.kind == "relay" && (selector.is_some() || !names.is_empty())
            || !names.is_empty() && selector.is_some()
        {
            return None;
        }
        Some(Self { names, selector })
    }

    fn selected<'b>(
        &self,
        providers: impl Iterator<Item = (i32, &'b Source, &'b str)> + Clone,
    ) -> impl Iterator<Item = &'b str> {
        // Only legacy selectors need the old allocation, including collision suffixes.
        let legacy = self
            .names
            .iter()
            .any(|n| n.starts_with(OLD_PROVIDER))
            .then(|| provider_names(providers.clone().map(|(_, s, _)| s), OLD_PROVIDER));
        providers
            .enumerate()
            .filter_map(move |(i, (id, source, name))| {
                let matched = if let Some(sel) = &self.selector {
                    (sel.kind != "GROUP" || !source.tag.is_empty()) && sel.source(id, &source.tag)
                } else {
                    self.names.iter().any(|&n| {
                        n == name
                            || n == source.provider
                            || legacy.as_ref().is_some_and(|old| n == old[i])
                    })
                };
                matched.then_some(name)
            })
    }
}

pub(super) fn supports_remote(p: &Plan, sources: &[Source]) -> bool {
    if sources
        .iter()
        .any(|s| s.direct.is_some() || s.interval == Some(0) || s.link.starts_with("!!import:"))
    {
        return false;
    }
    let names = stash_provider_names(sources);
    let mut selected = false;
    let mut custom = false;
    for group in p.groups().iter().filter_map(|s| Group::parse(s)) {
        custom = true;
        let Some(selection) = RemoteSelection::parse(&group) else {
            return false;
        };
        let providers = sources
            .iter()
            .enumerate()
            .filter(|(_, s)| s.native_remote())
            .zip(&names)
            .map(|((id, source), name)| (id as i32, source, name.as_str()));
        selected |= selection.selected(providers).next().is_some();
    }
    selected || !custom && !names.is_empty()
}

// Validate the source rule before inserting the policy. In the final YAML,
// the policy precedes both options, regardless of the source option order.
pub(crate) fn stash_rule(line: &str, group: &str, no_resolve: bool) -> Result<String, String> {
    const INVALID: &str = "Invalid request: a Stash ruleset contains an unsupported or invalid rule.\n无效请求：Stash 规则集包含不受支持或无效的规则。";
    let safe = |s: &str| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control());
    if !safe(group) || group.trim() != group || group.contains(',') {
        return Err("Invalid request: a Stash ruleset policy name contains an unsafe value.\n无效请求：Stash 规则集的策略名称包含不安全值。".into());
    }
    let mut fields = line.split(',').map(str::trim);
    let kind = fields.next().unwrap_or_default().to_ascii_uppercase();
    let ip = match kind.as_str() {
        "FINAL" | "MATCH" if fields.next().is_none() => return Ok(format!("MATCH,{group}")),
        "IP-CIDR" | "IP-CIDR6" | "IP-ASN" | "GEOIP" => true,
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "DOMAIN-REGEX"
        | "GEOSITE" | "PROCESS-NAME" | "PROCESS-PATH" | "USER-AGENT" | "URL-REGEX" | "NETWORK"
        | "PROTOCOL" | "DST-PORT" => false,
        _ => return Err(INVALID.into()),
    };
    let value = fields.next().filter(|s| safe(s)).ok_or(INVALID)?;
    let mut resolve = false;
    let mut track = false;
    for option in fields {
        match option.to_ascii_lowercase().as_str() {
            "no-resolve" if ip && !resolve => resolve = true,
            "no-track" if !track => track = true,
            _ => return Err(INVALID.into()),
        }
    }
    let mut output = format!("{kind},{value},{group}");
    if ip && (resolve || no_resolve) {
        output.push_str(",no-resolve");
    }
    if track {
        output.push_str(",no-track");
    }
    Ok(output)
}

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

pub(super) fn invalid_entry(key: &str) -> String {
    format!(
        "Invalid request: the selected Stash base has an invalid '{key}' entry.\n无效请求：所选 Stash 基础模板中的 '{key}' 条目无效。"
    )
}

pub(super) fn validate_rule_providers(root: &Map<String, Value>) -> Result<(), String> {
    let Some(value) = root.get("rule-providers").filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let entries = value.as_object().ok_or("Invalid request: the selected Stash base has an invalid rule-providers field.\n无效请求：所选 Stash 基础模板的 rule-providers 字段无效。")?;
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    for (key, item) in entries {
        if !item.is_object() {
            return Err("Invalid request: the selected Stash base contains an invalid rule-provider.\n无效请求：所选 Stash 基础模板包含无效的 rule-provider。".into());
        }
        if !names.insert(key.to_ascii_lowercase()) {
            return Err("Invalid request: the selected Stash base contains duplicate rule-provider names.\n无效请求：所选 Stash 基础模板包含重复的 rule-provider 名称。".into());
        }
        if !item["path"].is_null()
            && !item["path"]
                .as_str()
                .is_some_and(|path| paths.insert(path.to_ascii_lowercase()))
        {
            return Err("Invalid request: the selected Stash base contains conflicting rule-provider paths.\n无效请求：所选 Stash 基础模板包含冲突的 rule-provider 路径。".into());
        }
    }
    Ok(())
}

pub(super) fn parse_base(base: &str) -> Result<Map<String, Value>, String> {
    let value = super::base::parse(base, true).map_err(|_| "Invalid request: the selected Stash base template is not valid YAML.\n无效请求：所选 Stash 基础模板不是有效的 YAML。")?;
    let Value::Object(root) = value else {
        return Err("Invalid request: the selected Stash base template must be a YAML mapping.\n无效请求：所选 Stash 基础模板必须是 YAML 映射。".into());
    };
    for key in ["proxies", "proxy-providers", "proxy-groups", "rules"] {
        let Some(item) = root.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let expected = if key == "proxy-providers" {
            if item.is_object() {
                continue;
            }
            "mapping"
        } else {
            if item.is_array() {
                continue;
            }
            "sequence"
        };
        return Err(format!(
            "Invalid request: Stash base field '{key}' must be a YAML {expected}.\n无效请求：Stash 基础模板字段 '{key}' 的类型无效。"
        ));
    }
    if !sequence(root.get("rules"))?.iter().all(Value::is_string) {
        return Err(invalid_entry("rules"));
    }
    if let Some(sub) = root.get("sub-rules").filter(|v| !v.is_null())
        && !sub.as_object().is_some_and(|entries| {
            entries.values().all(|items| {
                items
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_string))
            })
        })
    {
        return Err(invalid_entry("sub-rules"));
    }
    Ok(root)
}

pub(super) fn reserved(root: &Map<String, Value>, p: &Plan) -> Result<HashSet<String>, String> {
    let mut used: HashSet<_> = BUILTINS.into_iter().map(str::to_owned).collect();
    for proxy in sequence(root.get("proxies"))? {
        let name = proxy["name"]
            .as_str()
            .ok_or_else(|| invalid_entry("proxies"))?;
        if name.is_empty() || !used.insert(name.to_owned()) {
            return Err(invalid_entry("proxies.name"));
        }
    }
    let mut base_groups = HashSet::new();
    for group in sequence(root.get("proxy-groups"))? {
        let name = group["name"]
            .as_str()
            .ok_or_else(|| invalid_entry("proxy-groups"))?;
        if group.get("type").is_none() {
            return Err("Invalid request: the Stash configuration could not be generated from the selected inputs.\n无效请求：无法根据所选输入生成 Stash 配置。".into());
        }
        if !group["type"].is_string()
            || ["proxies", "use"].iter().any(|key| {
                !sequence(group.get(key)).is_ok_and(|items| items.iter().all(Value::is_string))
            })
        {
            return Err(invalid_entry("proxy-groups"));
        }
        if name.is_empty() || used.contains(name) || !base_groups.insert(name) {
            return Err(invalid_entry("proxy-groups.name"));
        }
    }
    for group in p.groups().iter().filter_map(|s| Group::parse(s)) {
        if group.name.is_empty() || !used.insert(group.name.to_owned()) {
            return Err(invalid_entry("custom proxy-group name"));
        }
    }
    used.extend(base_groups.into_iter().map(str::to_owned));
    Ok(used)
}

pub(super) fn selection<'a>(
    group: &Group<'_>,
    providers: &'a [Provider],
) -> Result<(Vec<&'a str>, String), String> {
    if providers.is_empty() {
        return Ok((Vec::new(), String::new()));
    }
    let selection = RemoteSelection::parse(group).ok_or("Invalid request: a Stash proxy group contains multiple remote selectors with different filters.\n无效请求：Stash 策略组包含筛选条件不同的多个远程选择器。")?;
    let providers = providers
        .iter()
        .map(|pr| (pr.group, &pr.source, pr.name.as_str()));
    let selected = selection.selected(providers).collect();
    Ok((
        selected,
        selection
            .selector
            .map_or_else(String::new, |sel| sel.filter.to_owned()),
    ))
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
    definitions: &[String],
) -> Result<Value, String> {
    if groups.is_empty() {
        if let Value::Array(items) = base {
            groups = items;
        }
        if nodes.is_empty() && providers.is_empty() {
            return Ok(Value::Array(groups));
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
            return Err("Invalid request: the built-in Stash 'Proxy' group must be a select group before generated nodes or providers can be attached.\n无效请求：内置 Stash 'Proxy' 策略组必须是 select 类型，才能附加生成的节点或 provider。".into());
        }
        extend(entry, "proxies", nodes.iter().map(Node::name));
        extend(entry, "use", providers.iter().map(|pr| pr.name.as_str()));
    } else if !groups.iter().any(|g| g["name"] == "Proxy") {
        // A regex may match a node named Proxy. Only an explicit policy
        // reference creates this cycle; name collisions are validated later.
        if definitions
            .iter()
            .filter_map(|s| Group::parse(s))
            .any(|g| g.selectors.contains(&"[]Proxy"))
        {
            return Err("Invalid request: adding the required Stash 'Proxy' entry group would create a proxy-group cycle.\n无效请求：补充必需的 Stash 'Proxy' 入口策略组会形成循环引用。".into());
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
pub(super) fn validate(root: &Map<String, Value>, providers: &[Provider]) -> Result<(), String> {
    let mut referenced = HashSet::new();
    validate_graph(root, &mut referenced).map_err(|_| super::STASH_REFERENCE_ERROR)?;
    if providers
        .iter()
        .any(|pr| !referenced.contains(pr.name.as_str()))
    {
        return Err("Invalid request: every Stash proxy-provider must be selected by a compatible proxy group.\n无效请求：每个 Stash proxy-provider 都必须被兼容的策略组选中。".into());
    }
    Ok(())
}

fn validate_graph<'a>(
    root: &'a Map<String, Value>,
    referenced: &mut HashSet<&'a str>,
) -> Result<(), String> {
    for field in [
        root.get("rule-providers"),
        root.get("script"),
        root.get("script").and_then(|s| s.get("shortcuts")),
    ]
    .into_iter()
    .flatten()
    {
        if !field.is_null() && !field.is_object() {
            return Err("invalid Stash mapping".into());
        }
    }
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
            let provider = provider
                .as_str()
                .filter(|s| root["proxy-providers"].get(*s).is_some())
                .ok_or("unknown Stash provider")?;
            referenced.insert(provider);
        }
        if !group["ssid-policy"].is_null() && !group["ssid-policy"].is_object() {
            return Err("invalid Stash ssid-policy".into());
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
            if (kind.eq_ignore_ascii_case("SCRIPT") || kind.eq_ignore_ascii_case("RULE-SET"))
                && fields.clone().nth(1).is_none()
            {
                return Err("missing Stash rule reference".into());
            }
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
