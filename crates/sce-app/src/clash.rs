mod base;
mod emoji;
mod groups;
pub(crate) mod sections;
mod stash;

pub(crate) use stash::{stash_provider_names, stash_rule};

use crate::convert::Plan;
use sce_core::{
    Node, Provider,
    group::{Selector, pattern},
    yaml::{self, Style},
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(crate) const STASH_REFERENCE_ERROR: &str = "Invalid request: the final Stash configuration contains a dangling or cyclic policy reference.\n无效请求：最终 Stash 配置包含悬空或循环的策略引用。";

pub(crate) fn stash_supports_remote(p: &Plan, sources: &[sce_core::Source]) -> bool {
    stash::supports_remote(p, sources)
}

fn strings(items: Vec<String>) -> Value {
    Value::Array(items.into_iter().map(Value::String).collect())
}

fn proxy(node: &mut Node, flags: &[(&str, Option<bool>)]) -> Value {
    // Only typed mappings reach this point. Keep name/server/port first
    // without cloning the remaining fields or their nested options.
    let data = node.data.as_object_mut().expect("typed proxy");
    data.shift_remove("_sce");
    let mut fields = Map::with_capacity(data.len());
    for key in ["name", "server", "port"] {
        if let Some((key, mut field)) = data.shift_remove_entry(key) {
            if key == "port"
                && let Some(n) = field.as_str().and_then(|text| text.parse::<u16>().ok())
            {
                field = Value::from(n);
            }
            fields.insert(key, field);
        }
    }
    fields.append(data);
    let mut proxy = Value::Object(fields);
    for &(key, flag) in flags {
        if let Some(x) = flag {
            let protocol = proxy["type"].as_str().unwrap_or_default();
            #[cfg(all(feature = "openwrt", target_env = "musl", target_os = "linux"))]
            let allowed = sce_native::can_override(protocol, key);
            #[cfg(not(all(feature = "openwrt", target_env = "musl", target_os = "linux")))]
            let allowed = sce_native::param_info(protocol, key).is_some_and(|info| !info.hardcoded);
            if allowed {
                proxy[key] = Value::Bool(x);
            }
        }
    }
    proxy
}

pub(crate) fn provider_path(pr: &Provider) -> String {
    let source = &pr.source;
    if let Some(ua) = &source.user_agent {
        let id = format!("{}:{}{}:{}", source.link.len(), source.link, ua.len(), ua);
        format!("./providers/{}_ua_{:x}.yaml", pr.name, md5::compute(id))
    } else {
        format!("./providers/{}.yaml", pr.name)
    }
}

fn name_overrides(p: &Plan, pr: &Provider) -> Vec<Value> {
    let mut items = Vec::new();
    let enabled = p.q.yes("emoji")
        && p.settings
            .document
            .boolean("emojis", "enabled", false)
            .unwrap_or(false);
    if enabled {
        items.push(
            json!({"pattern":r"\A[\x{1F000}-\x{1FFFF}]+(?=[^\x{1F000}-\x{1FFFF}])","target":""}),
        );
        items.push(json!({"pattern":r"\A +(?=[^ ])|(?<=[^ ]) +\z","target":""}));
    }
    let request = p.q.get("rename");
    let lines = if request.is_empty() {
        p.ext
            .as_ref()
            .into_iter()
            .flat_map(|ext| ext.rename.iter().map(String::as_str))
            .collect::<Vec<_>>()
    } else {
        request.split('`').collect()
    };
    for line in lines {
        let (expr, target) = sce_config::split_replacement(line, '@').unwrap_or((line, ""));
        if expr.is_empty() || expr.starts_with("script:") {
            continue;
        }
        let expr = if expr.starts_with("!!") {
            let selector = Selector::new(expr);
            if selector.kind != "GROUP"
                || selector.value.is_empty()
                || selector.filter.is_empty()
                || pr.source.tag.is_empty()
                || !selector.source(pr.group, &pr.source.tag)
            {
                continue;
            }
            selector.filter
        } else {
            expr
        };
        items.push(json!({"pattern":expr,"target":target}));
    }
    if enabled {
        let rules = p
            .ext
            .as_ref()
            .filter(|e| !e.emoji.is_empty())
            .map_or(&p.settings.emoji, |e| &e.emoji);
        if emoji::append(&mut items, pr, rules).is_none() {
            crate::log("PROVIDER_EMOJI_UNSUPPORTED action=skip-addition");
        }
    }
    items
}

fn provider_filter(lines: &[String]) -> Option<String> {
    let valid: Vec<_> = lines
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && pattern(s).is_some())
        .collect();
    match valid.as_slice() {
        [] => None,
        [one] => Some((*one).to_owned()),
        _ => Some(format!("({})", valid.join(")|("))),
    }
}

fn provider(p: &Plan, pr: &Provider, path: String, filters: &[(&str, Option<String>)]) -> Value {
    let source = &pr.source;
    if p.target.name == "stash" {
        let mut value = json!({"url":source.link,"path":path,"interval":pr.interval});
        if !p.headers.is_empty() {
            value["headers"] = json!(p.headers)
        }
        return value;
    }
    let mut val = json!({"type":"http","url":source.link,"interval":pr.interval});
    if pr.direct {
        val["proxy"] = json!("DIRECT")
    }
    val["path"] = Value::String(path);
    for (key, filter) in filters {
        if let Some(filter) = filter {
            val[*key] = Value::String(filter.clone());
        }
    }
    let inherited = p.provider_ua.as_ref().filter(|_| p.target.name == "clash");
    if let Some(ua) = source.user_agent.as_ref().or(inherited) {
        val["header"]["User-Agent"] = json!([ua]);
    }
    for (key, v) in &p.headers {
        val["header"][key] = json!([v]);
    }
    let health = &p.settings.proxy_provider_health_check_url;
    let url = if health.is_empty() {
        "https://www.gstatic.com/generate_204"
    } else {
        health
    };
    val["health-check"] = json!({"enable":true,"url":url,"interval":300});
    for (arg, key) in [("scv", "skip-cert-verify"), ("udp", "udp")] {
        if let Some(b) = p.flag(arg) {
            val["override"][key] = json!(b)
        }
    }
    if let Some(x) = &source.dialer {
        val["override"]["dialer-proxy"] = json!(x)
    }
    let overrides = name_overrides(p, pr);
    if !overrides.is_empty() {
        val["override"]["proxy-name"] = Value::Array(overrides);
    }
    val
}

fn prepare_names(nodes: &mut [Node], mut used: HashSet<String>) {
    let mut suffixes = HashMap::new();
    let mut assign = |node: &mut Node| {
        let mut unique = match node.data["name"].take() {
            Value::String(name) if name.contains('=') => name.replace('=', "-"),
            Value::String(name) => name,
            _ => String::new(),
        };
        if !used.insert(unique.clone()) {
            let name = unique;
            let next = suffixes.entry(name.clone()).or_insert(2);
            loop {
                unique = format!("{name} {next}");
                *next += 1;
                if used.insert(unique.clone()) {
                    break;
                }
            }
        }
        node.data["name"] = Value::String(unique);
    };
    // Reserve user-provided names first, including those from later URLs.
    // Deferring the assignment keeps the original node and group order.
    let mut generated = Vec::new();
    for node in nodes {
        if node.data["_sce"]["generated_name"] == true {
            generated.push(node);
        } else {
            assign(node);
        }
    }
    for node in generated {
        assign(node);
    }
}

fn normalized_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn merge_providers(
    p: &Plan,
    base: &mut Value,
    providers: &[Provider],
    stash: bool,
) -> Result<(), String> {
    if base.is_null() {
        *base = json!({});
    }
    let map = base.as_object_mut().ok_or("invalid provider map")?;
    if !stash {
        for provider in providers {
            map.shift_remove(&provider.name);
        }
    }
    let mut base_paths = HashSet::new();
    let mut names = HashSet::new();
    for (key, item) in map.iter() {
        if stash {
            if !item.is_object() {
                return Err(stash::invalid_entry("proxy-providers"));
            }
            if key.is_empty() || !names.insert(key.to_ascii_lowercase()) {
                return Err(stash::invalid_entry("proxy-providers.name"));
            }
            if !item["path"].is_null() && !item["path"].is_string() {
                return Err(stash::invalid_entry("proxy-providers.path"));
            }
        }
        if let Some(path) = item["path"].as_str().filter(|s| !s.is_empty())
            && !base_paths.insert(normalized_path(path))
            && stash
        {
            return Err(stash::invalid_entry("proxy-providers.path"));
        }
    }
    let mut used = base_paths.clone();
    if !stash {
        used.extend(
            providers
                .iter()
                .map(|pr| normalized_path(&provider_path(pr))),
        );
    }
    let filters = [("filter", &p.include), ("exclude-filter", &p.exclude)]
        .map(|(key, lines)| (key, if stash { None } else { provider_filter(lines) }));
    for pr in providers {
        let mut path = provider_path(pr);
        if stash {
            if !names.insert(pr.name.to_ascii_lowercase()) || !used.insert(normalized_path(&path)) {
                return Err("Invalid request: a generated Stash proxy-provider name or path conflicts with the selected base template.\n无效请求：生成的 Stash proxy-provider 名称或路径与所选基础模板冲突。".into());
            }
        } else if base_paths.contains(&normalized_path(&path)) {
            let stem = path.trim_end_matches(".yaml");
            path = (1..)
                .map(|n| format!("{stem}_{n}.yaml"))
                .find(|candidate| used.insert(normalized_path(candidate)))
                .expect("finite set of provider paths");
        }
        map.insert(pr.name.clone(), provider(p, pr, path, &filters));
    }
    Ok(())
}

// Reorder complete mapping entries only. A nested key or a scalar containing
// the text "proxy-groups:" must never be treated as an insertion point.
fn order_sources(mut root: Map<String, Value>) -> Map<String, Value> {
    let mut sources = Map::new();
    for key in ["proxy-providers", "proxies"] {
        if let Some(value) = root.shift_remove(key) {
            sources.insert(key.into(), value);
        }
    }
    let mut result = Map::new();
    for (key, value) in root {
        if key == "proxy-groups" {
            result.append(&mut sources);
        }
        result.insert(key, value);
    }
    result.append(&mut sources);
    result
}

fn write_rules(
    p: &Plan,
    root: &mut Map<String, Value>,
    rules: &mut crate::rules::RulePlan,
    stash: bool,
) -> Result<bool, String> {
    if stash {
        crate::rule_provider::resolve_stash_names(root, rules);
    }
    let script = p.target.mihomo() && p.rule_gen && p.q.yes("script") && !p.q.yes("expand");
    let managed = p.target.mihomo()
        && p.rule_gen
        && !p.q.yes("expand")
        && (!p.settings.managed_config_prefix.is_empty() || script);
    if managed && let Some(mode) = root.get_mut("mode") {
        *mode = json!(if script { "script" } else { "rule" });
    }
    let external = !rules.prepend.is_empty() || !rules.append.is_empty();
    let mut trailing_line = false;
    if !script && (p.rule_gen || external) {
        let mut original = Vec::new();
        if !p.overwrite
            && let Some(Value::Array(items)) = root.get_mut("rules")
        {
            for item in std::mem::take(items) {
                if let Value::String(text) = item {
                    original.push(text)
                } else if stash {
                    return Err("invalid Stash rule".into());
                }
            }
        }
        let limit = p.settings.max_allowed_rules;
        if stash && limit != 0 && original.len() > limit {
            return Err("Invalid request: the selected Stash base exceeds max_allowed_rules.\n无效请求：所选 Stash 基础模板超过 max_allowed_rules 限制。".into());
        }
        if (stash || external) && limit != 0 && original.len() + rules.len() > limit {
            if stash {
                return Err("Invalid request: the final Stash rule count exceeds max_allowed_rules.\n无效请求：最终 Stash 规则数量超过 max_allowed_rules 限制。".into());
            }
            return Err(format!(
                "Invalid request: the final Clash rule count exceeds max_allowed_rules ({limit}).\n无效请求：最终 Clash 规则数量超过 max_allowed_rules 限制（{limit}）。"
            ));
        }
        if external {
            original = rules.merge(&original);
        } else if original.is_empty() {
            original = std::mem::take(&mut rules.generated);
        } else if stash {
            // Only the template's terminal tail is deferred. A generated
            // MATCH must precede that tail, like every other generated rule.
            let pos = original
                .iter()
                .position(|rule| {
                    let kind = rule.split(',').next().unwrap_or_default().trim();
                    kind.eq_ignore_ascii_case("MATCH") || kind.eq_ignore_ascii_case("FINAL")
                })
                .unwrap_or(original.len());
            original.splice(pos..pos, std::mem::take(&mut rules.generated));
        } else {
            original.extend(std::mem::take(&mut rules.generated));
        }
        if !external && !stash {
            trailing_line = !managed;
            // Expanded Clash output appends the complete sequence at the
            // end of the document, even if the base supplied rules first.
            if !managed {
                root.shift_remove("rules");
            }
        }
        let rules = if trailing_line && original.is_empty() {
            Value::Null
        } else {
            strings(original)
        };
        root.insert("rules".into(), rules);
    }
    if stash && p.rule_gen {
        stash::validate_rule_providers(root)?;
        if root.get("rule-providers").is_none_or(Value::is_null) {
            root.insert("rule-providers".into(), json!({}));
        }
    }
    crate::rule_provider::apply(root, &rules.references, stash)?;
    if script {
        let script = root.entry("script").or_insert(Value::Null);
        if !script.is_object() {
            *script = json!({});
        }
        script["code"] = json!(crate::rule_provider::script(rules));
    }
    Ok(trailing_line)
}

pub fn export(
    p: &Plan,
    base: &str,
    nodes: &mut [Node],
    providers: &mut [Provider],
    rules: &mut crate::rules::RulePlan,
    unsupported: &mut BTreeMap<String, usize>,
) -> Result<String, String> {
    let stash = p.target.name == "stash";
    // Stash list requests expand subscriptions locally but still render
    // their complete template. Only Clash emits a bare proxy list.
    let list = p.q.yes("list") && !stash;
    let mut root: Map<String, Value> = if stash {
        stash::parse_base(base)?
    } else if list || base.trim().is_empty() {
        Map::new()
    } else {
        let Value::Object(root) = base::parse(base, false).map_err(|_| "invalid YAML base")? else {
            return Err("invalid YAML base".into());
        };
        root
    };
    let had_nodes = !nodes.is_empty();
    let mut emitted;
    let nodes = if stash {
        // Keep the parsed batch intact for explain statistics. Only
        // representable nodes can reserve names or participate in groups.
        let reserved = stash::reserved(&root, p)?;
        root.entry("proxies").or_insert(Value::Null);
        emitted = stash::proxies(p, nodes, unsupported);
        prepare_names(&mut emitted, reserved);
        emitted.as_mut_slice()
    } else {
        // Keep nullnode placeholders in the parsed count for explain, but
        // group and serialize only real nodes, in their original order.
        let mut count = 0;
        for i in 0..nodes.len() {
            if nodes[i].data.get("type").is_some() {
                if count != i {
                    nodes.swap(count, i);
                }
                count += 1;
            }
        }
        let nodes = &mut nodes[..count];
        prepare_names(nodes, HashSet::new());
        nodes
    };
    let mut trailing_line = false;
    if !list {
        let mut aliases = stash.then(stash::Aliases::default);
        if stash || !providers.is_empty() {
            let base = root.entry("proxy-providers").or_insert(Value::Null);
            if let Some(aliases) = &mut aliases {
                aliases.avoid_base_conflicts(providers, base);
            }
            merge_providers(p, base, providers, stash)?;
        }
        let mut base = root
            .get_mut("proxy-groups")
            .map(Value::take)
            .unwrap_or_default();
        if let Some(aliases) = &aliases {
            aliases.resolve_uses(&mut base, &root["proxy-providers"], providers);
        }
        let groups = groups::generate(p, nodes, providers, base, aliases.as_ref())?;
        if stash {
            let mut entries = Vec::new();
            if let Some(Value::Array(items)) = root.get_mut("proxies") {
                entries.append(items);
            }
            entries.extend(nodes.iter_mut().map(|node| {
                let mut data = node.data.take();
                if data["type"] == "https" {
                    data["type"] = "http".into();
                }
                data
            }));
            root.insert("proxies".into(), Value::Array(entries));
        }
        root.insert("proxy-groups".into(), groups);
        trailing_line = write_rules(p, &mut root, rules, stash)?;
        if stash {
            stash::validate(&root, providers)?;
            if had_nodes && nodes.is_empty() && providers.is_empty() {
                return Err("Invalid request: none of the parsed proxy nodes can be represented by the selected output target.\n无效请求：解析到的代理节点均无法由所选输出目标表示。".into());
            }
        }
    }
    if !stash {
        // Selectors need the original data. After group generation only
        // the batch length is used by diagnostics.
        if !nodes.is_empty() {
            let flags = [
                ("udp", p.flag("udp")),
                ("skip-cert-verify", p.flag("scv")),
                ("tfo", p.flag("tfo")),
            ];
            root.insert(
                "proxies".into(),
                Value::Array(nodes.iter_mut().map(|n| proxy(n, &flags)).collect()),
            );
        } else if list || had_nodes {
            root.insert("proxies".into(), Value::Null);
        }
        if !list {
            root = order_sources(root);
        }
    }
    let mut body = emit(p, root, providers, |_, _, _| false);
    if trailing_line && p.settings.resource_control != "force_max" {
        body.push('\n');
    }
    Ok(body)
}

fn emit(
    p: &Plan,
    root: Map<String, Value>,
    providers: &[Provider],
    hook: impl FnMut(&mut String, &[&str], &Value) -> bool,
) -> String {
    let stash = p.target.name == "stash";
    let explicit_ua: HashSet<_> = providers
        .iter()
        .filter(|pr| pr.source.user_agent.is_some())
        .map(|pr| pr.name.as_str())
        .collect();
    let doc = &p.settings.document;
    let proxy_style = doc
        .get("node_pref", "clash_proxies_style")
        .unwrap_or("flow");
    // The bundled "flow" preference historically emitted block groups.
    // Only an explicit compact preference changes their layout.
    let compact_groups =
        !stash && doc.get("node_pref", "clash_proxy_groups_style") == Some("compact");
    yaml::emit_with(
        &Value::Object(root),
        |path, item| match path {
            ["proxies"] if stash || proxy_style == "block" => Style::Block,
            ["proxies"] if proxy_style == "compact" => Style::Flow,
            ["proxies"] => Style::FlowItems,
            ["proxy-groups"] if compact_groups => Style::Flow,
            ["rules"] => Style::Block,
            ["rule-providers"] if stash && p.rule_gen => Style::Block,
            ["rule-providers", _, "url"]
                if item
                    .as_str()
                    .is_some_and(|url| url.contains("/getruleset?")) =>
            {
                Style::Quoted
            }
            ["proxy-providers", name, "header", "User-Agent"] if explicit_ua.contains(name) => {
                Style::StringTag
            }
            ["proxy-providers", _, "override", "dialer-proxy"] => Style::Quoted,
            _ => Style::Default,
        },
        hook,
    )
}
