use crate::convert::Plan;
use sce_core::{
    Node, Provider,
    group::{Group, Selector},
    yaml,
};
use serde_json::{Map, Value, json};
use std::collections::HashSet;

fn proxy(p: &Plan, node: &Node) -> Value {
    let mut v = json!({});
    let data = &node.data;
    let ty = data["type"].as_str().unwrap_or_default();
    let stash = p.target.name == "stash";
    for key in ["name", "server", "port", "type"] {
        if key == "type" && !stash {
            continue;
        }
        if let Some(field) = data.get(key) {
            v[key] = if key == "port"
                && let Some(n) = field.as_str().and_then(|text| text.parse::<u16>().ok())
            {
                json!(n)
            } else {
                field.clone()
            };
        }
    }
    if let Some(fields) = data.as_object() {
        for (key, val) in fields {
            if key != "_sce" && v.get(key).is_none() {
                v[key] = val.clone()
            }
        }
    }
    for (arg, key) in [("udp", "udp"), ("scv", "skip-cert-verify"), ("tfo", "tfo")] {
        if let Some(x) = p.flag(arg)
            && sce_native::is_param_supported(ty, key)
            && !sce_native::is_param_hardcoded(ty, key)
        {
            v[key] = json!(x);
        }
    }
    v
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

fn provider(p: &Plan, pr: &Provider) -> Value {
    let source=&pr.source;
    let path=provider_path(pr);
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
    val["path"] = json!(path);
    for (key, filters) in [("filter", &p.include), ("exclude-filter", &p.exclude)] {
        if !filters.is_empty() {
            val[key] = json!(format!("({})", filters.join(")|(")))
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
    val
}

fn generate_group(group: Group<'_>, nodes: &[Node], providers: &[Provider], stash: bool) -> Value {
    let mut v = json!({"name":group.name,"type":group.kind});
    let members = group.members(nodes);
    let mut matching = Vec::new();
    let mut filters = Vec::new();
    let mut seen = HashSet::new();
    for expr in &group.selectors {
        if expr.starts_with("[]") {
            continue;
        }
        let selector = Selector::new(expr);
        for provider in providers {
            if selector.source(provider.group, &provider.source.tag)
                || (selector.kind == "PROVIDER"
                    && selector.value.split(',').any(|s| s == provider.name))
            {
                if seen.insert(&provider.name) {
                    matching.push(provider.name.as_str())
                }
                if !selector.filter.is_empty() && !filters.contains(&selector.filter) {
                    filters.push(selector.filter)
                }
            }
        }
    }
    if !matching.is_empty() {
        v["use"] = json!(matching);
        if !filters.is_empty() {
            v["filter"] = json!(filters.join("|"))
        }
        if members.is_empty() && !stash {
            v["empty-fallback"] = json!("REJECT")
        }
    }
    if !members.is_empty() {
        v["proxies"] = json!(members)
    } else if matching.is_empty() {
        v["proxies"] = json!(["REJECT"])
    }
    if let Some(url) = group.url {
        v["url"] = json!(url);
        for (key, value) in ["interval", "timeout", "tolerance"]
            .into_iter()
            .zip(group.times)
        {
            if value > 0 {
                v[key] = json!(value)
            }
        }
    }
    v
}

pub fn export(
    p: &Plan,
    base: &str,
    nodes: &[Node],
    providers: &[Provider],
    rules: &crate::rules::RulePlan,
) -> Result<String, String> {
    let list = p.q.yes("list");
    let stash = p.target.name == "stash";
    let mut root: Map<String, Value> = if list || base.trim().is_empty() {
        Map::new()
    } else {
        serde_yaml_ng::from_str(base).map_err(|_| "invalid YAML base")?
    };
    // Both Mihomo targets force the modern schema even when a legacy UA
    // requested the old field names.
    let (pk, gk, rk) = ("proxies", "proxy-groups", "rules");
    let mut fallback_groups = root.shift_remove(gk).unwrap_or_default();
    let original_rules = root.shift_remove(rk);
    let mut original_providers = root
        .shift_remove("proxy-providers")
        .unwrap_or_else(|| json!({}));
    if original_providers.is_null() {
        original_providers = json!({})
    }
    if !original_providers.is_object() {
        return Err("invalid provider map".into());
    }
    if !list {
        for pr in providers {
            original_providers[&pr.name] = provider(p, pr)
        }
        if !stash
            && original_providers
                .as_object()
                .is_some_and(|m| !m.is_empty())
        {
            root.insert("proxy-providers".into(), original_providers.clone());
        }
    }
    if nodes.is_empty() && list && !stash {
        root.insert(pk.into(), Value::Null);
    } else if !nodes.is_empty() || stash {
        root.insert(
            pk.into(),
            Value::Array(nodes.iter().map(|node| proxy(p, node)).collect()),
        );
    }
    if !list {
        if stash {
            root.insert("proxy-providers".into(), original_providers);
        }
        let mut groups: Vec<_> = p
            .groups
            .iter()
            .filter_map(|line| {
                let group = Group::parse(line)?;
                let mut item = generate_group(group, nodes, providers, stash);
                let doc = p
                    .ext
                    .as_ref()
                    .filter(|ext| !ext.custom_proxy_groups.is_empty())
                    .map_or(&p.settings.document, |e| &e.document);
                if let Some(opts) = doc.group_options.get(line) {
                    for (k, v) in opts {
                        item[k] = if k == "strategy" {
                            json!(v)
                        } else {
                            json!(v == "true")
                        };
                    }
                }
                Some(item)
            })
            .collect();
        if stash && let Some(defaults) = fallback_groups.as_array_mut() {
            for g in defaults {
                if groups.iter().any(|entry| entry["name"] == g["name"]) {
                    continue;
                }
                if let Some(first) = groups.first() {
                    g["proxies"] = json!([first["name"]]);
                }
                groups.push(g.clone())
            }
        }
        if !groups.is_empty() {
            root.insert(gk.into(), Value::Array(groups));
        } else if !fallback_groups.is_null() {
            root.insert(gk.into(), fallback_groups);
        }
        let script = p.target.mihomo() && p.rule_gen && p.q.yes("script") && !p.q.yes("expand");
        if p.target.mihomo()
            && p.rule_gen
            && !p.q.yes("expand")
            && (!p.settings.managed_config_prefix.is_empty() || script)
            && let Some(mode) = root.get_mut("mode")
        {
            *mode = json!(if script { "script" } else { "rule" });
        }
        crate::rule_provider::apply(&mut root, &rules.references)?;
        if script {
            root.insert(
                "script".into(),
                json!({"code":crate::rule_provider::script(&rules.generated)}),
            );
        } else if rules.len() == 0 {
            if let Some(v) = original_rules {
                root.insert(rk.into(), v);
            }
        } else {
            let mut original_items = Vec::new();
            if !p.overwrite
                && let Some(Value::Array(original)) = original_rules
            {
                original_items.extend(
                    original
                        .into_iter()
                        .filter_map(|v| v.as_str().map(str::to_string)),
                );
            }
            let limit = p.settings.max_allowed_rules;
            if limit != 0 && original_items.len() + rules.len() > limit {
                return Err("too many rules".into());
            }
            root.insert(rk.into(), json!(rules.merge(&original_items)));
        }
    }
    let mut flow = Vec::new();
    if !stash
        && p.settings
            .document
            .get("node_pref", "clash_proxies_style")
            .unwrap_or("flow")
            == "flow"
    {
        flow.push(pk)
    }
    if !stash
        && p.settings
            .document
            .get("node_pref", "clash_proxy_groups_style")
            == Some("flow")
    {
        flow.push(gk)
    }
    let mut body = yaml::emit(&Value::Object(root), &flow);
    if stash && nodes.is_empty() {
        body = body.replacen("\nproxies: []", "\nproxies:\n  []", 1);
    }
    Ok(body)
}
