//! Explain is built after generation. Only structural metadata crosses the
//! response boundary, never node mappings, fetch errors or header values.
mod parameters;
mod privacy;

use crate::{
    convert::{Batch, Plan},
    rules::RulePlan,
};
use sce_config::FetchContext;
use sce_core::Source;
use serde_json::{Value, json};

struct Inputs {
    count: usize,
    inserted: usize,
    subscriptions: usize,
    nodes: usize,
    unknown: usize,
    summary: String,
    backend: &'static str,
    reason: &'static str,
    providers: usize,
    remotes: usize,
}

fn fallback_reason(p: &Plan, http: usize) -> &'static str {
    let q = p.q;
    let name = p.target.name;
    let quanx = name == "quanx";
    let key = match name {
        "surge" => "surge_policy_path",
        "surfboard" => "surfboard_policy_path",
        "loon" => "loon_remote_proxy",
        _ => "",
    };
    let doc = &p.settings.document;
    if !key.is_empty() && doc.tribool("remote_subscription", key) == Some(false) {
        return "disabled-by-config";
    }
    if name == "surge" && p.target.surge_version < 3 {
        return "unsupported-target-version";
    }
    if http == 0 && !quanx {
        return "no-remote-subscription";
    }
    if http > 1 && matches!(name, "surge" | "surfboard") {
        return "multiple-remote-subscriptions";
    }
    let ext = p
        .ext
        .as_ref()
        .filter(|e| e.context == FetchContext::PublicRequest);
    if !q.get("include").is_empty()
        || !q.get("exclude").is_empty()
        || quanx && (!p.include.is_empty() || !p.exclude.is_empty())
        || ext.is_some_and(|e| !e.include_remarks.is_empty() || !e.exclude_remarks.is_empty())
    {
        return "node-filters";
    }
    if !q.get("rename").is_empty()
        || ext.is_some_and(|e| !e.rename.is_empty())
        || quanx && rename_count(p) > 0
    {
        return "provider-rename";
    }
    if !q.get("group").is_empty() {
        return "group-override";
    }
    if ["sort", "fdn", "append_type", "add_emoji", "remove_emoji"]
        .iter()
        .any(|k| q.yes(k))
        || doc.tribool("emojis", "enabled") == Some(true)
            && (q.flag("emoji").is_some()
                || quanx
                    && (parameters::add_emoji(p)
                        || q.flag("remove_emoji")
                            .or_else(|| p.ext.as_ref()?.remove_old_emoji)
                            .or_else(|| doc.tribool("emojis", "remove_old_emoji"))
                            .unwrap_or(false)))
        || quanx
            && (sce_script::enabled(p.settings)
                || [
                    ("sort", "node_pref", "sort_flag", false),
                    ("fdn", "node_pref", "filter_deprecated_nodes", true),
                    ("append_type", "common", "append_proxy_type", false),
                ]
                .iter()
                .any(|&(arg, section, key, default)| {
                    q.flag(arg)
                        .or_else(|| doc.tribool(section, key))
                        .unwrap_or(default)
                }))
    {
        return "node-transform";
    }
    if ["udp", "tfo", "scv", "tls13"]
        .iter()
        .any(|k| if quanx { p.flag(k) } else { q.flag(k) }.is_some())
    {
        return "node-option-override";
    }
    if http == 0 {
        "no-remote-subscription"
    } else {
        "no-remote-policy-group"
    }
}

impl Inputs {
    fn new(p: &Plan, batch: &Batch) -> Self {
        let mihomo = p.target.mihomo();
        let mut summaries = Vec::new();
        let mut count = 0;
        let mut http = 0;
        let mut inline = 0;
        let mut unknown = 0;
        // Source::parse is the same prefix decoder used for conversion. A
        // diagnostic pass never performs another download or node parse.
        for raw in p.q.get("url").split('|').filter(|s| !s.trim().is_empty()) {
            let Ok(item) = Source::parse(raw) else {
                continue;
            };
            count += 1;
            if summaries.len() < 8 {
                summaries.push(privacy::source(&item.link));
            }
            if item.remote() {
                http += 1;
            } else if item.link.starts_with("data:") {
                inline += 1;
            } else if !item.node
                && !item
                    .link
                    .split_once("://")
                    .is_some_and(|(s, _)| sce_native::is_supported_scheme(s))
            {
                unknown += 1;
            }
        }
        if count > 8 {
            summaries.push(format!("... {} more source(s)", count - 8));
        }
        let inserted = if p
            .q
            .flag("insert")
            .or(p.settings.enable_insert)
            .unwrap_or(false)
        {
            p.settings
                .insert_url
                .split('|')
                .filter(|s| !s.trim().is_empty())
                .count()
        } else {
            0
        };
        let name = p.target.name;
        let native = match name {
            "surge" => Some("surge-policy-path"),
            "surfboard" => Some("surfboard-policy-path"),
            "loon" => Some("loon-remote-proxy"),
            "quanx" => Some("quanx-server-remote"),
            "stash" => Some("stash-proxy-provider"),
            _ => None,
        };
        // In the dev API, Mihomo proxy-providers and client-native remote
        // subscriptions are disjoint counters. Stash contributes to both.
        let providers = if mihomo || name == "stash" {
            batch.providers.len()
        } else {
            0
        };
        let remotes = if native.is_some() {
            batch.providers.len()
        } else {
            0
        };
        let parse = "server-side-parse";
        let (backend, reason) = if p.q.yes("list") {
            (parse, "list-mode")
        } else if mihomo {
            ("clash-proxy-provider", "target-default")
        } else if let Some(backend) = native {
            if remotes > 0 {
                (backend, "native-capable")
            } else {
                (parse, fallback_reason(p, http))
            }
        } else {
            (parse, "target-default")
        };
        // These are counts at the remote/direct split. Server-side parsing
        // skips that split. QuanX can fall back *after* classifying its items.
        let (subscriptions, nodes, unknown) = if mihomo && backend != parse {
            (http + inline, count - http - inline, unknown)
        } else if remotes != 0 || name == "quanx" && reason == "no-remote-subscription" {
            (remotes, count.saturating_sub(remotes), 0)
        } else {
            (0, 0, 0)
        };
        let desc = if count == 0 {
            "not provided".into()
        } else {
            summaries.join("; ")
        };
        let summary = format!(
            "{count} source item(s), {subscriptions} subscription(s), {nodes} node link(s); sources: {desc}"
        );
        Self {
            count,
            inserted,
            subscriptions,
            nodes,
            unknown,
            summary,
            backend,
            reason,
            providers,
            remotes,
        }
    }
}

fn providers(p: &Plan, batch: &Batch) -> Vec<Value> {
    let stash = p.target.name == "stash";
    if !p.target.mihomo() && !stash {
        return Vec::new();
    }
    let mut auto = 0;
    batch.providers.iter().map(|pr| {
        let src = &pr.source;
        let generated = if stash { src.provider.is_empty() } else { src.explicit_provider_name().is_none() };
        let (name,path) = if generated && !stash {
            auto += 1;
            let name = format!("Provider_Auto_{auto}");
            let path = format!("./providers/{name}.yaml");
            (name,path)
        } else if privacy::looks_private(&src.provider) {
            ("[redacted]".into(), "[redacted]".into())
        } else {
            (pr.name.clone(),crate::clash::provider_path(pr))
        };
        let direct = !stash && pr.direct;
        let mut entry = json!({
            "backend": if stash {"stash-client"} else {"mihomo"},
            "name":name, "tag":privacy::preview(&src.tag,false), "source_hash":"",
            "source_summary":privacy::source(&src.link), "path":path, "filter":"", "exclude_filter":"",
            "filter_present":!stash && !p.include.is_empty(), "exclude_filter_present":!stash && !p.exclude.is_empty(),
            "name_generated":generated, "group_id":pr.group, "interval":pr.interval,
            "proxy_direct":direct, "proxy_field_emitted":direct
        });
        if let Some(ua) = &src.user_agent {
            entry["user_agent_source"] = json!("explicit");
            entry["user_agent_length"] = json!(ua.len());
        }
        entry
    }).collect()
}

fn rename_count(p: &Plan) -> usize {
    let rename = p.q.get("rename");
    if rename.is_empty() {
        p.ext
            .as_ref()
            .filter(|e| !e.rename.is_empty())
            .map_or(p.settings.rename.len(), |e| e.rename.len())
    } else {
        rename.split('`').filter(|s| !s.is_empty()).count()
    }
}

struct Config {
    explicit: bool,
    source: &'static str,
    base: &'static str,
    rules: &'static str,
    count: usize,
    inline: usize,
    expanded: usize,
    unsupported: usize,
    references: usize,
    managed: bool,
}

impl Config {
    fn new(p: &Plan, rules: &RulePlan) -> Self {
        let s = p.settings;
        let explicit = !p.q.get("config").is_empty();
        let ext = p.ext.as_ref();
        let public = ext.is_some_and(|e| e.context == FetchContext::PublicRequest);
        let source = match (explicit, public, ext.is_some()) {
            (true, true, _) => "request",
            (true, false, true) => "fallback",
            (true, _, false) => "request_failed",
            (false, _, true) => "default",
            _ => "none",
        };
        let full = !p.q.yes("list") && !p.target.simple();
        let target = if p.target.mihomo() {
            "clash"
        } else {
            p.target.name
        };
        let custom_base = ext
            .and_then(|e| e.document.get("custom", &format!("{target}_rule_base")))
            .is_some_and(|v| !v.is_empty());
        let custom = ext.filter(|e| full && !e.rulesets.is_empty());
        let context = |selected| {
            if public && selected {
                "public_request"
            } else {
                "trusted_config"
            }
        };
        let base = context(custom_base && (full || target == "sssub" && !p.q.yes("list")));
        let rules_context = context(custom.is_some());
        let entries: &[String] = if p.rule_gen && full {
            custom.map_or(&s.rulesets, |e| &e.rulesets)
        } else {
            &[]
        };
        let count = entries.len();
        // Only the Stash generator populates the per-delivery counters in dev.
        let mut inline = 0;
        let mut expanded: usize = 0;
        let mut unsupported = 0;
        let mut references = 0;
        if target == "stash" && full {
            references = rules.references.len();
            for entry in entries {
                match entry.split_once(',') {
                    Some((_, addr)) if addr.trim_start().starts_with("[]") => inline += 1,
                    Some((_, addr)) if !addr.trim().is_empty() => expanded += 1,
                    _ => unsupported += 1,
                }
            }
            expanded = expanded.saturating_sub(references);
        }
        Self {
            explicit,
            source,
            base,
            rules: rules_context,
            count,
            inline,
            expanded,
            unsupported,
            references,
            managed: !p.q.yes("expand") && !s.managed_config_prefix.is_empty(),
        }
    }

    fn sections(&self, p: &Plan, input: &Inputs) -> Vec<Value> {
        let mut sections = Vec::new();
        let mut add = |name: &str, source: &str, status: &str, detail: &str| {
            sections.push(json!({"name":name,"source":source,"status":status,"detail":detail}));
        };
        if self.explicit || p.ext.is_some() {
            let detail = match self.source {
                "fallback" => "Fallback config was used.",
                "request" | "request_failed" => "User-provided config was evaluated.",
                _ => "Default external config was evaluated.",
            };
            add(
                "external_config",
                self.source,
                if p.ext.is_some() {
                    "loaded"
                } else {
                    "not_loaded"
                },
                detail,
            );
        }
        add(
            "base_template",
            self.base,
            "selected",
            &format!("Base template fetch context for target {}.", p.target.name),
        );
        if p.rule_gen {
            add(
                "rulesets",
                self.rules,
                "loaded",
                &format!("{} ruleset(s).", self.count),
            );
        }
        if !p.groups.is_empty() {
            add(
                "custom_groups",
                "effective",
                "loaded",
                &format!("{} custom group(s).", p.groups.len()),
            );
        }
        let renames = rename_count(p);
        if renames > 0 {
            add(
                "rename",
                if p.q.get("rename").is_empty() {
                    "configured"
                } else {
                    "request"
                },
                "loaded",
                &format!("{renames} rename rule(s)."),
            );
        }
        if p.settings.document.tribool("emojis", "enabled") == Some(true) {
            let count = p.ext.as_ref().filter(|e| !e.emoji.is_empty()).map_or_else(
                || {
                    if parameters::add_emoji(p) {
                        p.settings.emoji.len()
                    } else {
                        0
                    }
                },
                |e| e.emoji.len(),
            );
            if count > 0 {
                add(
                    "emoji",
                    "configured",
                    "loaded",
                    &format!("{count} emoji rule(s)."),
                );
            }
        }
        if !p.include.is_empty() || !p.exclude.is_empty() {
            add(
                "filters",
                "effective",
                "loaded",
                &format!(
                    "{} include filter(s), {} exclude filter(s).",
                    p.include.len(),
                    p.exclude.len()
                ),
            );
        }
        if input.providers > 0 {
            add(
                "proxy_providers",
                "request",
                "generated",
                &format!("{} provider(s).", input.providers),
            );
        }
        if input.remotes > 0 {
            let section = input.backend.replace('-', "_");
            add(
                &section,
                "request",
                "generated",
                &format!(
                    "{} remote resource(s); node-name transformations run only in the client or its configured resource parser.",
                    input.remotes
                ),
            );
        }
        if self.managed {
            add(
                "managed_config",
                "global",
                "enabled",
                "Managed config prefix is available.",
            );
        }
        sections
    }
}

pub fn report(p: &Plan, batch: &Batch, rules: &RulePlan, bytes: usize) -> String {
    let s = p.settings;
    let q = p.q;
    let inputs = Inputs::new(p, batch);
    let cfg = Config::new(p, rules);
    let unsupported: usize = batch.unsupported.values().sum();
    let protocols: Vec<_> = batch
        .unsupported
        .iter()
        .map(|(name, count)| format!("{name}:{count}"))
        .collect();
    let total = batch.nodes.len();
    let generated = if p.target.mihomo() {
        0
    } else {
        total.saturating_sub(unsupported)
    };
    let proxy = |value: &str| privacy::proxy(value, &s.proxy_bypass);
    json!({
        "ok":true, "status_code":200, "requested_target":q.get("target"), "target":p.target.name,
        "mode":{
            "simple_subscription":p.target.simple(), "proxy_provider":inputs.providers>0,
            "remote_subscription_backend":inputs.backend, "remote_subscription_reason":inputs.reason,
            "nodelist":q.yes("list"), "expand_rulesets":q.yes("expand"),
            "rule_generator":p.rule_gen, "managed_config":cfg.managed,
            "upload_requested":q.yes("upload"), "upload_suppressed":q.yes("upload")
        },
        "inputs":{
            "raw_url_count":inputs.count, "insert_url_count":inputs.inserted,
            "subscription_url_count":inputs.subscriptions, "node_link_count":inputs.nodes,
            "unknown_node_link_count":inputs.unknown
        },
        "external_config":{"provided":cfg.explicit,"loaded":p.ext.is_some(),"fallback_used":cfg.source=="fallback"},
        "parameters":parameters::describe(p,&cfg,&inputs,total),
        "effective_config":{"source":cfg.source,"sections":cfg.sections(p,&inputs)},
        "outbound_proxy":{"config":proxy(&s.proxy_config),"ruleset":proxy(&s.proxy_ruleset),
            "subscription":proxy(&s.proxy_subscription),"bypass":privacy::bypass(&s.proxy_bypass)},
        "resources":{
            "base_fetch_context":cfg.base, "ruleset_fetch_context":cfg.rules, "ruleset_count":cfg.count,
            "rule_provider_count":cfg.references, "inline_rule_source_count":cfg.inline,
            "expanded_rule_source_count":cfg.expanded, "unsupported_ruleset_count":cfg.unsupported,
            "custom_group_count":p.groups.len(), "remote_subscription_count":inputs.remotes
        },
        "nodes":{"insert":batch.insert_count,"direct":batch.direct_count,"total":total,
            "generated":generated,"unsupported":unsupported,"unsupported_protocols":protocols},
        "providers":providers(p,batch),
        "output":{"bytes":bytes,"provider_count":inputs.providers,"remote_subscription_count":inputs.remotes}
    }).to_string()
}
