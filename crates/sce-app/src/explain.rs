//! Diagnostics are constructed exclusively from non-secret metadata. Do not
//! expose the query object, node mappings or transport errors in this report.
use crate::convert::{Batch, Plan};
use serde_json::{Value, json};

fn parameter(
    name: &str,
    raw: &str,
    display: &str,
    status: &str,
    note: &str,
    sensitive: bool,
) -> Value {
    json!({"name":name,"present":true,"source":"request","status":status,
        "value_preview":if sensitive{"[redacted]"}else{raw},"value_hash":"","raw_length":raw.len(),
        "value_length":raw.len(),"effective_value":display,"note":note,"sensitive":sensitive})
}
fn proxy(value: &str) -> &'static str {
    if value.eq_ignore_ascii_case("system") {
        "System"
    } else if value.is_empty() || value.eq_ignore_ascii_case("none") {
        "Direct"
    } else {
        "Configured"
    }
}
fn source_desc(link: &str) -> String {
    let scheme = link.split_once(':').map_or("unknown", |(s, _)| match s {
        "ss" | "ssr" | "vmess" | "vless" | "http" | "https" | "trojan" | "tuic" | "hysteria2"
        | "data" | "mieru" | "mierus" | "anytls" => s,
        _ => "other",
    });
    format!("scheme={scheme} length={}", link.len())
}

pub fn report(p: &Plan, batch: &Batch, rule_count: usize, bytes: usize) -> String {
    let s = p.settings;
    let q = p.q;
    let n = p.target.name;
    let list = q.yes("list");
    let remote = batch.providers.len();
    let provider = matches!(n, "clash" | "clashr" | "stash") && remote > 0;
    let count = if provider { remote } else { 0 };
    let backend = if remote == 0 {
        "server-side-parse"
    } else {
        match n {
            "clash" | "clashr" => "clash-proxy-provider",
            "stash" => "stash-proxy-provider",
            "surge" => "surge-policy-path",
            "loon" => "loon-remote-proxy",
            "surfboard" => "surfboard-policy-path",
            "quanx" => "quanx-server-remote",
            _ => "server-side-parse",
        }
    };
    let explicit = !q.get("config").is_empty();
    let fallback = explicit
        && p.ext
            .as_ref()
            .is_some_and(|ext| ext.context == sce_config::FetchContext::TrustedConfig);
    let context = if explicit && !fallback {
        "public_request"
    } else {
        "trusted_config"
    };
    let source = if fallback {
        "fallback"
    } else if explicit {
        "request"
    } else {
        "default"
    };
    let inserted = batch.nodes.iter().filter(|v| v.group < 0).count();
    let direct = batch.nodes.len() - inserted;
    let urls = q
        .get("url")
        .split('|')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    let mut known = Vec::new();
    let mut unknown = Vec::new();
    let fields = [
        "target",
        "url",
        "explain",
        "ver",
        "new_name",
        "group",
        "upload_path",
        "include",
        "exclude",
        "groups",
        "ruleset",
        "config",
        "dev_id",
        "filename",
        "interval",
        "strict",
        "rename",
        "filter_script",
        "upload",
        "emoji",
        "add_emoji",
        "remove_emoji",
        "append_type",
        "tfo",
        "udp",
        "list",
        "sort",
        "sort_script",
        "script",
        "insert",
        "scv",
        "fdn",
        "expand",
        "append_info",
        "prepend",
        "classic",
        "tls13",
        "provider_proxy_direct",
        "provider_headers",
        "profile_data",
        "token",
    ];
    for name in fields {
        let Some(raw) = q.find(name) else { continue };
        let mut note = "";
        let mut status = "applied";
        let mut sensitive = false;
        let mut v = raw.to_owned();
        match name {
            "target" => {
                v = n.to_owned();
                if n != raw {
                    status = "resolved";
                    note = "target=auto was resolved from the User-Agent"
                }
            }
            "url" => {
                sensitive = true;
                let sources = urls
                    .iter()
                    .map(|l| source_desc(l))
                    .collect::<Vec<_>>()
                    .join(", ");
                v = format!(
                    "{} source item(s), {} subscription(s), {} node link(s); sources: {}",
                    urls.len(),
                    remote,
                    0,
                    sources
                );
                note = "Sensitive values are redacted; use lengths and structural summaries to compare inputs.";
            }
            "explain" => note = "The request returned a JSON diagnostic report.",
            "list" => note = "Explicit node-list mode expands subscription sources.",
            "emoji" | "add_emoji" | "remove_emoji"
                if !s.document.tribool("emojis", "enabled").unwrap_or(false) =>
            {
                status = "ignored";
                note = "Emoji addition and removal are disabled by emojis.enabled in the backend configuration.";
                v = "false".to_owned();
            }
            "token" | "groups" | "ruleset" | "filter_script" => {
                status = "ignored";
                sensitive = true;
                v = "not used".to_owned();
            }
            "upload" => {
                status = "ignored";
                v = "false".to_owned();
            }
            _ if !matches!(raw, "true" | "false" | "0" | "1") => {
                sensitive = true;
                v = "provided".to_owned();
            }
            _ => {}
        }
        known.push(parameter(name, raw, &v, status, note, sensitive));
    }
    for (k, v) in &q.0 {
        if !fields.contains(&k.as_str()) {
            unknown.push(parameter("[redacted]", v, "", "ignored", "", true));
        }
    }
    let mut sections = vec![];
    if p.ext.is_some() {
        sections.push(json!({"name":"external_config","source":source,"status":"loaded","detail":if explicit{"Request external config was evaluated."}else{"Default external config was evaluated."}}))
    }
    sections.push(json!({"name":"base_template","source":context,"status":"selected","detail":format!("Base template fetch context for target {n}.")}));
    if !p.groups.is_empty() {
        sections.push(json!({"name":"custom_groups","source":"effective","status":"loaded","detail":format!("{} custom group(s).",p.groups.len())}))
    }
    let providers:Vec<Value>=batch.providers.iter().enumerate().map(|(i,v)|json!({
        "name":format!("Provider_Auto_{}",i+1),"group_id":v.group,"interval":v.interval,"source_summary":source_desc(&v.source.link)
    })).collect();
    let total = batch.nodes.len();
    let rulesets = if p.rule_gen {
        p.ext
            .as_ref()
            .filter(|c| !c.rulesets.is_empty())
            .map_or(s.rulesets.len(), |e| e.rulesets.len())
    } else {
        0
    };
    let report = json!({
        "ok":true,"status_code":200,"requested_target":q.get("target"),"target":n,
        "mode":{"simple_subscription":p.target.simple(),"proxy_provider":provider,"remote_subscription_backend":backend,
        "remote_subscription_reason":if list{"list-mode"}else if remote>0{"native-capable"}else{"target-default"},
        "nodelist":list,"expand_rulesets":q.yes("expand"),"rule_generator":p.rule_gen,"managed_config":s.write_managed_config,"upload_requested":q.yes("upload"),"upload_suppressed":q.yes("upload")},
        "inputs":{"raw_url_count":urls.len(),"insert_url_count":inserted,"subscription_url_count":remote,"node_link_count":0,"unknown_node_link_count":0},
        "external_config":{"provided":explicit,"loaded":p.ext.is_some(),"fallback_used":fallback},
        "parameters":{"recognized":known,"unrecognized":unknown},
        "effective_config":{"source":source,"sections":sections},
        "outbound_proxy":{"config":proxy(&s.proxy_config),"ruleset":proxy(&s.proxy_ruleset),"subscription":proxy(&s.proxy_subscription),
        "bypass":if s.proxy_bypass.eq_ignore_ascii_case("private"){"LOOPBACK,PRIVATE"}else{&s.proxy_bypass}},
        "resources":{"base_fetch_context":context,"ruleset_fetch_context":context,"ruleset_count":rulesets,"rule_provider_count":0,"inline_rule_source_count":0,
        "expanded_rule_source_count":if rule_count>0{rulesets}else{0},"unsupported_ruleset_count":0,"custom_group_count":p.groups.len(),"remote_subscription_count":remote},
        "nodes":{"insert":inserted,"direct":direct,"total":total,"generated":if p.target.mihomo(){0}else{total},"unsupported":0,"unsupported_protocols":[]},
        "providers":providers,"output":{"bytes":bytes,"provider_count":count,"remote_subscription_count":remote}
    });
    report.to_string()
}
