#![forbid(unsafe_code)]
//! Configuration renderers. Network and local file access are handled by the caller.
mod fields;
mod groups;
pub use groups::supports_remote;
mod ini;
mod loon;
mod quantumult;
mod rules;
pub use rules::{SingBoxRules, ini_source_supported, ini_supported};
mod singbox;
mod surge;
mod wireguard;

pub use fields::{Fields, Proxy};
use sce_core::{Node, Provider, Query, Target, group::Group};
use std::collections::HashSet;

pub type HostResolver<'a> = &'a dyn Fn(&str) -> Option<std::net::IpAddr>;

/// Trusted preferences. In particular, executable paths never come from the subscription.
pub struct Options<'a> {
    pub wireguard_endpoint: bool,
    pub snell_outbound: bool,
    pub singbox_add_clash_modes: bool,
    pub overwrite_original_rules: bool,
    pub enable_rule_generator: bool,
    pub surge_ssr_path: String,
    pub surge_resolve: Option<HostResolver<'a>>,
    pub singbox_rules: Option<&'a SingBoxRules>,
}
impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            wireguard_endpoint: false,
            snell_outbound: false,
            singbox_add_clash_modes: true,
            overwrite_original_rules: true,
            enable_rule_generator: false,
            surge_ssr_path: String::new(),
            surge_resolve: None,
            singbox_rules: None,
        }
    }
}

pub fn export(
    target: Target,
    q: &Query,
    base: &str,
    nodes: &[Node],
    providers: &[Provider],
    groups: &[String],
    rules: &[String],
) -> Result<String, String> {
    export_with_options(
        target,
        q,
        base,
        nodes,
        providers,
        groups,
        rules,
        &Options {
            enable_rule_generator: !rules.is_empty(),
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn export_with_options(
    target: Target,
    q: &Query,
    base: &str,
    nodes: &[Node],
    providers: &[Provider],
    groups: &[String],
    rules: &[String],
    options: &Options,
) -> Result<String, String> {
    export_counted(
        target,
        q,
        base,
        nodes,
        providers,
        groups,
        rules,
        options,
        &mut Default::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn export_counted(
    target: Target,
    q: &Query,
    base: &str,
    nodes: &[Node],
    providers: &[Provider],
    groups: &[String],
    rules: &[String],
    options: &Options,
    unsupported: &mut std::collections::BTreeMap<String, usize>,
) -> Result<String, String> {
    let list = q.yes("list") && target.name != "mellow";
    let groups: Vec<_> = groups
        .iter()
        .filter(|g| !list && !g.contains(['\r', '\n', '\0']))
        .filter_map(|g| Group::parse(g))
        .filter(|g| {
            !g.selectors.is_empty() && (matches!(g.kind, "select" | "ssid") || g.url.is_some())
        })
        .collect();
    if target.name == "singbox" {
        return singbox::render(q, base, nodes, &groups, rules, options, unsupported);
    }
    let (section, policy) = match target.name {
        "quan" => ("SERVER", "POLICY"),
        "quanx" => ("server_local", "policy"),
        "mellow" => ("Endpoint", "EndpointGroup"),
        "surge" | "surfboard" | "loon" => ("Proxy", "Proxy Group"),
        _ => return Err("Unsupported configuration target".into()),
    };
    let mut ini = if list {
        ini::Ini::default()
    } else {
        ini::Ini::parse(target.name, base)?
    };
    let mut remote = groups::Remotes::new(
        &mut ini,
        target.name,
        if list { &[] } else { providers },
        nodes,
        &groups,
    );
    if target.name != "mellow" {
        ini.clear(section);
    }
    if matches!(target.name, "surge" | "surfboard") && !list {
        ini.line(section, "DIRECT = direct");
    }
    let mut emitted = Vec::new();
    let mut used = HashSet::new();
    let mut local_port = 1080u32;
    for n in nodes {
        let raw = n.name();
        if (target.name == "quanx" && raw.is_empty())
            || raw.contains(['\n', '\r', '\0'])
            || (target.name == "loon" && raw.contains(['\\', '"']))
            || (n.data.s("type") == "vless"
                && target.name == "surge"
                && (raw.starts_with(['#', ';']) || raw.contains('"')))
        {
            *unsupported.entry(n.data.s("type").to_owned()).or_default() += 1;
            continue;
        }
        let name = prepare_name(raw, &used, true);
        let proxy = Proxy::new(&n.data, &name, q);
        let result = match target.name {
            "quan" => quantumult::quan(&proxy, list),
            "quanx" => quantumult::quanx(&proxy),
            "mellow" => quantumult::mellow(&proxy),
            "loon" => loon::policy(&proxy),
            _ => surge::policy(&proxy, target, options, &mut ini, &mut local_port),
        };
        let Some(line) = result.filter(|s| !s.contains(['\r', '\n', '\0'])) else {
            *unsupported.entry(n.data.s("type").to_owned()).or_default() += 1;
            continue;
        };
        ini.line(section, line);
        if !list && !groups.is_empty() {
            emitted.push(renamed(n, &name));
        }
        // Loon's standalone list keeps duplicate remarks verbatim.
        if !list || target.name != "loon" {
            used.insert(name);
        }
    }
    if !list && used.is_empty() && providers.is_empty() && !nodes.is_empty() {
        return Ok(String::new());
    }
    if list {
        let mut text = ini.lines(section).collect::<Vec<_>>().join("\n");
        match target.name {
            "quan" => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                text = STANDARD.encode(text);
            }
            "quanx" => {}
            _ if !text.is_empty() => text.push('\n'),
            _ => {}
        }
        return Ok(text);
    }
    let old = if target.name == "mellow" {
        Vec::new()
    } else {
        ini.clear(policy)
    };
    for (i, group) in groups.iter().enumerate() {
        remote.group(&mut ini, policy, target, group, i + 1, &emitted, &old);
    }
    if options.enable_rule_generator {
        rules::ini_rules(&mut ini, target, rules, options.overwrite_original_rules);
    }
    Ok(ini.finish())
}

fn renamed(node: &Node, name: &str) -> Node {
    let mut copy = node.clone();
    if node.name() != name {
        copy.data["name"] = name.into();
    }
    copy
}

fn prepare_name(name: &str, used: &HashSet<String>, quote: bool) -> String {
    let mut base = name.replace('=', "-");
    if quote && base.contains(',') {
        base = format!("\"{base}\"");
    }
    let mut result = base.clone();
    let mut index = 2;
    while used.contains(&result) {
        result = format!("{base} {index}");
        index += 1;
    }
    result
}
