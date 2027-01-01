use crate::{
    fields::{is_url, or},
    ini::{Entries, Ini},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sce_core::{
    Node, Provider, Source, Target,
    group::{Group, Selector, pattern},
};
use std::collections::{HashMap, HashSet};

const OLD_REMOTE: &str = "SubConverter_Remote_";
const OLD_FILTER: &str = "SubConverter_Filter_";

/// Decide before downloading a source whether every selector can be
/// represented natively. The caller applies request and preference overrides.
pub fn supports_remote(target: Target, sources: &[Source], groups: &[String]) -> bool {
    let loon = target.name == "loon";
    let quanx = target.name == "quanx";
    let surf = target.name == "surfboard";
    if !loon && !quanx && !surf && (target.name != "surge" || target.surge_version < 3) {
        return false;
    }
    let mut remotes = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        if source.link.starts_with("!!import:") || ((loon || surf) && source.interval.is_some()) {
            return false;
        }
        if !source.native_remote() {
            continue;
        }
        if source
            .link
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return false;
        }
        remotes.push((i as i32, source));
    }
    if remotes.is_empty() || !loon && !quanx && remotes.len() != 1 {
        return false;
    }
    let aliases = std::cell::LazyCell::new(|| {
        let explicit = remotes.iter().map(|(_, source)| {
            (!source.provider.trim().is_empty()).then(|| source.provider_name())
        });
        loon_aliases(
            explicit,
            &mut HashSet::new(),
            groups.iter().any(|s| s.contains(OLD_REMOTE)),
        )
    });
    let mut referenced = quanx;
    for g in groups.iter().filter_map(|s| Group::parse(s)) {
        let unsupported = matches!(g.kind, "smart" | "ssid" | "relay");
        if quanx && unsupported {
            continue;
        }
        let mut dynamic = 0;
        for rule in g.selectors.iter().filter(|s| regex_rule(s)) {
            dynamic += 1;
            if !loon && dynamic > 1 || rule.starts_with("script:") {
                return false;
            }
            let s = Selector::new(rule);
            if !matches!(s.kind, "" | "GROUP" | "GROUPID")
                || s.kind == "GROUP" && pattern(s.value).is_none()
                || s.filter.contains(if quanx { ',' } else { '"' })
                || s.filter.chars().any(char::is_control)
                || pattern(s.filter).is_none()
            {
                return false;
            }
            if remotes
                .iter()
                .any(|(i, r)| (s.kind != "GROUP" || !r.tag.is_empty()) && s.source(*i, &r.tag))
            {
                referenced = true;
            }
        }
        if loon && !referenced && !unsupported {
            referenced = g
                .selectors
                .iter()
                .filter_map(|s| s.strip_prefix("[]"))
                .any(|n| {
                    (n.starts_with(OLD_REMOTE) || n.starts_with("SCE_Remote_"))
                        && aliases
                            .iter()
                            .any(|(name, old)| n == name || old.as_deref() == Some(n))
                });
        }
        let named = selected(&g).next().is_some();
        if !loon && named && dynamic > 0 || unsupported && (dynamic > 0 || named) {
            return false;
        }
        if !referenced
            && selected(&g).any(|p| {
                remotes
                    .iter()
                    .any(|(_, r)| !r.provider.is_empty() && p == r.provider)
                    || loon
                        && aliases
                            .iter()
                            .any(|(name, old)| name == p || old.as_deref() == Some(p))
            })
        {
            referenced = true;
        }
    }
    referenced
}

struct Remote<'a> {
    provider: &'a Provider,
    alias: String,
    legacy: Option<String>,
}
pub(crate) struct Remotes<'a> {
    resources: Vec<Remote<'a>>,
    used: HashSet<String>,
    old_filters: HashMap<String, String>,
}

fn alias(used: &mut HashSet<String>, name: &str) -> String {
    allocate(name, |candidate| used.insert(candidate.to_owned()))
}

fn allocate(name: &str, mut reserve: impl FnMut(&str) -> bool) -> String {
    let mut candidate = name[..name.floor_char_boundary(64)].to_owned();
    let mut i = 1;
    while !reserve(&candidate) {
        let suffix = format!("_{i}");
        candidate = format!(
            "{}{suffix}",
            &name[..name.floor_char_boundary(64 - suffix.len())]
        );
        i += 1;
    }
    candidate
}

fn loon_aliases<S: AsRef<str>>(
    sources: impl Iterator<Item = Option<S>>,
    used: &mut HashSet<String>,
    legacy: bool,
) -> Vec<(String, Option<String>)> {
    // Only names in the old namespace can change v1's suffix allocation.
    let mut previous = legacy.then(|| {
        used.iter()
            .filter(|s| s.starts_with(OLD_REMOTE))
            .cloned()
            .collect()
    });
    let mut next = 0;
    let names: Vec<_> = sources
        .map(|explicit| {
            let name = explicit.map(|s| s.as_ref().replace([',', '='], "_"));
            let old = previous.as_mut().and_then(|set| match name.as_deref() {
                Some(s) if s.starts_with(OLD_REMOTE) => Some(alias(set, s)),
                Some(_) => None,
                None => {
                    next += 1;
                    Some(alias(set, &format!("{OLD_REMOTE}{next}")))
                }
            });
            (name.map(|s| alias(used, &s)), old)
        })
        .collect();
    next = 0;
    names
        .into_iter()
        .map(|(name, old)| {
            let name = name.unwrap_or_else(|| {
                next += 1;
                alias(used, &format!("SCE_Remote_{next}"))
            });
            (name, old)
        })
        .collect()
}

fn escape_regex(value: &str) -> String {
    let mut result = String::new();
    for c in value.chars() {
        if r"\.^$|()[]{}*+?".contains(c) {
            result.push('\\')
        }
        result.push(c);
    }
    result
}
fn regex_rule(rule: &str) -> bool {
    !rule.starts_with("[]")
        && !rule.starts_with("!!PROVIDER=")
        && !matches!(rule, "DIRECT" | "REJECT")
        && !is_url(rule)
}
fn selected<'a>(group: &'a Group<'a>) -> impl Iterator<Item = &'a str> {
    group
        .selectors
        .iter()
        .filter_map(|s| s.strip_prefix("!!PROVIDER="))
        .flat_map(|s| s.split(','))
}

fn loon_selectors<'a>(group: &'a Group<'a>) -> impl Iterator<Item = Selector<'a>> {
    group
        .selectors
        .iter()
        .filter(|s| regex_rule(s) && !s.starts_with("script:"))
        .map(|s| Selector::new(s))
        .filter(|s| !s.filter.contains('"'))
}

impl Remote<'_> {
    fn named(&self, name: &str) -> bool {
        self.alias == name
            || self.legacy.as_deref() == Some(name)
            || self.provider.source.provider == name
            || self.provider.name == name
    }
    fn matches(&self, filter: &Selector) -> bool {
        matches!(filter.kind, "" | "GROUP" | "GROUPID")
            && (filter.kind != "GROUP" || !self.provider.source.tag.is_empty())
            && filter.source(self.provider.group, &self.provider.source.tag)
    }
}
impl<'a> Remotes<'a> {
    pub fn new(
        ini: &mut Ini,
        target: &str,
        providers: &'a [Provider],
        nodes: &[Node],
        groups: &[Group],
    ) -> Self {
        if providers.is_empty() {
            return Self {
                resources: Vec::new(),
                used: HashSet::new(),
                old_filters: HashMap::new(),
            };
        }
        let mut used = HashSet::new();
        if target == "loon" {
            for section in ["Remote Proxy", "Remote Filter", "Proxy", "Proxy Group"] {
                used.extend(ini.items(section).iter().map(|(key, _)| key.clone()));
            }
            used.extend(nodes.iter().map(|n| n.name().into()));
            used.extend(groups.iter().map(|g| g.name.into()));
        } else if target == "quanx" {
            for line in ini
                .lines("server_remote")
                .filter(|line| !line.starts_with([';', '#']) && !line.starts_with("//"))
            {
                for (k, v) in line.split(',').filter_map(|part| part.split_once('=')) {
                    if k.trim().eq_ignore_ascii_case("tag") {
                        used.insert(v.trim().to_owned());
                    }
                }
            }
        }
        let loon = target == "loon";
        let literal = |prefix: &str| {
            groups
                .iter()
                .flat_map(|g| &g.selectors)
                .any(|s| s.strip_prefix("[]").is_some_and(|s| s.starts_with(prefix)))
        };
        let mut aliases = if loon {
            let legacy = literal(OLD_REMOTE)
                || groups
                    .iter()
                    .flat_map(selected)
                    .any(|s| s.starts_with(OLD_REMOTE));
            loon_aliases(
                providers
                    .iter()
                    .map(|p| (!p.source.provider.trim().is_empty()).then_some(&p.name)),
                &mut used,
                legacy,
            )
            .into_iter()
        } else {
            Vec::new().into_iter()
        };
        let mut resources = Vec::new();
        for provider in providers {
            let loon_names = aliases.next();
            let source = &provider.source;
            if !source.is_http()
                || source
                    .link
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                continue;
            }
            let (alias, legacy) = if let Some(names) = loon_names {
                names
            } else {
                let name = provider.name.replace([',', '='], "_");
                (alias(&mut used, &name), None)
            };
            if alias.chars().any(char::is_control) {
                continue;
            }
            let url = source.link.replace(',', "%2C");
            if target == "loon" {
                ini.set("Remote Proxy", &alias, url);
            } else if target == "quanx" {
                let mut line = format!("{url}, tag={alias}");
                if let Some(n) = source.interval {
                    line += &format!(", update-interval={}", if n == 0 { -1 } else { n as i64 })
                }
                line += ", enabled=true";
                ini.line("server_remote", line);
            }
            resources.push(Remote {
                provider,
                alias,
                legacy,
            });
        }
        let mut old_filters = HashMap::new();
        if loon && literal(OLD_FILTER) {
            let available = |name: &str| allocate(name, |s| !used.contains(s));
            // A literal can refer to a later group's filter. Each emitted
            // (group, filter) pair has its own distinct numeric stem.
            for (i, group) in groups.iter().enumerate() {
                if matches!(group.kind, "ssid" | "smart") {
                    continue;
                }
                let filters = loon_selectors(group).filter(|s| {
                    !matches!(s.filter, "" | ".*") && resources.iter().any(|r| r.matches(s))
                });
                for (j, _) in filters.enumerate() {
                    let id = format!("{}_{}", i + 1, j + 1);
                    old_filters.insert(
                        available(&format!("{OLD_FILTER}{id}")),
                        available(&format!("SCE_Filter_{id}")),
                    );
                }
            }
        }
        Self {
            resources,
            used,
            old_filters,
        }
    }

    fn selection<'b>(&self, g: &'b Group, surge: bool) -> (Vec<&Remote<'a>>, &'b str) {
        let mut found: Vec<_> = self.resources.iter().collect();
        if found.is_empty() {
            return (found, "");
        }
        let mut pattern = "";
        if selected(g).next().is_some() {
            found.retain(|r| selected(g).any(|name| r.named(name)));
            pattern = ".*";
            if surge {
                return (found, pattern);
            }
        }
        if let Some(rule) = g.selectors.iter().find(|s| regex_rule(s))
            && !rule.starts_with("script:")
        {
            let selector = Selector::new(rule);
            found.retain(|r| r.matches(&selector));
            pattern = or(selector.filter, ".*");
        }
        if pattern.is_empty()
            || pattern.chars().any(char::is_control)
            || pattern.contains(if surge { '"' } else { ',' })
        {
            found.clear()
        }
        (found, pattern)
    }

    fn loon_members(&mut self, g: &Group, idx: usize, ini: &mut Ini, names: &mut Vec<String>) {
        if self.resources.is_empty() {
            return;
        }
        for name in names.iter_mut() {
            if let Some(current) = self.old_filters.get(name) {
                name.clone_from(current);
            } else if name.starts_with(OLD_REMOTE)
                && !self.used.contains(name)
                && let Some(remote) = self
                    .resources
                    .iter()
                    .find(|r| r.legacy.as_ref() == Some(name))
            {
                name.clone_from(&remote.alias);
            }
        }
        let mut add = |name: &str| {
            if !names.iter().any(|n| n == name) {
                names.push(name.into());
            }
        };
        for name in selected(g) {
            for res in &self.resources {
                if res.named(name) {
                    add(&res.alias)
                }
            }
        }
        let mut index = 0;
        for selector in loon_selectors(g) {
            let found: Vec<_> = self
                .resources
                .iter()
                .filter(|r| r.matches(&selector))
                .map(|r| r.alias.as_str())
                .collect();
            if found.is_empty() {
                continue;
            }
            if matches!(selector.filter, "" | ".*") {
                for name in found {
                    add(name)
                }
            } else {
                index += 1;
                let name = alias(&mut self.used, &format!("SCE_Filter_{idx}_{index}"));
                ini.set(
                    "Remote Filter",
                    &name,
                    format!(
                        "NameRegex,{},FilterKey=\"{}\"",
                        found.join(","),
                        selector.filter
                    ),
                );
                add(&name);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn group(
        &mut self,
        ini: &mut Ini,
        section: &str,
        target: Target,
        g: &Group,
        index: usize,
        nodes: &[Node],
        old: &Entries,
    ) {
        let name = g.name;
        let kind = g.kind;
        let surf = target.name == "surfboard";
        if kind == "ssid" {
            ssid(ini, section, g, target.name);
            return;
        }
        if kind == "smart" && !matches!(target.name, "surge" | "surfboard") {
            return;
        }
        let interval = g.times.first().copied().unwrap_or_default();
        let timeout = g.times.get(1).copied().unwrap_or_default();
        let tolerance = g.times.get(2).copied().unwrap_or_default();
        let mut url = g.url.unwrap_or_default();
        let mut names = if target.name == "mellow" {
            let local = Group {
                name,
                kind,
                selectors: g
                    .selectors
                    .iter()
                    .copied()
                    .filter(|s| !s.starts_with("[]"))
                    .collect(),
                url: g.url,
                times: vec![],
            };
            local.members(nodes)
        } else {
            g.members(nodes)
        };
        let icon = || {
            old.iter()
                .find(|(k, v)| {
                    if target.name == "quanx" {
                        v.split(',').next().is_some_and(|s| s.trim() == name)
                    } else {
                        k.trim() == name
                    }
                })
                .and_then(|(_, v)| v.rsplit_once(','))
                .map(|(_, v)| v.trim())
                .filter(|v| v.starts_with("img-url"))
        };
        match target.name {
            "mellow" => {
                if names.is_empty() {
                    names.extend(nodes.iter().map(|n| n.name().to_owned()))
                }
                if names.is_empty() {
                    names.push("DIRECT".into())
                }
                ini.line(
                    section,
                    format!(
                        "{name}, {}, latency, interval=300, timeout=6",
                        names.join(":")
                    ),
                );
            }
            "quan" => {
                if names.is_empty() {
                    names.push("direct".into())
                }
                let mode = match kind {
                    "url-test" if names.len() > 1 => "auto".into(),
                    "load-balance" if names.len() > 1 => "balance, round-robin".into(),
                    _ => format!("static, {}", names[0]),
                };
                ini.line(
                    section,
                    STANDARD.encode(format!("{name} : {mode}\n{}\n", names.join("\n"))),
                );
            }
            "quanx" => {
                let (found, pattern) = self.selection(g, false);
                let tags: Vec<_> = found.iter().map(|r| escape_regex(&r.alias)).collect();
                if !tags.is_empty() {
                    let expression = if tags.len() == 1 {
                        format!("^{}$", tags[0])
                    } else {
                        format!("^(?:{})$", tags.join("|"))
                    };
                    names.push(format!("resource-tag-regex={expression}"));
                    names.push(format!("server-tag-regex={pattern}"));
                }
                if names.is_empty() {
                    names.push("direct".into())
                }
                let mode = if names.len() < 2 {
                    "static"
                } else {
                    match kind {
                        "url-test" => "url-latency-benchmark",
                        "fallback" => "available",
                        "load-balance" => "round-robin",
                        _ => "static",
                    }
                };
                if let Some(img) = icon() {
                    names.push(img.into())
                }
                let mut line = format!("{mode}={name}, {}", names.join(", "));
                if kind != "select" {
                    line += &format!(", check-interval={interval}");
                    if tolerance > 0 {
                        line += &format!(", tolerance={tolerance}")
                    }
                }
                ini.line(section, line)
            }
            "loon" => {
                self.loon_members(g, index, ini, &mut names);
                if names.is_empty() {
                    names.push("DIRECT".into())
                }
                if let Some(img) = icon() {
                    names.push(img.into())
                }
                let mut line = format!("{name} = {kind},{}", names.join(","));
                if kind != "select" {
                    line += &format!(",url={url},interval={interval}");
                    if kind == "load-balance" {
                        line += ",algorithm=pcc"
                    }
                    if kind == "url-test" && tolerance > 0 {
                        line += &format!(",tolerance={tolerance}")
                    }
                    if kind == "fallback" || kind == "load-balance" && timeout > 0 {
                        line += &format!(",max-timeout={timeout}")
                    }
                }
                ini.line(section, line);
            }
            _ => {
                let (found, pattern) = self.selection(g, true);
                let resource = if self.resources.len() == 1 {
                    found.first()
                } else {
                    None
                };
                if resource.is_none() {
                    if names.is_empty() {
                        names.push("DIRECT".into())
                    }
                    if names.len() == 1 {
                        let single = names[0].to_ascii_lowercase();
                        if matches!(single.as_str(), "direct" | "reject" | "reject-tinygif") {
                            ini.line("Proxy", format!("{name} = {single}"));
                            return;
                        }
                    }
                }
                let mut line = format!("{name} = {kind}");
                if !names.is_empty() {
                    line.push(',');
                    line += &names.join(",");
                }
                if let Some(r) = resource {
                    let src = &r.provider.source;
                    line += &format!(",policy-path={}", src.link.replace(',', "%2C"));
                    if !surf && let Some(n) = src.interval {
                        line += &format!(",update-interval={n}")
                    }
                    let pat = if surf && pattern != ".*" {
                        format!(".*(?:{pattern}).*")
                    } else {
                        pattern.into()
                    };
                    line += &format!(",policy-regex-filter=\"{pat}\"");
                }
                if matches!(kind, "url-test" | "fallback") || (!surf && kind == "load-balance") {
                    if surf && !url.is_empty() && !url.to_ascii_lowercase().starts_with("http://") {
                        url = "http://www.gstatic.com/generate_204";
                    }
                    if !surf || !url.is_empty() {
                        line += &format!(",url={url}")
                    }
                    line += &format!(",interval={interval}");
                    if tolerance > 0 && (!surf || kind == "url-test") {
                        line += &format!(",tolerance={tolerance}")
                    }
                    if timeout > 0 {
                        line += &format!(",timeout={timeout}")
                    }
                }
                ini.line(section, line);
            }
        }
    }
}

fn ssid(ini: &mut Ini, section: &str, g: &Group, target: &str) {
    let Some((first, rest)) = g.selectors.split_first() else {
        return;
    };
    let name = g.name;
    match target {
        "quanx" => ini.line(
            section,
            format!("ssid={name}, {}", g.selectors.join(", ").replace('=', ":")),
        ),
        "quan" => {
            let mut line = format!("{name} : wifi = {first}");
            let mut body = Vec::new();
            for field in rest.iter().flat_map(|s| s.split(',')) {
                if let Some((key, val)) = field.split_once('=')
                    && key.trim() == "celluar"
                {
                    line += &format!(", celluar = {}", val.trim())
                } else {
                    body.push(field)
                }
            }
            ini.line(
                section,
                STANDARD.encode(format!("{line}\n{}\n", body.join("\n"))),
            );
        }
        "mellow" => {}
        "loon" if rest.is_empty() => {}
        _ => ini.line(
            section,
            format!("{name} = ssid,default={first},{}", rest.join(",")),
        ),
    }
}
