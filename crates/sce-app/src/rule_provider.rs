//! Preserve native client resources whenever the request allows it. Converted
//! sources are classified from their actual rules before choosing /getruleset.
use crate::{
    convert::Plan,
    rules::{Format, RulePlan, Source},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
};

pub struct Reference {
    name: String,
    stem: String,
    url: String,
    behavior: &'static str,
    format: &'static str,
    interval: i32,
    fingerprint: u64,
}
fn filename(stem: &str) -> String {
    let mut clean = String::new();
    let mut gap = false;
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() || ".-_".contains(c) {
            if gap && !clean.is_empty() {
                clean.push('_')
            }
            clean.push(c);
            gap = false;
        } else {
            gap = true
        }
    }
    let clean = clean.trim_matches(['.', '-', '_']);
    let clean = clean[..clean.len().min(64)].trim_end_matches(['.', '-', '_']);
    if clean.is_empty() {
        "provider".to_owned()
    } else {
        clean.to_owned()
    }
}
fn normalized(v: &str) -> String {
    v.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn extension(format: &str) -> &'static str {
    match format {
        "mrs" => "mrs",
        "text" => "txt",
        _ => "yaml",
    }
}

const OLD_RULE: &str = "SubConverter_Rule";

fn stash_name(stem: &str, mut available: impl FnMut(&str) -> bool) -> String {
    let mut name = stem.to_owned();
    let mut suffix = 2;
    while !available(&name) {
        name = format!("{stem}_{suffix}");
        suffix += 1;
    }
    name
}

// Rules can contain nested RULE-SET expressions. Only the provider field
// is a reference, even if the same name occurs in the policy or a regex.
fn rename_stash_rules(text: &mut String, aliases: &HashMap<String, &str>) {
    let mut edits = Vec::new();
    let mut start = 0;
    for part in text.split('(') {
        if let Some((kind, rest)) = part.split_once(',')
            && kind.trim().eq_ignore_ascii_case("RULE-SET")
        {
            let name = rest.split([',', ')']).next().unwrap_or_default().trim();
            if let Some(new) = aliases.get(name) {
                let pos = start + kind.len() + 1 + rest.len() - rest.trim_start().len();
                edits.push((pos..pos + name.len(), new));
            }
        }
        start += part.len() + 1;
    }
    for (range, new) in edits.into_iter().rev() {
        text.replace_range(range, new);
    }
}

pub(crate) fn resolve_stash_names(root: &mut Map<String, Value>, rules: &mut RulePlan) {
    if !rules.references.iter().any(|pr| pr.stem.is_empty()) {
        return;
    }
    let base = root.get("rule-providers").and_then(Value::as_object);
    let mut names: HashSet<_> = rules
        .references
        .iter()
        .filter(|pr| !pr.stem.is_empty())
        .map(|pr| pr.name.to_ascii_lowercase())
        .collect();
    let mut paths = HashSet::new();
    if let Some(base) = base {
        for (name, value) in base {
            names.insert(name.to_ascii_lowercase());
            if let Some(path) = value["path"].as_str() {
                paths.insert(normalized(path));
            }
        }
    }
    // Only plan() creates RULE-SET lines for Stash. Its empty provider
    // fields are placeholders for names that depend on the chosen base.
    let mut pending = rules
        .generated
        .iter_mut()
        .filter(|s| s.starts_with("RULE-SET,,"));
    for pr in rules.references.iter_mut().filter(|pr| pr.stem.is_empty()) {
        let ext = extension(pr.format);
        pr.name = stash_name("SCE_Rule", |name| {
            let key = name.to_ascii_lowercase();
            !paths.contains(&format!("rules/{key}.{ext}")) && names.insert(key)
        });
        pending
            .next()
            .expect("anonymous Stash rule")
            .insert_str("RULE-SET,".len(), &pr.name);
    }
    // Replay v1 source order only for templates with old references.
    // Existing definitions, including real filenames, own their names.
    let inherited: HashSet<_> = base
        .into_iter()
        .flat_map(|map| map.keys().cloned())
        .collect();
    let aliases = std::cell::LazyCell::new(|| {
        let mut used = HashSet::new();
        let defined: HashSet<_> = rules
            .references
            .iter()
            .map(|pr| pr.name.as_str())
            .chain(inherited.iter().map(String::as_str))
            .collect();
        let mut map = HashMap::new();
        for pr in &rules.references {
            let stem = if pr.stem.is_empty() {
                OLD_RULE
            } else {
                &pr.stem
            };
            let old = stash_name(stem, |s| used.insert(s.to_ascii_lowercase()));
            if !defined.contains(old.as_str()) {
                map.insert(old, pr.name.as_str());
            }
        }
        map
    });
    let rewrite = |items: &mut Value| {
        if let Value::Array(items) = items {
            for item in items {
                if let Value::String(line) = item
                    && line
                        .as_bytes()
                        .windows(OLD_RULE.len())
                        .any(|s| s.eq_ignore_ascii_case(OLD_RULE.as_bytes()))
                {
                    rename_stash_rules(line, &aliases);
                }
            }
        }
    };
    if let Some(items) = root.get_mut("rules") {
        rewrite(items);
    }
    if let Some(Value::Object(sub)) = root.get_mut("sub-rules") {
        sub.values_mut().for_each(rewrite);
    }
}

// Only the exact template resource may inherit credentials. Another path
// on the same origin can still need the same client identity or encoding.
fn retain_provider_settings(value: &mut Value, url: &str) {
    let Some(fields) = value.as_object_mut() else {
        *value = json!({});
        return;
    };
    let previous = fields.get("url").and_then(Value::as_str);
    if fields.is_empty() || previous == Some(url) {
        return;
    }
    let same_origin = previous
        .and_then(|s| url::Url::parse(s).ok())
        .zip(url::Url::parse(url).ok())
        .is_some_and(|(a, b)| matches!(a.scheme(), "http" | "https") && a.origin() == b.origin());
    fields.retain(|key, item| match key.as_str() {
        "proxy" | "interval" | "format" => true,
        "header" if same_origin => item.as_object_mut().is_some_and(|headers| {
            headers.retain(|name, _| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "accept"
                        | "accept-encoding"
                        | "accept-language"
                        | "cache-control"
                        | "pragma"
                        | "user-agent"
                )
            });
            !headers.is_empty()
        }),
        _ => false,
    });
}

pub fn apply(
    root: &mut Map<String, Value>,
    items: &[Reference],
    stash: bool,
) -> Result<(), String> {
    if items.is_empty() {
        return Ok(());
    }
    let map = root.entry("rule-providers").or_insert_with(|| json!({}));
    if map.is_null() {
        *map = json!({})
    }
    let map = map.as_object_mut().ok_or("invalid rule-providers")?;
    let mut used: HashSet<_> = map
        .values()
        .filter_map(|v| v["path"].as_str().map(normalized))
        .collect();
    for pr in items {
        let base = filename(&pr.stem);
        let ext = extension(pr.format);
        if stash {
            let path = format!("./rules/{}.{ext}", pr.name);
            if !used.insert(normalized(&path))
                || map.keys().any(|v| v.eq_ignore_ascii_case(&pr.name))
            {
                return Err("conflicting Stash rule-provider name or path".into());
            }
            let mut value =
                json!({"behavior":pr.behavior,"format":pr.format,"url":pr.url,"path":path});
            if pr.interval > 0 {
                value["interval"] = json!(pr.interval)
            }
            map.insert(pr.name.clone(), value);
            continue;
        }
        let mut num = 1;
        let path = loop {
            let suffix = if num == 1 {
                String::new()
            } else {
                format!("-{num}")
            };
            let path = format!(
                "./providers/{base}{suffix}-{}-{:016x}.{ext}",
                pr.behavior, pr.fingerprint
            );
            if used.insert(normalized(&path)) {
                break path;
            }
            num += 1;
        };
        let value = map.entry(&pr.name).or_insert_with(|| json!({}));
        retain_provider_settings(value, &pr.url);
        value["type"] = json!("http");
        value["behavior"] = json!(pr.behavior);
        value["url"] = json!(pr.url);
        value["path"] = json!(path);
        if !pr.format.is_empty() {
            value["format"] = json!(pr.format)
        }
        if pr.interval != 0 {
            value["interval"] = json!(pr.interval)
        }
    }
    Ok(())
}

// For INI clients expand disables the conversion service, while native
// remote resources continue to be consumed by the client itself.
fn ini_reference(p: &Plan, group: &str, source: &Source) -> Option<String> {
    let remote = source.remote();
    let prefix = &p.settings.managed_config_prefix;
    let managed = !p.q.yes("expand") && !prefix.is_empty() && (remote || source.local());
    let convert = |mode: u8| {
        format!(
            "{prefix}/getruleset?type={mode}&url={}",
            URL_SAFE_NO_PAD.encode(source.typed)
        )
    };
    let addr = source.addr;
    match p.target.name {
        "surge" if p.target.surge_version > 2 => {
            let url = if remote && source.format == Format::Surge {
                addr.to_owned()
            } else if managed {
                convert(1)
            } else {
                return None;
            };
            let mut rule = format!("RULE-SET,{url},{group}");
            if source.interval != 0 {
                let _ = write!(rule, ",update-interval={}", source.interval);
            }
            Some(rule)
        }
        "quanx" if remote && source.format == Format::QuanX => {
            Some(format!("RULE-SET,{addr},{group},force-policy={group}"))
        }
        "quanx" if managed => Some(format!(
            "RULE-SET,{}&group={},{group}",
            convert(2),
            URL_SAFE_NO_PAD.encode(group)
        )),
        "loon" if remote => Some(format!("RULE-SET,{addr},{group}")),
        "loon" if managed => Some(format!("RULE-SET,{},{group}", convert(1))),
        _ => None,
    }
}

fn stash_provider<'a>(source: &'a Source) -> Option<(&'static str, &'a str, &'a str)> {
    let behavior = source.format.behavior()?;
    let leaf = source.path().rsplit('/').next().unwrap_or_default();
    let (stem, extension) = leaf.rsplit_once('.').unwrap_or((leaf, ""));
    if source.stash_format.is_none()
        && !matches!(
            extension.to_ascii_lowercase().as_str(),
            "mrs" | "yaml" | "yml"
        )
    {
        return None;
    }
    Some((behavior, stem, extension))
}

fn expand_clash(p: &Plan) -> bool {
    p.q.yes("expand") || p.settings.managed_config_prefix.is_empty() && !p.q.yes("script")
}

// Only start work that plan() or the subsequent inline conversion will read.
pub(crate) fn needs_download(p: &Plan, group: &str, source: &Source) -> bool {
    if !source.remote() || source.preloaded.is_some() {
        return false;
    }
    if p.target.mihomo() {
        return expand_clash(p)
            || source.format.behavior().is_none()
                && !p.q.yes("classic")
                && !p.settings.managed_config_prefix.is_empty();
    }
    if p.target.name == "stash" {
        return stash_provider(source).is_none();
    }
    ini_reference(p, group, source).is_none()
}

pub fn plan(
    p: &Plan,
    out: &mut RulePlan,
    group: &str,
    source: &Source,
) -> Result<bool, &'static str> {
    let addr = source.addr;
    let typed = source.typed;
    let remote = source.remote();
    let native = source.format.behavior();
    let interval = source.interval;
    let mut no_resolve = source.no_resolve && source.format == Format::IpCidr;
    if p.target.name == "stash"
        && remote
        && let Some((behavior, stem, extension)) = stash_provider(source)
    {
        let option = source.stash_format.as_deref();
        if group.is_empty()
            || group.trim() != group
            || group.contains(',')
            || group.chars().any(char::is_control)
            || addr.trim() != addr
            || addr.chars().any(char::is_control)
        {
            return Err("Invalid Stash rule-provider name or URL.");
        }
        let format = match option.unwrap_or(extension).to_ascii_lowercase().as_str() {
            "mrs" if behavior != "classical" => "mrs",
            "yaml" | "yml" => "yaml",
            "text" if option.is_some() => "text",
            _ => return Err("unsupported Stash rule-provider format"),
        };
        let mut safe = String::new();
        for c in stem.chars() {
            if safe.len() == 48 {
                break;
            }
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                safe.push(c)
            } else if !safe.is_empty() && !safe.ends_with('_') {
                safe.push('_')
            }
        }
        let safe = safe.trim_end_matches('_');
        // Resolve empty stems after reserving every real filename.
        let name = if safe.is_empty() {
            String::new()
        } else {
            stash_name(safe, |name| {
                !out.references
                    .iter()
                    .any(|v| v.name.eq_ignore_ascii_case(name))
            })
        };
        let tail = if no_resolve && behavior == "ipcidr" {
            ",no-resolve"
        } else {
            ""
        };
        out.generated.push(format!("RULE-SET,{name},{group}{tail}"));
        out.references.push(Reference {
            name,
            stem: safe.to_owned(),
            url: addr.to_owned(),
            behavior,
            format,
            interval,
            fingerprint: 0,
        });
        return Ok(true);
    }
    if !p.target.mihomo() {
        if let Some(rule) = ini_reference(p, group, source) {
            out.generated.push(rule);
            return Ok(true);
        }
        return Ok(false);
    }
    let prefix = &p.settings.managed_config_prefix;
    if expand_clash(p) {
        return Ok(false);
    }
    if !remote && !source.local() {
        return Ok(false);
    }
    // A local rule file cannot be fetched as a native HTTP provider.
    // Keep its behavior and name, serving the converted YAML via /getruleset.
    let direct = remote && native.is_some();
    if !direct && prefix.is_empty() {
        return Err("Clash script mode requires a managed_config_prefix for converted rulesets.");
    }
    let basename = addr.rsplit(['\\', '/']).next().unwrap_or_default();
    let raw = basename.rsplit_once('.').map_or(basename, |(s, _)| s);
    // A decoded comma would split a RULE-SET reference into extra fields.
    let stem = sce_core::decode(&raw.replace('+', " ")).replace(',', "%2C");
    if stem.contains(['\n', '\r', '\0']) {
        return Err("invalid provider name");
    }
    let limit = p.settings.max_allowed_rules;
    let limited = !p.q.yes("script") && limit != 0;
    let mut types = Vec::new();
    let mut keywords = Vec::new();
    if let Some(behavior) = native {
        types.push((behavior, ""))
    } else if p.q.yes("classic") {
        types.push(("classical", ""))
    } else {
        let mut domain = false;
        let mut ip = false;
        let lines = match source.load(p.settings, p.target, p.deadline) {
            Ok(lines) if lines.is_empty() => return Ok(true),
            Ok(lines) => lines,
            Err("fetch failed" | "failed response" | "empty data URL") if remote => {
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        // Domain/ipcidr providers cannot express a process, port, logical
        // condition, etc. Preserve the complete source in its original
        // order rather than silently dropping these rules from mixed lists.
        let classical = lines.iter().any(|line| {
            line.split_once(',').is_some_and(|(kind, _)| {
                !matches!(
                    kind,
                    "DOMAIN"
                        | "DOMAIN-SUFFIX"
                        | "DOMAIN-KEYWORD"
                        | "IP-CIDR"
                        | "IP-CIDR6"
                        | "RULE-SET"
                        | "SUB-RULE"
                        | "MATCH"
                        | "FINAL"
                ) && crate::rules::exportable(kind, 6)
            })
        });
        if classical {
            types.push(("classical", ""));
        } else {
            for line in lines {
                if limited && out.generated.len() >= limit {
                    return Ok(true);
                }
                let mut fields = line.split(',');
                match fields.next() {
                    Some("DOMAIN" | "DOMAIN-SUFFIX") => domain = true,
                    Some("IP-CIDR" | "IP-CIDR6") => {
                        if !ip {
                            no_resolve = line.ends_with(",no-resolve")
                        }
                        ip = true;
                    }
                    Some("DOMAIN-KEYWORD") => {
                        if let Some(text) = fields.next() {
                            if p.q.yes("script") {
                                keywords.push(literal(text.trim()));
                            } else {
                                let option =
                                    fields.next().map(|s| format!(",{s}")).unwrap_or_default();
                                out.generated
                                    .push(format!("DOMAIN-KEYWORD,{},{group}{option}", text.trim()))
                            }
                        }
                    }
                    _ => {}
                }
            }
            if domain {
                types.push(("domain", " (Domain)"))
            }
            if ip {
                types.push(("ipcidr", " (IP-CIDR)"))
            }
            if types.is_empty() {
                types.push(("classical", ""))
            }
        }
    }
    // Compare the final keys too: a literal "foo (Domain)" can collide
    // with a split provider from "foo". Reserve names before writing either
    // script references or RULE-SET lines.
    let mut name = stem.clone();
    let mut suffix = 2;
    while out.references.iter().any(|r| {
        r.stem == name
            || r.name
                .strip_prefix(&name)
                .is_some_and(|tail| types.iter().any(|(_, label)| *label == tail))
    }) {
        name = format!("{stem} {suffix}");
        suffix += 1;
    }
    let types: Vec<_> = types
        .into_iter()
        .map(|(behavior, label)| (behavior, format!("{name}{label}")))
        .collect();
    let path = addr
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let format = if !direct || path.ends_with(".yaml") || path.ends_with(".yml") {
        "yaml"
    } else if path.ends_with(".mrs") {
        "mrs"
    } else if path.ends_with(".txt") {
        "text"
    } else {
        ""
    };
    let fingerprint = addr.bytes().fold(0xcbf29ce484222325u64, |hash, c| {
        (hash ^ (c as i8 as u64)).wrapping_mul(0x100000001b3)
    });
    if p.q.yes("script") {
        let mut script = ScriptGroup {
            group: group.to_owned(),
            keywords,
            ..ScriptGroup::default()
        };
        for (behavior, key) in &types {
            if key == &name {
                script.name = Some(key.clone())
            } else if *behavior == "domain" {
                script.domain = Some(key.clone())
            } else if *behavior == "ipcidr" {
                script.ipcidr = Some(key.clone())
            }
        }
        out.script_groups.push(script);
    }
    for (behavior, key) in types {
        // A domain and an IP provider each consume one slot. Never install
        // an extra provider after its reference has been truncated.
        if limited && out.generated.len() >= limit {
            break;
        }
        let mode = match behavior {
            "domain" => 3,
            "ipcidr" => 4,
            _ => 6,
        };
        let url = if direct {
            addr.to_owned()
        } else {
            format!(
                "{prefix}/getruleset?type={mode}&url={}",
                URL_SAFE_NO_PAD.encode(typed)
            )
        };
        out.references.push(Reference {
            name: key.clone(),
            stem: name.clone(),
            url,
            format,
            interval,
            behavior,
            fingerprint,
        });
        let option = if no_resolve && behavior == "ipcidr" {
            ",no-resolve"
        } else {
            ""
        };
        out.generated
            .push(format!("RULE-SET,{key},{group}{option}"));
    }
    Ok(true)
}

// Preserve each converted source as one decision in the script. Its domain
// provider precedes its keywords, followed by its IP provider.
#[derive(Default)]
pub struct ScriptGroup {
    group: String,
    name: Option<String>,
    domain: Option<String>,
    ipcidr: Option<String>,
    keywords: Vec<String>,
}

fn escape(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' | '\'' | '"' => {
                out.push('\\');
                out.push(c)
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}
fn literal(value: &str) -> String {
    format!("\"{}\"", escape(value))
}

pub fn script(plan: &RulePlan) -> String {
    let mut text = String::from("def main(ctx, md):\n  host = md[\"host\"]\n");
    for source in &plan.script_groups {
        let group = escape(&source.group);
        let provider = |text: &mut String, key: &str, kind: &str| {
            let _ = write!(
                text,
                "  if ctx.rule_providers[{}].match(md):\n    ctx.log('[Script] matched {group}{kind} rule')\n    return \"{group}\"",
                literal(key)
            );
        };
        text.push('\n');
        if let Some(name) = &source.name {
            provider(&mut text, name, "");
        } else {
            if let Some(key) = &source.domain {
                provider(&mut text, key, " DOMAIN")
            }
            text.push('\n');
            if !source.keywords.is_empty() {
                let _ = write!(
                    text,
                    "  keywords = [{}]\n  for keyword in keywords:\n    if keyword in host:\n      ctx.log('[Script] matched {group} DOMAIN-KEYWORD rule')\n      return \"{group}\"",
                    source.keywords.join(",")
                );
            }
            text.push('\n');
            if let Some(key) = &source.ipcidr {
                provider(&mut text, key, " IP")
            }
        }
        text.push('\n');
    }
    let mut fallback = String::new();
    let mut geo = Vec::new();
    for rule in &plan.generated {
        let mut fields = rule.split(',');
        match (fields.next(), fields.next(), fields.next()) {
            (Some("GEOIP"), Some(cc), Some(group)) => {
                geo.push(format!("{}: {}", literal(cc), literal(group)))
            }
            (Some("MATCH" | "FINAL"), Some(group), _) => fallback = escape(group),
            _ => {}
        }
    }
    text.push_str("\n\n");
    if !geo.is_empty() {
        let _ = write!(
            text,
            "  geoips = {{ {} }}\n  ip = md[\"dst_ip\"]\n  if ip == \"\":\n    ip = ctx.resolve_ip(host)\n    if ip == \"\":\n      ctx.log('[Script] dns lookup error use {fallback}')\n      return \"{fallback}\"\n  for key in geoips:\n    if ctx.geoip(ip) == key:\n      return geoips[key]",
            geo.join(",")
        );
    }
    let _ = write!(text, "\n  return \"{fallback}\"");
    text
}
