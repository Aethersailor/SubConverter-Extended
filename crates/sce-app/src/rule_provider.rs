//! Preserve native client resources whenever the request allows it. Converted
//! sources are classified from their actual rules before choosing /getruleset.
use crate::{
    convert::Plan,
    rules::{self, RulePlan},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sce_config::FetchContext;
use serde_json::{Map, Value, json};
use std::{collections::HashSet, fmt::Write};

pub struct Reference {
    name: String,
    stem: String,
    url: String,
    behavior: &'static str,
    format: &'static str,
    interval: u32,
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
        let ext = match pr.format {
            "mrs" => "mrs",
            "text" => "txt",
            _ => "yaml",
        };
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
        let mut value = json!({"type":"http","behavior":pr.behavior,"url":pr.url,"path":path});
        if !pr.format.is_empty() {
            value["format"] = json!(pr.format)
        }
        if pr.interval != 0 {
            value["interval"] = json!(pr.interval)
        }
        map.insert(pr.name.clone(), value);
    }
    Ok(())
}

fn source(addr: &str) -> (&str, Option<&'static str>) {
    match addr.split_once(':') {
        Some(("clash-domain", v)) => (v, Some("domain")),
        Some(("clash-ipcidr", v)) => (v, Some("ipcidr")),
        Some(("clash-classic" | "clash-classical", v)) => (v, Some("classical")),
        Some(("surge" | "quanx", v)) => (v, None),
        _ => (addr, None),
    }
}

pub fn plan(
    p: &Plan,
    out: &mut RulePlan,
    group: &str,
    entry: &str,
    ctx: FetchContext,
) -> Result<bool, &'static str> {
    if (p.q.yes("expand") && p.target.name != "stash") || entry.starts_with("[]") {
        return Ok(false);
    }
    let (typed, options) = entry.split_once(',').unwrap_or((entry, ""));
    let mut options = options.split('|');
    let interval = options
        .next()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(86400);
    let mut no_resolve = options.clone().any(|v| v == "no-resolve");
    let (addr, native) = source(typed);
    let remote = addr.starts_with("https://") || addr.starts_with("http://");
    if p.target.name == "stash"
        && remote
        && let Some(behavior) = native
    {
        let leaf = addr
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let (stem, extension) = leaf.rsplit_once('.').unwrap_or((leaf, ""));
        let option = options.find_map(|v| v.strip_prefix("format="));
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
        let safe = if safe.is_empty() {
            "SubConverter_Rule"
        } else {
            safe
        };
        let mut name = safe.to_string();
        let mut suffix = 2;
        while out
            .references
            .iter()
            .any(|v| v.name.eq_ignore_ascii_case(&name))
        {
            name = format!("{safe}_{suffix}");
            suffix += 1;
        }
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
        if remote
            && native.is_none()
            && ((p.target.name == "surge" && p.target.surge_version >= 3)
                || matches!(p.target.name, "loon" | "quanx"))
        {
            let opts = if interval > 0 {
                format!(",update-interval={interval}")
            } else {
                String::new()
            };
            out.generated.push(format!("RULE-SET,{addr},{group}{opts}"));
            return Ok(true);
        }
        return Ok(false);
    }
    let prefix = &p.settings.managed_config_prefix;
    if prefix.is_empty() && !p.q.yes("script") {
        return Ok(false);
    }
    if !remote
        && !p
            .settings
            .resolve_local(addr, ctx)
            .is_ok_and(|f| f.is_file())
    {
        return Ok(false);
    }
    let native = native.filter(|_| remote);
    if native.is_none() && prefix.is_empty() {
        return Err("Clash script mode requires a managed_config_prefix for converted rulesets.");
    }
    let basename = addr.rsplit(['\\', '/']).next().unwrap_or_default();
    let raw = basename.rsplit_once('.').map_or(basename, |(s, _)| s);
    let stem = sce_core::decode(&raw.replace('+', " "));
    if stem.contains([',', '\n', '\r', '\0']) {
        return Err("invalid provider name");
    }
    let mut name = stem.clone();
    let mut suffix = 2;
    while out.references.iter().any(|r| r.stem == name) {
        name = format!("{stem} {suffix}");
        suffix += 1;
    }
    let mut types = Vec::new();
    if let Some(behavior) = native {
        types.push((behavior, name.clone()))
    } else if p.q.yes("classic") {
        types.push(("classical", name.clone()))
    } else {
        let mut domain = false;
        let mut ip = false;
        let lines = match rules::load(p.settings, typed, ctx, p.deadline, false) {
            Ok(lines) if lines.is_empty() => return Ok(true),
            Ok(lines) => lines,
            Err("fetch failed" | "failed response" | "empty data URL") if remote => {
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        for line in lines {
            let mut fields = line.split(',');
            match fields.next() {
                Some("DOMAIN" | "DOMAIN-SUFFIX") => domain = true,
                Some("IP-CIDR" | "IP-CIDR6") => {
                    ip = true;
                    no_resolve |= line.ends_with(",no-resolve")
                }
                Some("DOMAIN-KEYWORD") => {
                    if let Some(text) = fields.next() {
                        out.generated.push(format!("DOMAIN-KEYWORD,{text},{group}"))
                    }
                }
                _ => {}
            }
        }
        if domain {
            types.push(("domain", format!("{name} (Domain)")))
        }
        if ip {
            types.push(("ipcidr", format!("{name} (IP-CIDR)")))
        }
        if types.is_empty() {
            types.push(("classical", name.clone()))
        }
    }
    let path = addr
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let format = if native.is_none() || path.ends_with(".yaml") || path.ends_with(".yml") {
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
    for (behavior, key) in types {
        let mode = match behavior {
            "domain" => 3,
            "ipcidr" => 4,
            _ => 6,
        };
        let url = if native.is_some() {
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

// All supplied strings become quoted literals, including quotes and newlines
// inside provider and group names. No server-side script is executed here.
pub fn script(rules: &[String]) -> String {
    let mut text = String::from("def main(ctx, md):\n  host = md[\"host\"]\n");
    let mut fallback = "";
    let mut geo = Vec::new();
    for rule in rules {
        let mut fields = rule.split(',');
        let key = fields.next().unwrap_or_default();
        let value = fields.next().unwrap_or_default();
        let group = fields.next().unwrap_or_default();
        match key {
            "RULE-SET" => {
                let kind = if value.ends_with(" (Domain)") {
                    " DOMAIN"
                } else if value.ends_with(" (IP-CIDR)") {
                    " IP"
                } else {
                    ""
                };
                let label = group
                    .replace('\\', "\\\\")
                    .replace('\'', "\\'")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r");
                let _ = writeln!(
                    text,
                    "\n  if ctx.rule_providers[{}].match(md):\n    ctx.log('[Script] matched {label}{kind} rule')\n    return {}",
                    json!(value),
                    json!(group)
                );
                if !kind.is_empty() {
                    text.push_str("\n\n");
                }
            }
            "DOMAIN-KEYWORD" => {
                let _ = writeln!(
                    text,
                    "  if {} in host:\n    return {}",
                    json!(value),
                    json!(group)
                );
            }
            "GEOIP" => geo.push((value, group)),
            "MATCH" | "FINAL" => fallback = value,
            _ => {}
        }
    }
    text.push_str("\n\n\n");
    if !geo.is_empty() {
        text.push_str("  ip = md[\"dst_ip\"]\n  if ip == \"\":\n    ip = ctx.resolve_ip(host)\n");
        for (cc, g) in geo {
            let _ = writeln!(
                text,
                "  if ip != \"\" and ctx.geoip(ip) == {}:\n    return {}",
                json!(cc),
                json!(g)
            );
        }
    }
    let _ = write!(text, "  return {}", json!(fallback));
    text
}
