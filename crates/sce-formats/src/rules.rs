use crate::{
    Options,
    fields::{Fields, is_url},
    ini::Ini,
};
use sce_core::Target;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};

pub(crate) fn ini_rules(ini: &mut Ini, target: Target, rules: &[String], overwrite: bool) {
    let (section, remote) = match target.name {
        "mellow" => ("RoutingRule", None),
        "quanx" => ("filter_local", Some("filter_remote")),
        "quan" => ("TCP", None),
        "loon" => ("Rule", Some("Remote Rule")),
        _ => ("Rule", None),
    };
    let quantumult = matches!(target.name, "quan" | "quanx");
    if overwrite {
        ini.clear(section);
        if let Some(s) = remote {
            ini.clear(s);
        }
    }
    for line in rules {
        let Some((kind, rest)) = line.split_once(',') else {
            continue;
        };
        match kind {
            "RULE-SET" => {
                let mut parts = rest.split(',');
                let (Some(url), Some(group)) = (parts.next(), parts.next()) else {
                    continue;
                };
                if !is_url(url) {
                    continue;
                }
                match target.name {
                    "surge" if target.surge_version > 2 => ini.line(section, line),
                    "loon" => ini.line("Remote Rule", format!("{url},{group}")),
                    "quanx" => ini.line(
                        "filter_remote",
                        format!("{url}, tag={group}, force-policy={group}, enabled=true"),
                    ),
                    _ => {}
                }
            }
            "MATCH" => ini.line(section, format!("FINAL,{rest}")),
            "IP-CIDR6" if quantumult => {
                if target.name == "quanx" {
                    ini.line(section, format!("IP6-CIDR,{rest}"));
                }
            }
            "FINAL" | "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6"
            | "SRC-IP-CIDR" | "GEOIP" => ini.line(section, line),
            "USER-AGENT" if target.name != "surfboard" => ini.line(section, line),
            "HOST" | "HOST-SUFFIX" | "HOST-KEYWORD" if quantumult => ini.line(section, line),
            "PROCESS-NAME" | "IN-PORT" | "DEST-PORT" | "SRC-IP" if !quantumult => {
                ini.line(section, line)
            }
            "URL-REGEX" if !quantumult && target.name != "surfboard" => ini.line(section, line),
            "AND" | "OR" | "NOT" if target.name == "surge" && target.surge_version > 2 => {
                ini.line(section, line)
            }
            _ => {}
        }
    }
}

struct Match<'a> {
    field: &'static str,
    value: Value,
    outbound: &'a str,
    source: bool,
}
fn criterion<'a>(line: &'a str, sets: &mut BTreeSet<(&'static str, String)>) -> Option<Match<'a>> {
    let (kind, rest) = line.split_once(',')?;
    let (value, outbound) = rest
        .strip_suffix(",no-resolve")
        .unwrap_or(rest)
        .rsplit_once(',')?;
    let kind = kind.trim().to_ascii_uppercase();
    let kind = kind.as_str();
    let mut value = if matches!(
        kind,
        "DOMAIN-REGEX" | "INBOUND" | "PROCESS-NAME" | "PROCESS-PATH" | "PACKAGE-NAME" | "USER"
    ) {
        value.trim().to_owned()
    } else {
        value.trim().to_ascii_lowercase()
    };
    let mut source = false;
    let field = match kind {
        "DOMAIN" => "domain",
        "DOMAIN-SUFFIX" => "domain_suffix",
        "DOMAIN-KEYWORD" => "domain_keyword",
        "DOMAIN-REGEX" => "domain_regex",
        "IP-CIDR" | "IP-CIDR6" => "ip_cidr",
        "SRC-IP-CIDR" => "source_ip_cidr",
        "IP-VERSION" if matches!(value.as_str(), "4" | "6") => "ip_version",
        "INBOUND" => "inbound",
        "PROTOCOL" => "protocol",
        "NETWORK" => "network",
        "PROCESS-NAME" => "process_name",
        "PROCESS-PATH" => "process_path",
        "PACKAGE-NAME" => "package_name",
        "PORT" => "port",
        "SRC-PORT" => "source_port",
        "USER-ID" => "user_id",
        "PORT-RANGE" => "port_range",
        "SRC-PORT-RANGE" => "source_port_range",
        "USER" => "auth_user",
        "GEOIP" if value == "private" => "ip_is_private",
        "SRC-GEOIP" if value == "private" => "source_ip_is_private",
        "GEOIP" | "SRC-GEOIP" | "GEOSITE" => {
            if !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._@!+-".contains(&b))
            {
                return None;
            }
            let family = if kind == "GEOSITE" {
                "geosite"
            } else {
                "geoip"
            };
            source = kind == "SRC-GEOIP";
            sets.insert((family, value.clone()));
            value = format!("{family}-{value}");
            "rule_set"
        }
        _ => return None,
    };
    let value = match field {
        "ip_is_private" | "source_ip_is_private" => true.into(),
        "port" | "source_port" => value.parse::<u16>().ok()?.into(),
        "user_id" | "ip_version" => value.parse::<u32>().ok()?.into(),
        _ => value.into(),
    };
    Some(Match {
        field,
        value,
        outbound,
        source,
    })
}
pub(crate) fn singbox(json: &mut Value, lines: &[String], opt: &Options) {
    let client = json["route"]["default_http_client"]
        .as_str()
        .unwrap_or_else(|| json["http_clients"][0].s("tag"))
        .to_owned();
    if !json["route"].is_object() {
        json["route"] = json!({});
    }
    let route = &mut json["route"];
    let mut rules = route["rules"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    if opt.overwrite_original_rules {
        rules.retain(|r| {
            matches!(
                r.s("action"),
                "sniff" | "hijack-dns" | "resolve" | "route-options"
            )
        });
    }
    if opt.singbox_add_clash_modes {
        for mode in ["Global", "Direct"] {
            rules.push(
                json!({"clash_mode":mode,"action":"route","outbound":mode.to_ascii_uppercase()}),
            );
        }
    }
    let mut sets = BTreeSet::new();
    let mut final_dest = "";
    // Inputs are already flattened by the ruleset loader. Combine only
    // adjacent matches with equal routing semantics to keep first-match order.
    let mut matches = lines
        .iter()
        .filter_map(|line| {
            if let Some(dest) = line
                .strip_prefix("MATCH,")
                .or_else(|| line.strip_prefix("FINAL,"))
            {
                final_dest = dest;
                None
            } else {
                criterion(line, &mut sets)
            }
        })
        .peekable();
    while let Some(m) = matches.next() {
        let mut seen = HashSet::new();
        seen.insert(m.value.clone());
        let mut values = vec![m.value];
        while let Some(next) = matches.next_if(|item| {
            item.field == m.field && item.source == m.source && item.outbound == m.outbound
        }) {
            if seen.insert(next.value.clone()) {
                values.push(next.value);
            }
        }
        let mut rule = json!({});
        rule[m.field] = if values.len() == 1 && !values[0].is_string() {
            values.remove(0)
        } else {
            Value::Array(values)
        };
        if m.source {
            rule["rule_set_ip_cidr_match_source"] = true.into();
        }
        rule["action"] = "route".into();
        rule["outbound"] = m.outbound.into();
        rules.push(rule);
    }
    let mut resources = route["rule_set"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    let mut existing = HashSet::new();
    for set in &mut resources {
        existing.insert(set.s("tag").to_owned());
        if !client.is_empty() && set.s("type") == "remote" {
            if let Some(map) = set.as_object_mut() {
                map.shift_remove("download_detour");
            }
            set["http_client"] = client.clone().into();
        }
    }
    for family in ["geosite", "geoip"] {
        for (_, code) in sets.iter().filter(|(f, _)| *f == family) {
            let tag = format!("{family}-{code}");
            if !existing.insert(tag.clone()) {
                continue;
            }
            let url = format!(
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/{family}/{code}.srs"
            );
            let mut item = json!({"type":"remote","tag":tag,"format":"binary","url":url});
            if client.is_empty() {
                item["download_detour"] = "DIRECT".into();
            } else {
                item["http_client"] = client.clone().into();
            }
            resources.push(item);
        }
    }
    route["rules"] = Value::Array(rules);
    route["rule_set"] = Value::Array(resources);
    if !route["final"].is_string() || opt.overwrite_original_rules || !final_dest.is_empty() {
        route["final"] = final_dest.into();
    }
}
