use crate::{
    Options,
    fields::{Fields, is_url},
    ini::Ini,
};
use sce_core::Target;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// True when a rule read from a file can be emitted by this INI target.
/// Explicit [] rules use the user's spelling and bypass this filter.
pub fn ini_supported(target: Target, kind: &str) -> bool {
    ini_source_supported(target, kind, false)
}

/// v1 expanded rules by prefix except for Surge 3+ classical payloads.
/// The latter carry no policy and may contain commas inside a regex.
pub fn ini_source_supported(target: Target, kind: &str, classical: bool) -> bool {
    let modern_surge = target.name == "surge" && target.surge_version > 2;
    let accepts = |types: &[&str]| {
        if classical && modern_surge {
            types.contains(&kind)
        } else {
            types.iter().any(|ty| kind.starts_with(ty))
        }
    };
    if target.name == "quan" && kind.starts_with("IP-CIDR6") {
        return false;
    }
    if accepts(&[
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "IP-CIDR",
        "SRC-IP-CIDR",
        "GEOIP",
        "MATCH",
        "FINAL",
    ]) {
        return true;
    }
    if matches!(target.name, "quan" | "quanx") {
        return accepts(&["USER-AGENT", "HOST"]);
    }
    accepts(&["IP-CIDR6", "PROCESS-NAME", "IN-PORT", "DEST-PORT", "SRC-IP"])
        || target.name != "surfboard" && accepts(&["USER-AGENT", "URL-REGEX"])
        || modern_surge && accepts(&["AND", "OR", "NOT"])
}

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
        if line.contains(['\r', '\n', '\0']) {
            continue;
        }
        if let Some(literal) = line.strip_prefix("[]") {
            ini.line(section, literal);
            continue;
        }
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
                    "quanx" => {
                        let policy = if parts.next().is_some_and(|v| v.starts_with("force-policy="))
                        {
                            format!(", force-policy={group}")
                        } else {
                            String::new()
                        };
                        ini.line(
                            "filter_remote",
                            format!("{url}, tag={group}{policy}, enabled=true"),
                        );
                    }
                    _ => {}
                }
            }
            "IP-CIDR6" if quantumult => {
                if target.name == "quanx" {
                    ini.line(section, format!("IP6-CIDR,{rest}"));
                }
            }
            _ if ini_supported(target, kind) => ini.line(section, line),
            _ => {}
        }
    }
}

struct Match {
    field: &'static str,
    value: String,
    source: bool,
}
fn criterion(
    kind: &str,
    value: &str,
    sets: &mut BTreeSet<(&'static str, String)>,
) -> Option<Match> {
    let mut value = if matches!(
        kind,
        "DOMAIN-REGEX" | "INBOUND" | "PROCESS-NAME" | "PROCESS-PATH" | "PACKAGE-NAME" | "USER"
    ) {
        value.trim_ascii_end().to_owned()
    } else {
        value.trim_ascii_end().to_ascii_lowercase()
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
    Some(Match {
        field,
        value,
        source,
    })
}

fn rule_value(field: &str, value: String) -> Option<Value> {
    Some(match field {
        "ip_is_private" | "source_ip_is_private" => true.into(),
        "port" | "source_port" | "user_id" if value.starts_with('+') => return None,
        "port" | "source_port" => value.parse::<u16>().ok()?.into(),
        "user_id" | "ip_version" => value.parse::<u32>().ok()?.into(),
        _ => value.into(),
    })
}

/// Each source has one outbound. The quota counts distinct matches per
/// source and the first FINAL. Statistics count all valid input entries.
#[derive(Default)]
pub struct SingBoxRules {
    rules: Vec<Value>,
    sets: BTreeSet<(&'static str, String)>,
    final_dest: String,
    generated: usize,
    accepted: usize,
}

impl SingBoxRules {
    pub fn accepted(&self) -> usize {
        self.accepted
    }

    pub fn generated(&self) -> usize {
        self.generated
    }

    pub fn append<'a>(
        &mut self,
        outbound: &str,
        lines: impl IntoIterator<Item = &'a str>,
        limit: usize,
    ) {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        let mut seen = HashSet::new();
        for line in lines {
            if limit != 0 && self.generated >= limit {
                break;
            }
            let mut fields = line.split(',');
            let kind = fields
                .next()
                .unwrap_or_default()
                .trim_ascii_end()
                .to_ascii_uppercase();
            if matches!(kind.as_str(), "MATCH" | "FINAL") {
                self.generated += usize::from(self.final_dest.is_empty());
                self.accepted += 1;
                outbound.clone_into(&mut self.final_dest);
                continue;
            }
            let Some(value) = fields.next() else { continue };
            let Some(m) = criterion(&kind, value, &mut self.sets) else {
                continue;
            };
            let key = (m.field, m.source);
            // Compare the normalized spelling before converting to a JSON number.
            let Some(value) = rule_value(m.field, m.value.clone()) else {
                continue;
            };
            self.accepted += 1;
            if seen.insert((key, m.value)) {
                groups.entry(key).or_default().push(value);
                self.generated += 1;
            }
        }
        // Preserve source order. Within one source sort fields and retain
        // the original encounter order of distinct values.
        for ((field, from_source), mut values) in groups {
            let mut rule = json!({});
            rule[field] = if values.len() == 1 && !values[0].is_string() {
                values.remove(0)
            } else {
                Value::Array(values)
            };
            if from_source {
                rule["rule_set_ip_cidr_match_source"] = true.into();
            }
            rule["action"] = "route".into();
            rule["outbound"] = outbound.into();
            self.rules.push(rule);
        }
    }

    // The public export helper also accepts preformatted rules without
    // source metadata. Keep adjacent rules for the same outbound together.
    fn from_lines(lines: &[String]) -> Self {
        let mut result = Self::default();
        let mut items = lines
            .iter()
            .filter_map(|line| {
                line.strip_suffix(",no-resolve")
                    .unwrap_or(line)
                    .rsplit_once(',')
            })
            .peekable();
        while let Some(group) = items.peek().map(|(_, group)| *group) {
            let source =
                std::iter::from_fn(|| items.next_if(|(_, g)| *g == group).map(|(rule, _)| rule));
            result.append(group, source, 0);
        }
        result
    }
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
    let fallback;
    let generated = if let Some(rules) = opt.singbox_rules {
        rules
    } else {
        fallback = SingBoxRules::from_lines(lines);
        &fallback
    };
    rules.extend_from_slice(&generated.rules);
    let final_dest = generated.final_dest.as_str();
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
        for (_, code) in generated.sets.iter().filter(|(f, _)| *f == family) {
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
