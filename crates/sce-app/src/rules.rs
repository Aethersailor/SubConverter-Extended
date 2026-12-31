mod cache;
mod external;
pub use external::external;
mod source;

use crate::server::Reply;
pub use cache::{on_reload, parallelism, preload, preloaded};
use sce_config::{FetchContext, Settings};
use sce_core::{Query, decode_base64};
pub use source::{Format, Source};
use source::{Output, Parsed};
use std::fmt::Write;
use std::time::Instant;

const BAD: &str = "Invalid request: missing or invalid ruleset parameters.\n无效请求：规则集参数缺失或无效。\nRequired: url and type=1..6; group is required when type=2.\n必须提供 url 和 type=1..6；当 type=2 时还必须提供 group。";
const EMPTY: &str = "Invalid request: no valid rules were found in the supplied ruleset source.\n无效请求：提供的规则集来源中未找到有效规则。\nPlease check whether the URL is reachable and the ruleset type matches the content.\n请检查链接是否可访问，以及规则集类型是否与内容匹配。";

fn decoded(v: &str) -> String {
    decode_base64(v)
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

// Configured providers also allow an empty interval followed by options.
pub fn split_source(item: &str) -> (&str, &str) {
    if item.starts_with("[]") {
        return (item, "");
    }
    if !is_data_source(item) {
        return item.rsplit_once(',').unwrap_or((item, ""));
    }
    split_interval(item)
}

fn is_data_source(item: &str) -> bool {
    item.starts_with("data:")
        || item
            .split_once(':')
            .is_some_and(|(_, url)| url.starts_with("data:"))
}

// Legacy links append a decimal interval to the encoded source. Preserve
// literal commas in a raw rule such as data:text/plain,DEST-PORT,443.
fn split_interval(item: &str) -> (&str, &str) {
    if item.starts_with("[]") {
        return (item, "");
    }
    let Some((source, options)) = item.rsplit_once(',') else {
        return (item, "");
    };
    let interval = options.split('|').next().unwrap_or_default().trim();
    if interval.parse::<u32>().is_err() {
        return (item, "");
    }
    if is_data_source(item) {
        let Some((meta, body)) = source.split_once(',') else {
            return (item, "");
        };
        let encoded = body.contains("%2C") || body.contains("%2c");
        if !meta.ends_with(";base64") && (!encoded || body.contains(',')) {
            return (item, "");
        }
    }
    (source, options)
}

const BASIC: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-CIDR6",
];
fn types(mode: u8) -> &'static [&'static str] {
    match mode {
        1 => &[
            "USER-AGENT",
            "URL-REGEX",
            "AND",
            "OR",
            "NOT",
            "PROCESS-NAME",
            "IN-PORT",
            "DEST-PORT",
            "SRC-IP",
        ],
        2 => &["USER-AGENT", "HOST", "HOST-SUFFIX", "HOST-KEYWORD"],
        6 => &[
            "SRC-PORT",
            "DST-PORT",
            "PROCESS-NAME",
            "DOMAIN-REGEX",
            "GEOSITE",
            "IP-SUFFIX",
            "IP-ASN",
            "SRC-GEOIP",
            "SRC-IP-ASN",
            "SRC-IP-SUFFIX",
            "IN-PORT",
            "IN-TYPE",
            "IN-USER",
            "IN-NAME",
            "PROCESS-PATH-REGEX",
            "PROCESS-PATH",
            "PROCESS-NAME-REGEX",
            "UID",
            "NETWORK",
            "DSCP",
            "SUB-RULE",
            "RULE-SET",
            "AND",
            "OR",
            "NOT",
        ],
        _ => &[],
    }
}

pub fn allowed(kind: &str, mode: u8) -> bool {
    BASIC.contains(&kind) || types(mode).contains(&kind)
}

// /getruleset and expanded Clash rules preserve extensions of known
// prefixes. Explicit ruleprepend/ruleappend validation remains exact.
pub(crate) fn exportable(kind: &str, mode: u8) -> bool {
    if !matches!(mode, 1 | 2 | 6) {
        return allowed(kind, mode);
    }
    BASIC
        .iter()
        .chain(types(mode))
        .any(|key| kind.starts_with(key))
}

fn strip_comment(line: &str, raw: bool) -> &str {
    if !line.as_bytes().contains(&b'/') {
        return line;
    }
    let key = line.split(',').next().unwrap_or_default();
    if !raw
        && !matches!(
            key,
            "DOMAIN"
                | "DOMAIN-SUFFIX"
                | "DOMAIN-KEYWORD"
                | "IP-CIDR"
                | "IP-CIDR6"
                | "IP6-CIDR"
                | "IP-SUFFIX"
                | "SRC-IP-SUFFIX"
                | "SRC-GEOIP"
                | "SRC-IP-ASN"
                | "SRC-PORT"
                | "DST-PORT"
                | "DEST-PORT"
                | "IN-PORT"
                | "PORT"
                | "PORT-RANGE"
                | "SRC-PORT-RANGE"
                | "IP-VERSION"
                | "NETWORK"
                | "PROTOCOL"
                | "DSCP"
                | "UID"
                | "USER-ID"
                | "GEOIP"
                | "GEOSITE"
                | "IP-ASN"
                | "SRC-IP"
                | "SRC-IP-CIDR"
                | "MATCH"
                | "FINAL"
                | "HOST"
                | "HOST-SUFFIX"
                | "HOST-KEYWORD"
        )
    {
        return line;
    }
    let mut quoted = None;
    let mut escape = false;
    for (i, c) in line.char_indices() {
        if escape {
            escape = false;
        } else if c == '\\' {
            escape = true
        } else if quoted == Some(c) {
            quoted = None
        } else if quoted.is_none() {
            if matches!(c, '\'' | '"') {
                quoted = Some(c)
            } else if c == '/'
                && line[..i].ends_with(char::is_whitespace)
                && line[i..].starts_with("//")
            {
                return line[..i].trim_end();
            }
        }
    }
    line
}

pub fn get(s: &Settings, q: &Query, deadline: Instant) -> Reply {
    let url = decoded(q.get("url"));
    let group = decoded(q.get("group"));
    let mode = q.get("type").parse::<u8>().unwrap_or(0);
    if url.is_empty()
        || !(1..=6).contains(&mode)
        || (mode == 2 && (group.is_empty() || group.contains(['\r', '\n', '\0'])))
    {
        return Reply::text(400, BAD);
    }
    let yaml = matches!(mode, 3 | 4 | 6);
    let mut content = if yaml {
        String::from("payload:\n")
    } else {
        String::new()
    };
    let mut any = false;
    // /getruleset follows the legacy INI source grammar. The final comma
    // separates the update interval. Only /sub expands [] inline rules and
    // applies the configured limits to the generated client configuration.
    for addr in url.split('|') {
        if addr.starts_with("[]") {
            any = true;
            continue;
        }
        let addr = addr.rsplit_once(',').map_or(addr, |(url, _)| url);
        if is_data_source(addr) && !addr.contains(',') {
            continue;
        }
        let source = Source::parse(addr, FetchContext::PublicRequest);
        let native = mode == 3 && source.format == Format::Domain;
        let append = |kind: Option<&str>, line: &str| {
            if native {
                let _ = writeln!(content, "  - '{}'", line.replace('\'', "''"));
                return;
            }
            let mut parts = line.split(',');
            let key = kind.unwrap_or_else(|| parts.next().unwrap_or_default());
            if !exportable(key, mode) {
                return;
            }
            if matches!(mode, 1 | 6) {
                if mode == 6 {
                    content.push_str("  - ");
                }
                if kind.is_some() {
                    content.push_str(key);
                    content.push(',');
                }
                content.push_str(line);
                content.push('\n');
                return;
            }
            let Some(val) = parts.next() else {
                if mode == 2 {
                    let _ = writeln!(content, "{key},{group}");
                }
                return;
            };
            match mode {
                2 => {
                    let _ = writeln!(
                        content,
                        "{},{val},{group}{}",
                        if key == "IP-CIDR6" { "IP6-CIDR" } else { key },
                        if parts.next() == Some("no-resolve") && parts.next().is_none() {
                            ",no-resolve"
                        } else {
                            ""
                        }
                    );
                }
                3 | 5 if matches!(key, "DOMAIN" | "DOMAIN-SUFFIX") => {
                    let suffix = key == "DOMAIN-SUFFIX";
                    if mode == 5 {
                        let _ = writeln!(content, "{}{val}", if suffix { "." } else { "" });
                    } else {
                        let _ = writeln!(
                            content,
                            "  - '{}{}'",
                            if suffix { "+." } else { "" },
                            val.replace('\'', "''")
                        );
                    }
                }
                4 if matches!(key, "IP-CIDR" | "IP-CIDR6") => {
                    let _ = writeln!(content, "  - '{}'", val.replace('\'', "''"));
                }
                _ => {}
            }
        };
        match source.visit(s, deadline, Output::Get(mode), append) {
            Ok(Parsed::Lines(found)) => any |= found,
            Ok(Parsed::Verbatim(text)) => {
                any = true;
                if content.is_empty() {
                    content = text;
                } else {
                    content.push_str(&text);
                }
            }
            Err("fetch failed" | "failed response") => continue,
            Err(e) => {
                return Reply::text(
                    400,
                    format!("Cannot convert ruleset / 无法转换规则集：[ruleset] {e}"),
                );
            }
        }
    }
    if !any {
        return Reply::text(400, EMPTY);
    }
    if yaml && content == "payload:\n" {
        content.push_str(match mode {
            3 => "  - '--placeholder--'",
            4 => "  - '0.0.0.0/32'",
            _ => "  - 'DOMAIN,--placeholder--'",
        });
    }
    Reply::text(200, content)
}

#[derive(Default)]
pub struct RulePlan {
    pub references: Vec<crate::rule_provider::Reference>,
    pub script_groups: Vec<crate::rule_provider::ScriptGroup>,
    pub prepend: Vec<String>,
    pub generated: Vec<String>,
    pub singbox: sce_formats::SingBoxRules,
    pub append: Vec<String>,
}
impl RulePlan {
    pub fn len(&self) -> usize {
        self.prepend.len() + self.generated.len() + self.singbox.accepted() + self.append.len()
    }
    pub fn merge(&self, original: &[String]) -> Vec<String> {
        fn separate(lines: &[String]) -> (&[String], &[String]) {
            lines.split_at(
                lines
                    .iter()
                    .position(|r| {
                        matches!(r.split(',').next().map(str::trim), Some("MATCH" | "FINAL"))
                    })
                    .unwrap_or(lines.len()),
            )
        }
        let (base, base_tail) = separate(original);
        let (generated, generated_tail) = separate(&self.generated);
        [
            &self.prepend[..],
            base,
            generated,
            &self.append,
            base_tail,
            generated_tail,
        ]
        .concat()
    }
}
