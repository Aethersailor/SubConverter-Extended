use crate::{
    fetch::{self, Kind},
    server::Reply,
};
use sce_config::{FetchContext, Settings};
use sce_core::{Query, decode_base64};
use std::fmt::Write;
use std::time::Instant;

const BAD: &str = "Invalid request: missing or invalid ruleset parameters.\n无效请求：规则集参数缺失或无效。\nRequired: url and type=1..6; group is required when type=2.\n必须提供 url 和 type=1..6；当 type=2 时还必须提供 group。";
const EMPTY: &str = "Invalid request: no valid rules were found in the supplied ruleset source.\n无效请求：提供的规则集来源中未找到有效的规则。\nPlease check whether the URL is reachable and the ruleset type matches the content.\n请检查链接是否可访问，以及规则集类型是否与内容匹配。";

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
        return item.split_once(',').unwrap_or((item, ""));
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

fn allowed(kind: &str, mode: u8) -> bool {
    if matches!(
        kind,
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "IP-CIDR"
            | "SRC-IP-CIDR"
            | "GEOIP"
            | "MATCH"
            | "FINAL"
            | "IP-CIDR6"
    ) {
        return true;
    }
    match mode {
        1 => matches!(
            kind,
            "USER-AGENT"
                | "URL-REGEX"
                | "AND"
                | "OR"
                | "NOT"
                | "PROCESS-NAME"
                | "IN-PORT"
                | "DEST-PORT"
                | "SRC-IP"
        ),
        2 => matches!(kind, "USER-AGENT" | "HOST" | "HOST-SUFFIX" | "HOST-KEYWORD"),
        6 => matches!(
            kind,
            "SRC-PORT"
                | "DST-PORT"
                | "PROCESS-NAME"
                | "DOMAIN-REGEX"
                | "GEOSITE"
                | "IP-SUFFIX"
                | "IP-ASN"
                | "SRC-GEOIP"
                | "SRC-IP-ASN"
                | "SRC-IP-SUFFIX"
                | "IN-PORT"
                | "IN-TYPE"
                | "IN-USER"
                | "IN-NAME"
                | "PROCESS-PATH-REGEX"
                | "PROCESS-PATH"
                | "PROCESS-NAME-REGEX"
                | "UID"
                | "NETWORK"
                | "DSCP"
                | "SUB-RULE"
                | "RULE-SET"
                | "AND"
                | "OR"
                | "NOT"
        ),
        _ => false,
    }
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

pub fn load(
    s: &Settings,
    item: &str,
    ctx: FetchContext,
    deadline: Instant,
    native: bool,
) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let output = if native {
        Output::Native
    } else {
        Output::Lines
    };
    visit(s, item, ctx, deadline, output, |kind, line| {
        out.push(match kind {
            Some(key) => format!("{key},{line}"),
            None => line.to_owned(),
        });
    })?;
    Ok(out)
}

enum Output {
    Lines,
    Native,
    Surge,
}

enum Parsed {
    Lines(bool),
    Verbatim(String),
}

// Canonical text rules can be returned in the original download buffer.
// Any normalisation, comment, unsupported key or excess uses the full parser.
fn unchanged_surge(text: &str, limit: usize) -> bool {
    text.ends_with('\n')
        && !text.contains("//")
        && text
            .split_terminator('\n')
            .enumerate()
            .all(|(index, line)| {
                (limit == 0 || index < limit)
                    && !line.ends_with(char::is_whitespace)
                    && allowed(line.split_once(',').map_or(line, |(key, _)| key), 1)
            })
}

// Keep the generated key separate for domain and CIDR sources. The HTTP
// writer can consume borrowed lines without building or re-parsing a list.
fn visit(
    s: &Settings,
    item: &str,
    ctx: FetchContext,
    deadline: Instant,
    output: Output,
    mut emit: impl FnMut(Option<&str>, &str),
) -> Result<Parsed, &'static str> {
    if let Some(line) = item.strip_prefix("[]") {
        emit(None, line);
        return Ok(Parsed::Lines(true));
    }
    let (kind, addr) = match item.split_once(':') {
        Some((
            kind @ ("clash-domain" | "clash-ipcidr" | "clash-classic" | "clash-classical" | "quanx"
            | "surge"),
            addr,
        )) => (kind, addr),
        _ => ("surge", item),
    };
    let data = fetch::read(s, addr, Kind::Rules, ctx, deadline, None)?.bytes;
    let domain = kind == "clash-domain";
    let ip = kind == "clash-ipcidr";
    let text = if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        if !ip && !domain {
            return Err("MRS requires a domain or ipcidr ruleset");
        }
        sce_native::decode_mrs_ruleset(&data, ip, 16 << 20, 8 << 20)
            .map_err(|_| "invalid or oversized MRS")?
    } else {
        String::from_utf8(data).map_err(|_| "invalid ruleset encoding")?
    };
    if matches!(output, Output::Surge)
        && kind == "surge"
        && unchanged_surge(&text, s.max_allowed_rules)
    {
        return Ok(Parsed::Verbatim(text));
    }
    let text = text.trim_start_matches('\u{feff}');
    let payload = text.trim_start().starts_with("payload:");
    let lines = text.lines().filter_map(|raw| {
        let mut v = raw.trim();
        if v.starts_with([';', '#']) || v.starts_with("//") || v.is_empty() {
            return None;
        }
        if payload {
            let val = v.strip_prefix('-')?;
            v = val.trim().trim_matches(['\'', '"']);
        }
        Some(v)
    });
    // Reject an over-limit source before expanding groups into the output.
    if s.max_allowed_rules > 0 && lines.clone().nth(s.max_allowed_rules).is_some() {
        return Err("too many rules");
    }
    let mut any = false;
    for v in lines {
        any = true;
        let v = strip_comment(v, ip || domain);
        if domain {
            if matches!(output, Output::Native) {
                emit(None, v);
            } else if let Some(suffix) = v.strip_prefix("+.").or_else(|| v.strip_prefix('.')) {
                emit(Some("DOMAIN-SUFFIX"), suffix);
            } else {
                emit(Some("DOMAIN"), v);
            }
        } else if ip {
            emit(
                Some(if v.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                }),
                v,
            );
        } else if kind == "quanx" {
            let mut parts = v.split(',').map(str::trim);
            let key = parts
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase()
                .replace("IP6-CIDR", "IP-CIDR6")
                .replace("HOST", "DOMAIN");
            let value = parts.next().unwrap_or_default();
            if parts.any(|p| p == "no-resolve") {
                emit(Some(&key), &format!("{value},no-resolve"));
            } else {
                emit(Some(&key), value);
            }
        } else {
            emit(None, v);
        }
    }
    Ok(Parsed::Lines(any))
}

pub fn get(s: &Settings, q: &Query, deadline: Instant) -> Reply {
    let url = decoded(q.get("url"));
    let group = decoded(q.get("group"));
    let mode = q.get("type").parse::<u8>().unwrap_or(0);
    if url.is_empty() || !(1..=6).contains(&mode) || (mode == 2 && group.is_empty()) {
        return Reply::text(400, BAD);
    }
    let yaml = matches!(mode, 3 | 4 | 6);
    let mut content = if yaml {
        String::from("payload:\n")
    } else {
        String::new()
    };
    let mut any = false;
    for (idx, addr) in url.split('|').enumerate() {
        if s.max_allowed_rulesets > 0 && idx >= s.max_allowed_rulesets {
            return Reply::text(400, BAD);
        }
        let (addr, _) = split_interval(addr);
        let native = mode == 3 && addr.starts_with("clash-domain:");
        let append = |kind: Option<&str>, line: &str| {
            if native {
                let _ = writeln!(content, "  - '{}'", line.replace('\'', "''"));
                return;
            }
            let mut parts = line.split(',');
            let key = kind.unwrap_or_else(|| parts.next().unwrap_or_default());
            if !allowed(key, mode) {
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
            let val = parts.next().unwrap_or_default();
            match mode {
                2 => {
                    let _ = writeln!(
                        content,
                        "{},{val},{group}{}",
                        if key == "IP-CIDR6" { "IP6-CIDR" } else { key },
                        if parts.any(|v| v == "no-resolve") {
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
        let output = if native {
            Output::Native
        } else if mode == 1 {
            Output::Surge
        } else {
            Output::Lines
        };
        match visit(
            s,
            addr,
            FetchContext::PublicRequest,
            deadline,
            output,
            append,
        ) {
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
                return Reply::text(400, format!("Cannot convert ruleset / 无法转换规则集：{e}"));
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
    pub prepend: Vec<String>,
    pub generated: Vec<String>,
    pub append: Vec<String>,
}
impl RulePlan {
    pub fn len(&self) -> usize {
        self.prepend.len() + self.generated.len() + self.append.len()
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

// Only top-level commas delimit policy fields. Logical rules may nest other
// matching expressions, and regexes may contain escaped commas or quotes.
fn valid_external(rule: &str) -> bool {
    let mut stack = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let mut fields = Vec::new();
    let mut start = 0;
    for (idx, ch) in rule.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if q == ch {
                quote = None
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => stack.push(')'),
            '[' => stack.push(']'),
            '{' => stack.push('}'),
            ')' | ']' | '}' => {
                if stack.pop() != Some(ch) {
                    return false;
                }
            }
            ',' if stack.is_empty() => {
                fields.push(rule[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() || escaped || quote.is_some() {
        return false;
    }
    fields.push(rule[start..].trim());
    if fields.len() >= 4
        && fields
            .last()
            .is_some_and(|v| v.eq_ignore_ascii_case("no-resolve"))
    {
        fields.pop();
    }
    fields.len() >= 3
        && allowed(fields[0], 6)
        && !matches!(fields[0], "MATCH" | "FINAL")
        && !fields[1].is_empty()
        && fields.last() != Some(&"")
}

pub fn external(content: &str) -> Option<Vec<String>> {
    if content.trim().is_empty() {
        return None;
    }
    let lines = if let Ok(serde_yaml_ng::Value::Mapping(map)) = serde_yaml_ng::from_str(content) {
        if map.contains_key("payload") {
            return None;
        }
        map.get("rules")?
            .as_sequence()?
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?
    } else {
        content.lines().map(str::to_owned).collect()
    };
    let mut rules = Vec::new();
    for line in lines {
        let rule = strip_comment(line.trim(), false);
        if rule.is_empty() || rule.starts_with([';', '#']) || rule.starts_with("//") {
            continue;
        }
        if rule.contains(['\r', '\n', '\0']) || !valid_external(rule) {
            return None;
        }
        rules.push(rule.to_owned())
    }
    (!rules.is_empty()).then_some(rules)
}
