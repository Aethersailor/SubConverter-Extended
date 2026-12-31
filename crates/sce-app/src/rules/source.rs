use super::{allowed, strip_comment};
use crate::fetch::{self, Kind};
use sce_config::{FetchContext, Settings};
use sce_core::{Target, group::pattern};
use std::{borrow::Cow, fmt::Write, net::IpAddr, sync::OnceLock, time::Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Surge,
    QuanX,
    Domain,
    IpCidr,
    Classical,
}

impl Format {
    pub fn behavior(self) -> Option<&'static str> {
        match self {
            Self::Surge | Self::QuanX => None,
            Self::Domain => Some("domain"),
            Self::IpCidr => Some("ipcidr"),
            Self::Classical => Some("classical"),
        }
    }
}

pub struct Source<'a> {
    pub typed: &'a str,
    pub addr: &'a str,
    pub format: Format,
    pub interval: i32,
    pub no_resolve: bool,
    pub stash_format: Option<String>,
    pub context: FetchContext,
    pub preloaded: Option<std::sync::Arc<super::cache::Entry>>,
    pending: std::cell::Cell<Option<fetch::Pending>>,
}

impl<'a> Source<'a> {
    pub fn new(item: &'a str, context: FetchContext) -> Self {
        let (typed, options) = super::split_source(item);
        let mut source = Self::parse(typed, context);
        if typed != item {
            let mut options = options.split('|');
            source.interval = options
                .next()
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(0);
            for option in options {
                let option = option.trim().to_ascii_lowercase();
                if option == "no-resolve" {
                    source.no_resolve = true
                }
                if let Some(value) = option
                    .strip_prefix("stash-format=")
                    .or_else(|| option.strip_prefix("format="))
                {
                    let conflict = source
                        .stash_format
                        .as_deref()
                        .is_some_and(|old| old != value);
                    source.stash_format = Some(if conflict { "invalid" } else { value }.to_owned());
                }
            }
        }
        source
    }
    pub fn parse(typed: &'a str, context: FetchContext) -> Self {
        let (format, addr) = match typed.split_once(':') {
            Some(("clash-domain", v)) => (Format::Domain, v),
            Some(("clash-ipcidr", v)) => (Format::IpCidr, v),
            Some(("clash-classic" | "clash-classical", v)) => (Format::Classical, v),
            Some(("quanx", v)) => (Format::QuanX, v),
            Some(("surge", v)) => (Format::Surge, v),
            _ => (Format::Surge, typed),
        };
        Self {
            typed,
            addr,
            format,
            interval: 86400,
            no_resolve: false,
            stash_format: None,
            context,
            preloaded: None,
            pending: std::cell::Cell::new(None),
        }
    }
    pub fn prefetch(&self, s: &Settings, deadline: Instant) -> bool {
        let Ok(download) = fetch::start_rules(s, self.addr, self.context, deadline, None) else {
            return false;
        };
        self.pending.set(Some(download));
        true
    }
    pub fn remote(&self) -> bool {
        self.addr.starts_with("https://") || self.addr.starts_with("http://")
    }
    pub fn local(&self) -> bool {
        !self.addr.contains("://") && !self.addr.starts_with("data:")
    }
    pub fn path(&self) -> &str {
        self.addr.split(['?', '#']).next().unwrap_or_default()
    }
    fn mrs(&self) -> bool {
        let path = self.path();
        !path.starts_with("data:")
            && path
                .get(path.len().saturating_sub(4)..)
                .is_some_and(|s| s.eq_ignore_ascii_case(".mrs"))
    }
    pub fn read(&self, s: &Settings, deadline: Instant) -> Result<Vec<u8>, &'static str> {
        if let Some(download) = self.pending.take() {
            return download.wait().map(|v| v.bytes);
        }
        fetch::read(s, self.addr, Kind::Rules, self.context, deadline, None).map(|v| v.bytes)
    }
    pub fn load(
        &self,
        s: &Settings,
        target: Target,
        deadline: Instant,
    ) -> Result<Vec<String>, &'static str> {
        let mut out = Vec::new();
        let parsed = self.visit(s, deadline, Output::Client(target), |key, line| {
            out.push(match key {
                Some(key) => format!("{key},{line}"),
                None => line.to_owned(),
            })
        })?;
        if target.name == "stash" && out.is_empty() && matches!(parsed, Parsed::Lines(true)) {
            return Err("no supported Stash rules");
        }
        Ok(out)
    }

    // Keep generated keys separate so /getruleset can emit borrowed lines
    // directly without constructing a list of owned rule strings.
    pub(super) fn visit(
        &self,
        s: &Settings,
        deadline: Instant,
        output: Output,
        mut emit: impl FnMut(Option<&str>, &str),
    ) -> Result<Parsed, &'static str> {
        if let Some(line) = self.typed.strip_prefix("[]") {
            emit(None, line);
            return Ok(Parsed::Lines(true));
        }
        let data = match &self.preloaded {
            Some(entry) => entry.wait(deadline).map(Cow::Borrowed),
            None => self.read(s, deadline).map(Cow::Owned),
        };
        let data = match data {
            Err("fetch failed" | "failed response") if self.remote() && self.mrs() => {
                Cow::Borrowed(&[][..])
            }
            other => other?,
        };
        let ip = self.format == Format::IpCidr;
        let domain = self.format == Format::Domain;
        let mrs = self.mrs() || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
        let text = if mrs {
            if !ip && !domain {
                return Err("MRS expansion requires a clash-domain or clash-ipcidr source.");
            }
            Cow::Owned(decode_mrs(&data, ip, s)?)
        } else {
            match data {
                Cow::Owned(bytes) => {
                    Cow::Owned(String::from_utf8(bytes).map_err(|_| "invalid ruleset encoding")?)
                }
                Cow::Borrowed(bytes) => Cow::Borrowed(
                    std::str::from_utf8(bytes).map_err(|_| "invalid ruleset encoding")?,
                ),
            }
        };
        if matches!(output, Output::Get(1))
            && self.format == Format::Surge
            && unchanged_surge(&text)
        {
            return Ok(Parsed::Verbatim(text.into_owned()));
        }
        if !mrs && ((!domain && !ip) || text.starts_with("[]")) {
            // v1 also accepts the inline marker at the very start of a
            // downloaded rule file. Keep distinct physical lines separate.
            if let Output::Client(t) = output
                && (t.mihomo() || matches!(t.name, "stash" | "singbox"))
                && let Some(rest) = text.strip_prefix("[]")
            {
                return text_rules(rest, Format::Surge, output, emit);
            }
            return text_rules(&text, self.format, output, emit);
        }
        let text = text.trim_start_matches('\u{feff}');
        let mut count = 0usize;
        let mut append = |value: &str| -> Result<(), &'static str> {
            if value.is_empty() || value.contains(['\r', '\n', '\0']) {
                return Err("A rule entry must contain one nonempty value.");
            }
            count += 1;
            match self.format {
                Format::Domain => domain_rule(value, mrs, output, &mut emit)?,
                Format::IpCidr => {
                    let ipv6 = value.contains(':');
                    if !mrs && !valid_prefix(value) {
                        return Err("Invalid clash-ipcidr prefix.");
                    }
                    if ipv6 && matches!(output, Output::Client(t) if t.name == "quan") {
                        return Err("This target cannot represent an IPv6 prefix.");
                    }
                    emit(Some(if ipv6 { "IP-CIDR6" } else { "IP-CIDR" }), value)
                }
                _ => unreachable!("untyped sources handled by text_rules"),
            }
            Ok(())
        };
        let lines = text.split(['\r', '\n']).map(str::trim).filter(|line| {
            !line.is_empty() && !line.starts_with(['#', ';']) && !line.starts_with("//")
        });
        if mrs {
            for line in text.lines().filter(|v| !v.is_empty()) {
                append(line)?
            }
        } else if lines.clone().next().is_some_and(yaml_header) {
            let document = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text)
                .map_err(|_| "Invalid YAML ruleset payload.")?;
            let payload = document["payload"]
                .as_sequence()
                .ok_or("Expected a YAML payload sequence.")?;
            for item in payload {
                use serde_yaml_ng::Value;
                match item {
                    Value::String(v) => append(v)?,
                    Value::Bool(b) => append(if *b { "true" } else { "false" })?,
                    Value::Number(n) => append(&n.to_string())?,
                    _ => return Err("Expected a scalar rule in the YAML payload."),
                }
            }
        } else {
            for line in lines {
                append(strip_comment(line, true))?;
            }
        }
        Ok(Parsed::Lines(count > 0))
    }
}

// The v1 text API filters by prefix before trimming. Client generation
// trims first. Only the typed domain and IP sources use a YAML parser.
fn text_rules(
    text: &str,
    format: Format,
    output: Output,
    mut emit: impl FnMut(Option<&str>, &str),
) -> Result<Parsed, &'static str> {
    let convert = format != Format::Surge && !text.starts_with("[]");
    let payload = convert
        && text
            .split_inclusive('\n')
            .any(|line| matches!(line, "payload:\n" | "payload:\r\n"));
    let qx = (convert && !payload).then(|| pattern(
        r"^((?i:DOMAIN(?:-(?:SUFFIX|KEYWORD))?|IP-CIDR6?|USER-AGENT),)\s*?(\S*?)(?:,(?!no-resolve).*?)(,no-resolve)?$"
    )).flatten();
    let mut present = false;
    let delimiter = if text.contains('\n') { '\n' } else { '\r' };
    for line in text.split_terminator(delimiter) {
        if payload && matches!(line, "payload:" | "payload:\r") {
            continue;
        }
        present = true;
        let line = if payload {
            if let Some(item) = line.trim_ascii_start().strip_prefix('-')
                && item.starts_with(|c: char| c.is_ascii_whitespace())
            {
                let item = item.trim_ascii_start();
                let value = match item.as_bytes().first() {
                    Some(b'\'' | b'"')
                        if item.len() >= 2 && item.as_bytes().first() == item.as_bytes().last() =>
                    {
                        &item[1..item.len() - 1]
                    }
                    _ => item,
                };
                Cow::Borrowed(value)
            } else {
                Cow::Borrowed(line)
            }
        } else if let Some(policy) = &qx {
            let mut line = Cow::Borrowed(line);
            for (prefix, name) in [("host", "DOMAIN"), ("ip6-cidr", "IP-CIDR6")] {
                if line
                    .get(..prefix.len())
                    .is_some_and(|k| k.eq_ignore_ascii_case(prefix))
                {
                    line.to_mut().replace_range(..prefix.len(), name);
                    break;
                }
            }
            if let Some(value) = policy.replace(&line, r"\U$1\E$2${3:-}") {
                line = Cow::Owned(value);
            }
            line
        } else {
            Cow::Borrowed(line)
        };
        let line = match output {
            Output::Client(_) => line.trim_ascii(),
            Output::Get(_) => line.strip_suffix('\r').unwrap_or(&line),
        };
        if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        if line.contains('\0') || matches!(output, Output::Client(_)) && line.contains('\r') {
            return Err("A rule entry must contain one nonempty value.");
        }
        emit(None, strip_comment(line, false));
    }
    Ok(Parsed::Lines(present))
}

#[derive(Clone, Copy)]
pub(super) enum Output {
    Get(u8),
    Client(Target),
}

pub(super) enum Parsed {
    Lines(bool),
    Verbatim(String),
}

fn yaml_header(line: &str) -> bool {
    line.starts_with('{')
        || line.starts_with("---")
        || line.starts_with("%YAML")
        || line
            .split_once(':')
            .is_some_and(|(_, tail)| tail.is_empty() || tail.starts_with([' ', '\t']))
}

fn valid_prefix(value: &str) -> bool {
    let Some((ip, bits)) = value.split_once('/') else {
        return false;
    };
    if !bits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(
        (ip.parse::<IpAddr>(), bits.parse::<u8>()),
        (Ok(IpAddr::V4(_)), Ok(0..=32)) | (Ok(IpAddr::V6(_)), Ok(0..=128))
    )
}

fn domain_rule(
    value: &str,
    mrs: bool,
    output: Output,
    emit: &mut impl FnMut(Option<&str>, &str),
) -> Result<(), &'static str> {
    let inclusive = value.starts_with("+.");
    let subdomains = value.starts_with('.');
    let domain = value
        .strip_prefix("+.")
        .or_else(|| value.strip_prefix('.'))
        .unwrap_or(value);
    if !mrs
        && (domain.contains('+')
            || domain
                .split('.')
                .any(|v| v.is_empty() || v.contains('*') && v != "*"))
    {
        return Err("Invalid clash-domain pattern.");
    }
    if matches!(output, Output::Get(3)) {
        emit(None, value);
        return Ok(());
    }
    let literal =
        |c: char| !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    if !subdomains && domain.chars().all(literal) {
        emit(
            Some(if inclusive { "DOMAIN-SUFFIX" } else { "DOMAIN" }),
            domain,
        );
        return Ok(());
    }
    let regex = match output {
        Output::Get(mode) => matches!(mode, 4 | 6),
        Output::Client(t) => t.mihomo() || matches!(t.name, "stash" | "singbox"),
    };
    if !regex {
        return Err("This target cannot preserve the domain pattern's matching semantics.");
    }
    let mut pattern = String::from("(?i)^");
    if inclusive {
        pattern.push_str(r"([^.]+\.)*")
    }
    if subdomains {
        pattern.push_str(r"([^.]+\.)+")
    }
    for c in domain.chars() {
        match c {
            '*' => pattern.push_str("[^.]+"),
            '.' => pattern.push_str(r"\."),
            c if literal(c) => pattern.push(c),
            _ => {
                let _ = write!(pattern, r"\x{:02x}", c as u32);
            }
        }
    }
    pattern.push('$');
    emit(Some("DOMAIN-REGEX"), &pattern);
    Ok(())
}

// The Go bridge enforces separate caps on decoded bytes and emitted text.
// Sample once for the process, never in a recurring compat background task.
fn decode_mrs(data: &[u8], ip: bool, s: &Settings) -> Result<String, &'static str> {
    static LIMITS: OnceLock<(usize, usize)> = OnceLock::new();
    let (text_limit, decode_limit) = *LIMITS.get_or_init(|| {
        // A dedicated server has no hardware-derived quota. The bridge still
        // checks frame structure and enforces the platform's integer range.
        if s.resource_control == "force_max" {
            return (usize::MAX, usize::MAX);
        }
        let env = sce_runtime::probe();
        let mut cpus = (env.effective_cpu_millis / 1000).max(1);
        if s.resource_control == "compat" {
            cpus = cpus.min(s.max_concurrent_threads.max(1) as u64)
        }
        let workspace = if env.memory_current_bytes == 0 || env.memory_boundary() == 0 {
            64 << 20
        } else {
            (env.headroom() / cpus).min(usize::MAX as u64) as usize
        };
        (workspace / 4, workspace / 8)
    });
    sce_native::decode_mrs_ruleset(data, ip, text_limit, decode_limit).map_err(|e| match e {
        sce_native::Error::MrsOutputLimit | sce_native::Error::MrsDecodeLimit => {
            "MRS ruleset exceeds the decoder memory budget."
        }
        _ => "Invalid MRS ruleset or mismatched behavior.",
    })
}

// Canonical Surge text can be returned in the original download buffer.
fn unchanged_surge(text: &str) -> bool {
    text.ends_with('\n')
        && !text.contains("//")
        && text.split_terminator('\n').all(|line| {
            !line.ends_with(char::is_whitespace)
                && allowed(line.split_once(',').map_or(line, |(key, _)| key), 1)
        })
}
