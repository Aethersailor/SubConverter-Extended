//! Subscription metadata is collected per successful subscription, before
//! filtering. Missing metadata leaves a previous source's header untouched.
use chrono::{Local, NaiveDateTime, TimeZone};
use sce_config::Settings;
use sce_core::{
    decode_base64,
    group::{Regex, full_pattern, pattern},
};
use serde_json::Value;

pub(super) fn from_source(
    settings: &Settings,
    content: &str,
    header: String,
    nodes: &[Value],
) -> Option<String> {
    if let Some(ssd) = content.strip_prefix("ssd://") {
        return from_ssd(ssd);
    }
    if !header.trim().is_empty() {
        return Some(header.trim().to_owned());
    }
    // Match data is mutable and local to a PCRE2 worker. Cache only the
    // operator's current rules, never names or captures from a subscription.
    thread_local! {
        static RULES: std::cell::RefCell<Option<MetadataRules>> = const { std::cell::RefCell::new(None) };
    }
    let (stream, time) = if settings.resource_control == "force_max" {
        RULES.with_borrow_mut(|slot| {
            if slot
                .as_ref()
                .is_none_or(|r| r.generation != settings.generation)
            {
                *slot = Some(MetadataRules::new(settings, true));
            }
            slot.as_ref().unwrap().read(settings, nodes)
        })
    } else {
        MetadataRules::new(settings, false).read(settings, nodes)
    };
    if stream.is_empty() && time.is_empty() {
        return None;
    }
    format_info(quota(&stream), expiry(&time))
}

struct MetadataRules {
    generation: u64,
    streams: Vec<(usize, Regex)>,
    times: Vec<(usize, Regex)>,
}

impl MetadataRules {
    fn new(s: &Settings, reuse: bool) -> Self {
        let compile = |rules: &[String]| {
            rules
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.starts_with("script:"))
                .filter_map(|(i, s)| {
                    let (expr, _) = sce_config::split_replacement(s, '|').unwrap_or((s, ""));
                    let mut re = full_pattern(expr)?;
                    // JIT has different depth, heap and match accounting.
                    // Preserve explicit PCRE2 limits with the interpreter.
                    if reuse && !expr.contains("(*LIMIT_") {
                        re.prepare_reuse()
                    }
                    Some((i, re))
                })
                .collect()
        };
        Self {
            generation: s.generation,
            streams: compile(&s.stream_rules),
            times: compile(&s.time_rules),
        }
    }
    fn read(&self, s: &Settings, nodes: &[Value]) -> (String, String) {
        (
            first_field(nodes, &s.stream_rules, &self.streams),
            first_field(nodes, &s.time_rules, &self.times),
        )
    }
}

fn first_field(nodes: &[Value], rules: &[String], compiled: &[(usize, Regex)]) -> String {
    if compiled.is_empty() {
        return String::new();
    }
    for node in nodes {
        let name = node["name"].as_str().unwrap_or_default();
        for (index, full) in compiled {
            if !full.is_match(name.as_bytes()).unwrap_or(false) {
                continue;
            }
            let rule = &rules[*index];
            let (expr, replacement) =
                sce_config::split_replacement(rule, '|').unwrap_or((rule, ""));
            let Some(value) = pattern(expr).and_then(|re| re.replace(name, replacement)) else {
                continue;
            };
            if value == name {
                continue;
            }
            if value.is_empty() {
                break;
            }
            return value;
        }
    }
    String::new()
}

fn bytes(value: f64) -> Option<u64> {
    (0.0..(u64::MAX as f64))
        .contains(&value)
        .then_some(value as u64)
}

fn traffic(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    // Legacy rules work in binary units and parse the numeric part as float.
    // A nonempty field without a recognized suffix historically yields one.
    for (power, unit) in ["B", "KB", "MB", "GB", "TB", "PB", "EB"]
        .iter()
        .enumerate()
        .rev()
    {
        if let Some(number) = text.strip_suffix(unit) {
            let value = number.trim().parse::<f32>().unwrap_or_default();
            return bytes(f64::from(value) * 1024_f64.powi(power as i32)).unwrap_or_default();
        }
    }
    1
}

fn quota(stream: &str) -> Option<(u64, u64)> {
    let field = |key: &str| {
        stream
            .rsplit(['?', '&'])
            .filter_map(|item| item.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
            .unwrap_or_default()
    };
    let (total, left, used) = (field("total"), field("left"), field("used"));
    if total.contains('%') {
        let percent = total.trim().strip_suffix('%')?.trim().parse::<f32>().ok()?;
        if !(0.0..=100.0).contains(&percent) || (left.is_empty() && used.is_empty()) {
            return None;
        }
        // A percentage in total represents the remaining share.
        let remaining = f64::from(percent) / 100.0;
        let (known, fraction) = if !used.is_empty() {
            (traffic(used), 1.0 - remaining)
        } else {
            (traffic(left), remaining)
        };
        let total = bytes(known as f64 / fraction)?;
        let used = if used.is_empty() {
            total.saturating_sub(known)
        } else {
            known
        };
        return Some((used, total));
    }
    let total = traffic(total);
    let used = if !used.is_empty() || left.is_empty() {
        traffic(used)
    } else {
        total.checked_sub(traffic(left)).unwrap_or(total)
    };
    Some((used, total))
}

fn expiry(time: &str) -> Option<u64> {
    if let Some(left) = time.strip_prefix("left=") {
        let days = left
            .strip_suffix('d')
            .and_then(|n| n.trim().parse::<f64>().ok())
            .filter(|n| n.is_finite())
            .unwrap_or_default();
        return Local::now()
            .timestamp()
            .checked_add((days * 86400.0) as i64)
            .map(|v| v as u64);
    }
    let date = NaiveDateTime::parse_from_str(time, "%Y:%m:%d:%H:%M:%S").ok()?;
    Some(Local.from_local_datetime(&date).earliest()?.timestamp() as u64)
}

fn from_ssd(encoded: &str) -> Option<String> {
    let doc: Value = serde_json::from_slice(&decode_base64(encoded)?).ok()?;
    let amount = |key: &str| {
        let n = doc[key]
            .as_f64()
            .or_else(|| doc[key].as_str()?.trim().parse().ok())?;
        bytes(n * 1073741824.0)
    };
    let quota = (amount("traffic_used")?, amount("traffic_total")?);
    let time = doc["expiry"].as_str().unwrap_or_default();
    let mut formatted = time.replace(['-', ' '], ":");
    if formatted.matches(':').count() == 4 {
        formatted.push_str(":00");
    }
    format_info(Some(quota), expiry(&formatted))
}

fn format_info(quota: Option<(u64, u64)>, expires: Option<u64>) -> Option<String> {
    let mut result = quota
        .map(|(used, total)| format!("upload=0; download={used}; total={total};"))
        .unwrap_or_default();
    if let Some(time) = expires.filter(|&n| n != 0) {
        if !result.is_empty() {
            result.push(' ');
        }
        result.push_str(&format!("expire={time};"));
    }
    (!result.is_empty()).then_some(result)
}
