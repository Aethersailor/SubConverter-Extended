//! Emit typed proxy data without implicitly converting string-valued keys,
//! credentials, reality short IDs or timestamps into YAML numbers and dates.
use serde_json::Value;
use std::fmt::Write;

fn ambiguous(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "" | "~"
            | "null"
            | "true"
            | "false"
            | ".nan"
            | ".inf"
            | "+.inf"
            | "-.inf"
            | "<<"
            | "yes"
            | "no"
            | "on"
            | "off"
    ) {
        return true;
    }
    let number = lower.trim_start_matches(['+', '-']).replace('_', "");
    number.parse::<f64>().is_ok()
        || ["0x", "0b", "0o"].iter().any(|p| number.starts_with(p))
        || (v.as_bytes().get(4) == Some(&b'-') && v.as_bytes()[..4].iter().all(u8::is_ascii_digit))
}

fn scalar(value: &str, flow: bool, force: bool) -> String {
    if force
        || value.trim() != value
        || value.starts_with([
            '!', '&', '*', '#', '|', '>', '@', '%', '`', '"', '\'', ':', '{', '}', '[', ']', ',',
        ])
        || value.starts_with("- ")
        || value.starts_with("? ")
        || matches!(value, "-" | "?" | "..." | "---")
        || value.ends_with(':')
        || value.contains(": ")
        || value.contains('#')
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}'))
        || (flow && value.contains([',', '[', ']', '{', '}']))
        || ambiguous(value)
    {
        return serde_json::to_string(value).expect("strings serialize");
    }
    value.to_owned()
}

fn inline(out: &mut String, v: &Value, flow: bool, short_id: bool) {
    match v {
        Value::Null => out.push('~'),
        Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => out.push_str(&scalar(s, flow, short_id)),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                inline(out, item, true, false);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                out.push_str(&scalar(key, true, false));
                out.push_str(": ");
                inline(out, item, true, key == "short-id");
            }
            out.push('}');
        }
    }
}
fn collection(v: &Value) -> bool {
    match v {
        Value::Object(m) => !m.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => false,
    }
}
fn indent(out: &mut String, depth: usize) {
    out.push('\n');
    out.extend(std::iter::repeat_n(' ', depth));
}

fn block(out: &mut String, v: &Value, depth: usize, flow_keys: &[&str], flow_items: bool) {
    match v {
        Value::Object(map) if !map.is_empty() => {
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    indent(out, depth)
                }
                out.push_str(&scalar(key, false, false));
                out.push(':');
                if collection(item) {
                    indent(out, depth + 2);
                    block(
                        out,
                        item,
                        depth + 2,
                        flow_keys,
                        depth == 0 && flow_keys.contains(&key.as_str()),
                    );
                } else {
                    out.push(' ');
                    inline(out, item, false, key == "short-id");
                }
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    indent(out, depth)
                }
                out.push_str("- ");
                if flow_items {
                    inline(out, item, true, false)
                } else {
                    block(out, item, depth + 2, flow_keys, false)
                }
            }
        }
        _ => inline(out, v, false, false),
    }
}

pub fn emit(root: &Value, flow_keys: &[&str]) -> String {
    let mut out = String::new();
    block(&mut out, root, 0, flow_keys, false);
    out
}
