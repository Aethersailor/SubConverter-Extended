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
        || (v.as_bytes().get(4) == Some(&b'-')
            && v.as_bytes()[..4].iter().all(u8::is_ascii_digit)
            && v[5..].contains('-'))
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
        || value.chars().any(|c| c.is_control() || needs_escape(c))
        || (flow && value.contains(['?', ',', '[', ']', '{', '}']))
        || ambiguous(value)
    {
        // JSON leaves C1 controls and Unicode line separators unescaped.
        // YAML readers may reject them or treat them as physical line breaks.
        let encoded = serde_json::to_string(value).expect("strings serialize");
        if encoded.chars().any(needs_escape) {
            let mut escaped = String::with_capacity(encoded.len());
            for c in encoded.chars() {
                if needs_escape(c) {
                    let _ = write!(escaped, "\\u{:04X}", c as u32);
                } else {
                    escaped.push(c);
                }
            }
            return escaped;
        }
        return encoded;
    }
    value.to_owned()
}

fn needs_escape(c: char) -> bool {
    matches!(
        c,
        '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
    )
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

#[derive(Clone, Copy, PartialEq)]
pub enum Style {
    Default,
    Block,
    Flow,
    FlowItems,
    Quoted,
    StringTag,
}

fn block<'a>(
    out: &mut String,
    v: &'a Value,
    depth: usize,
    path: &mut Vec<&'a str>,
    style: Style,
    select: &impl Fn(&[&str], &Value) -> Style,
) {
    match v {
        Value::Object(map) if !map.is_empty() => {
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    indent(out, depth)
                }
                out.push_str(&scalar(key, false, false));
                out.push(':');
                path.push(key);
                let field_style = select(path, item);
                if (collection(item) && field_style != Style::Flow)
                    || (field_style == Style::Block && (item.is_array() || item.is_object()))
                {
                    indent(out, depth + 2);
                    block(out, item, depth + 2, path, field_style, select);
                } else {
                    out.push(' ');
                    inline(
                        out,
                        item,
                        false,
                        key == "short-id" || field_style == Style::Quoted,
                    );
                }
                path.pop();
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    indent(out, depth)
                }
                out.push_str("- ");
                if style == Style::FlowItems {
                    inline(out, item, true, false);
                } else if style == Style::StringTag && item.is_string() {
                    out.push_str("!<tag:yaml.org,2002:str> ");
                    inline(out, item, false, false);
                } else {
                    block(out, item, depth + 2, path, Style::Default, select);
                }
            }
        }
        _ => inline(out, v, false, false),
    }
}

pub fn emit(root: &Value, flow_keys: &[&str]) -> String {
    emit_styled(root, |path, _| match path {
        [key] if flow_keys.contains(key) => Style::FlowItems,
        _ => Style::Default,
    })
}

/// Select presentation by mapping path, without rewriting serialized text.
pub fn emit_styled(root: &Value, select: impl Fn(&[&str], &Value) -> Style) -> String {
    let mut out = String::new();
    block(&mut out, root, 0, &mut Vec::new(), Style::Default, &select);
    out
}
