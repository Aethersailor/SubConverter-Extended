use super::{MAX_BYTES, Output, invalid};
use crate::fetch::{self, Kind};
use minijinja::{Environment, Error, Value, filters, functions, value::ValueKind};
use sce_config::{FetchContext, Settings};
use sce_core::{decode, encode, group::pattern};
use std::{collections::HashMap, io::Write, sync::Mutex, time::Instant};

fn trim_of(text: &str, chars: &str) -> String {
    let trimmed = chars.chars().next().map_or(text, |c| text.trim_matches(c));
    // trimOf returns its input unchanged when every character matches.
    if trimmed.is_empty() { text } else { trimmed }.to_owned()
}

// In the bundled Inja, the built-in replace/3 is registered first and
// takes precedence over the PCRE2 callback with the same name.
fn replace(text: &str, needle: &str, replacement: &str) -> Result<String, Error> {
    if needle.is_empty() {
        return Ok(text.to_owned());
    }
    if let Some(growth) = replacement.len().checked_sub(needle.len())
        && growth.saturating_mul(text.matches(needle).count())
            > MAX_BYTES.saturating_sub(text.len())
    {
        return Err(invalid());
    }
    Ok(text.replace(needle, replacement))
}

pub(super) fn register(
    env: &mut Environment<'_>,
    s: &Settings,
    ctx: FetchContext,
    deadline: Instant,
    base: bool,
) {
    env.add_function("UrlEncode", encode);
    env.add_function("UrlDecode", |s: &str| {
        decode(&s.replace('+', " ")).replace(['\r', '\n'], "")
    });
    env.add_function("trim_of", trim_of);
    env.add_function("trim", |s: &str| trim_of(s, " "));
    env.add_function("find", |s: &str, expr: &str| {
        pattern(expr).is_some_and(|re| re.is_match(s.as_bytes()).unwrap_or(false))
    });
    env.add_function("replace", replace);
    let prefix = s.managed_config_prefix.clone();
    env.add_function("getLink", move |v: &str| format!("{prefix}{v}"));
    env.add_function("startsWith", |s: &str, prefix: &str| s.starts_with(prefix));
    env.add_function("endsWith", |s: &str, suffix: &str| s.ends_with(suffix));
    // The two remaining callback names, and/or, are reserved by the Inja
    // parser. They work as short-circuit operators, never as function calls.
    env.add_function("bool", |s: &str| {
        i64::from(s == "1" || s.eq_ignore_ascii_case("true"))
    });
    env.add_function("string", |n: i64| n.to_string());

    let s = s.clone();
    let strict = !base || s.resource_control == "force_max";
    // The fetch layer owns HTTP caching. Only the async flow resolves each
    // distinct template URL once even with its HTTP cache disabled.
    let reuse = s.resource_control == "force_max";
    let cache = Mutex::new((HashMap::<String, Value>::new(), MAX_BYTES));
    env.add_function("fetch", move |addr: &str| -> Result<Value, Error> {
        // webGet does not grant template callbacks arbitrary file access.
        if Instant::now() >= deadline {
            return Err(invalid());
        }
        if !(addr.starts_with("data:") || addr.contains("://")) {
            return if strict {
                Err(invalid())
            } else {
                Ok(Value::from(""))
            };
        }
        let mut cache = cache.lock().map_err(|_| invalid())?;
        let (entries, remaining) = &mut *cache;
        if reuse && let Some(content) = entries.get(addr) {
            return Ok(content.clone());
        }
        if s.max_allowed_rulesets != 0
            && entries.len() >= s.max_allowed_rulesets
            && !entries.contains_key(addr)
        {
            return Err(invalid());
        }
        let text = match fetch::read(&s, addr, Kind::Config, ctx, deadline, None) {
            Ok(body) => body.text().map_err(|_| invalid())?,
            // Synchronous base templates historically allow HTTP error pages
            // to contribute an empty string. Policy and size errors propagate.
            Err("failed response" | "empty data URL") if !strict => String::new(),
            Err(_) => return Err(invalid()),
        };
        if strict && text.is_empty() {
            return Err(invalid());
        }
        *remaining = remaining
            .checked_sub(addr.len() + text.len())
            .ok_or_else(invalid)?;
        let content = Value::from(text);
        entries.insert(
            addr.to_owned(),
            if reuse {
                content.clone()
            } else {
                Value::UNDEFINED
            },
        );
        Ok(content)
    });
    builtins(env, deadline);
}

// Inja reads the numeric prefix with stoi/stod, ignoring a trailing unit.
fn numeric_prefix(value: &Value, decimal: bool) -> Result<&str, Error> {
    let input = value.as_str().ok_or_else(invalid)?.trim_ascii_start();
    let bytes = input.as_bytes();
    let mut i = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let digits = |at: usize| {
        bytes[at..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let mut n = digits(i);
    i += n;
    if decimal && bytes.get(i) == Some(&b'.') {
        i += 1;
        let fraction = digits(i);
        n += fraction;
        i += fraction;
    }
    if n == 0 {
        return Err(invalid());
    }
    if decimal && matches!(bytes.get(i), Some(b'e' | b'E')) {
        let exp = i + 1 + usize::from(matches!(bytes.get(i + 1), Some(b'+' | b'-')));
        let count = digits(exp);
        if count != 0 {
            i = exp + count;
        }
    }
    Ok(&input[..i])
}

fn builtins(env: &mut Environment<'_>, deadline: Instant) {
    env.add_function("__exponent", |v: Value| {
        if let Some(n) = v.as_i64().filter(|n| *n < 0) {
            Value::from(n as f64)
        } else {
            v
        }
    });
    env.add_function(
        "__lookup",
        |mut value: Value, path: &str| -> Result<Value, Error> {
            for key in path.split('.') {
                if value.is_undefined() {
                    break;
                }
                value = match key.parse::<usize>() {
                    Ok(index) => value.get_item_by_index(index)?,
                    Err(_) => value.get_attr(key)?,
                };
            }
            Ok(value)
        },
    );
    env.add_function("__optional", |v: Value| {
        if v.is_undefined() { vec![] } else { vec![v] }
    });
    env.add_function("__pairs", filters::items);
    env.add_function("at", |v: Value, key: Value| v.get_item(&key));
    env.add_function("existsIn", |v: Value, key: &str| {
        v.get_attr(key).is_ok_and(|v| !v.is_undefined())
    });
    env.add_function("length", |v: Value| {
        v.as_str()
            .map(str::len)
            .or_else(|| v.len())
            .unwrap_or(usize::from(!v.is_none()))
    });
    env.add_function("isArray", |v: Value| {
        matches!(v.kind(), ValueKind::Seq | ValueKind::Iterable)
    });
    env.add_function("isString", |v: Value| v.kind() == ValueKind::String);
    env.add_function("isObject", |v: Value| v.kind() == ValueKind::Map);
    env.add_function("isBoolean", |v: Value| v.kind() == ValueKind::Bool);
    env.add_function("isNumber", |v: Value| v.is_number());
    env.add_function("isInteger", |v: Value| v.is_integer());
    env.add_function("isFloat", |v: Value| v.is_number() && !v.is_integer());
    env.add_function("odd", |n: i64| n % 2 != 0);
    env.add_function("even", |n: i64| n % 2 == 0);
    env.add_function("divisibleBy", |n: i64, d: i64| n.checked_rem(d) == Some(0));
    env.add_function("range", functions::range);
    env.add_function("upper", |s: &str| s.to_ascii_uppercase());
    env.add_function("lower", |s: &str| s.to_ascii_lowercase());
    env.add_function("capitalize", |s: &str| {
        let mut text = s.to_ascii_lowercase();
        if let Some(first) = text.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        text
    });
    env.add_function("first", filters::first);
    env.add_function("last", filters::last);
    env.add_function("int", |v: &Value| -> Result<i32, Error> {
        numeric_prefix(v, false)?.parse().map_err(|_| invalid())
    });
    env.add_function("float", |v: &Value| -> Result<f64, Error> {
        numeric_prefix(v, true)?.parse().map_err(|_| invalid())
    });
    env.add_function("round", |n: f64, precision: i32| -> Result<Value, Error> {
        let factor = 10_f64.powi(precision);
        let value = (n * factor).round() / factor;
        if !value.is_finite() {
            return Err(invalid());
        }
        // Inja returns an integer when zero decimal places are requested.
        Ok(if precision == 0 {
            Value::from(value as i32)
        } else {
            Value::from(value)
        })
    });
    env.add_function(
        "join",
        move |values: Value, separator: &str| -> Result<String, Error> {
            let mut joined = Output {
                bytes: Vec::new(),
                charge: sce_runtime::working(0).map_err(|_| invalid())?,
                deadline,
            };
            for (index, value) in values.try_iter()?.enumerate() {
                if index > 0 {
                    joined
                        .write_all(separator.as_bytes())
                        .map_err(|_| invalid())?;
                }
                if let Some(s) = value.as_str() {
                    joined.write_all(s.as_bytes()).map_err(|_| invalid())?;
                } else {
                    serde_json::to_writer(&mut joined, &value).map_err(|_| invalid())?;
                }
            }
            String::from_utf8(joined.bytes).map_err(|_| invalid())
        },
    );
    env.add_function("min", filters::min);
    env.add_function("max", filters::max);
    env.add_function("sort", filters::sort);
}
