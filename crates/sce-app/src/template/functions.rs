use super::{MAX_BYTES, Output, invalid};
use crate::fetch::{self, Kind};
use minijinja::{Environment, Error, Value, filters, functions, value::ValueKind};
use sce_config::{FetchContext, Settings};
use sce_core::{decode, encode, group::pattern};
use std::{collections::HashMap, io::Write, sync::Mutex, time::Instant};

fn trim_of(text: &str, chars: &str) -> String {
    // v1 uses a single byte. A non-ASCII leading byte must never split a UTF-8 character.
    let trimmed = chars
        .chars()
        .next()
        .filter(char::is_ascii)
        .map_or(text, |c| text.trim_matches(c));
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

// These functions capture neither settings nor request state.
pub(super) fn register_static(env: &mut Environment<'_>) {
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
    env.add_function("startsWith", |s: &str, prefix: &str| s.starts_with(prefix));
    env.add_function("endsWith", |s: &str, suffix: &str| s.ends_with(suffix));
    // The two remaining callback names, and/or, are reserved by the Inja
    // parser. They work as short-circuit operators, never as function calls.
    env.add_function("bool", |s: &str| {
        i64::from(s == "1" || s.eq_ignore_ascii_case("true"))
    });
    env.add_function("string", |n: Value| {
        let number = match n.kind() {
            ValueKind::Bool => i32::from(n.is_true()),
            _ => integer(n)? as i32,
        };
        Ok::<_, Error>(number.to_string())
    });

    builtins(env);
}

pub(super) fn register(
    env: &mut Environment<'_>,
    s: &std::sync::Arc<Settings>,
    ctx: FetchContext,
    deadline: Instant,
    base: bool,
) {
    let prefix = s.managed_config_prefix.clone();
    env.add_function("getLink", move |v: &str| format!("{prefix}{v}"));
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
    env.add_function(
        "join",
        move |items: Value, separator: &str| -> Result<String, Error> {
            let mut joined = Output {
                bytes: Vec::new(),
                charge: sce_runtime::working(0).map_err(|_| invalid())?,
                deadline,
            };
            for (index, value) in values(&items)?.enumerate() {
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

// nlohmann::json iterates by value, including a single value for a scalar.
fn values(v: &Value) -> Result<impl Iterator<Item = Value> + '_, Error> {
    if v.is_undefined() {
        return Err(invalid());
    }
    let map = v.kind() == ValueKind::Map;
    let sequence = map || matches!(v.kind(), ValueKind::Seq | ValueKind::Iterable);
    let items = if sequence { Some(v.try_iter()?) } else { None };
    Ok(items
        .into_iter()
        .flatten()
        .map(move |item| {
            if map {
                v.get_item(&item).unwrap_or(Value::UNDEFINED)
            } else {
                item
            }
        })
        .chain((!sequence && !v.is_none()).then(|| v.clone())))
}

fn integer(v: Value) -> Result<i64, Error> {
    if !v.is_number() {
        return Err(invalid());
    }
    if v.is_integer() {
        return i64::try_from(v);
    }
    Ok(f64::try_from(v)? as i64)
}

// std::stod also accepts hexadecimal mantissas with an optional binary exponent.
fn float(value: &Value) -> Result<f64, Error> {
    let s = value.as_str().ok_or_else(invalid)?.trim_ascii_start();
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let Some(hex) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    else {
        return numeric_prefix(value, true)?.parse().map_err(|_| invalid());
    };
    let mut result = 0.0;
    let mut exponent = 0i32;
    let mut fraction = false;
    for (i, c) in hex.char_indices() {
        if let Some(digit) = c.to_digit(16) {
            result = result * 16.0 + f64::from(digit);
            if fraction {
                exponent = exponent.saturating_sub(4);
            }
        } else if c == '.' && !fraction {
            fraction = true;
        } else {
            if matches!(c, 'p' | 'P') {
                let exp = &hex[i + 1..];
                let end = exp
                    .bytes()
                    .enumerate()
                    .take_while(|&(j, b)| b.is_ascii_digit() || j == 0 && matches!(b, b'+' | b'-'))
                    .count();
                exponent = exponent.saturating_add(exp[..end].parse().unwrap_or(0));
            }
            break;
        }
    }
    let result = result * 2.0_f64.powi(exponent);
    Ok(if s.starts_with('-') { -result } else { result })
}

// Ranges and JSON arrays represent the same Inja type. Keep JSON booleans
// distinct from numbers even inside nested arrays or objects.
fn equal(a: &Value, b: &Value) -> Result<bool, Error> {
    use ValueKind::{Iterable, Map, Seq};
    match (a.kind(), b.kind()) {
        (Seq | Iterable, Seq | Iterable) => {
            let mut right = b.try_iter()?;
            for item in a.try_iter()? {
                let Some(other) = right.next() else {
                    return Ok(false);
                };
                if !equal(&item, &other)? {
                    return Ok(false);
                }
            }
            Ok(right.next().is_none())
        }
        (Map, Map) if a.len() == b.len() => {
            for key in a.try_iter()? {
                if !equal(&a.get_item(&key)?, &b.get_item(&key)?)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (left, right) => Ok(left == right && a == b),
    }
}

// MiniJinja allows string/list repetition and treats true as 1. Inja
// arithmetic uses JSON number types, with string concatenation only for +.
fn binary(op: &str, a: Value, b: Value) -> Result<Value, Error> {
    if a.is_undefined() || b.is_undefined() {
        return Err(invalid());
    }
    if matches!(op, "==" | "!=") {
        let equal = equal(&a, &b)?;
        return Ok(Value::from(equal == (op == "==")));
    }
    if matches!(op, "<" | ">" | "<=" | ">=") {
        let rank = |v: &Value| match v.kind() {
            ValueKind::None => 0,
            ValueKind::Bool => 1,
            ValueKind::Number => 2,
            ValueKind::Map => 3,
            ValueKind::Seq | ValueKind::Iterable => 4,
            _ => 5,
        };
        let cmp = rank(&a).cmp(&rank(&b)).then_with(|| a.cmp(&b));
        return Ok(Value::from(match op {
            "<" => cmp.is_lt(),
            ">" => cmp.is_gt(),
            "<=" => cmp.is_le(),
            _ => cmp.is_ge(),
        }));
    }
    if op == "+"
        && let (Some(left), Some(right)) = (a.as_str(), b.as_str())
    {
        if left.len() + right.len() > MAX_BYTES {
            return Err(invalid());
        }
        return Ok(Value::from(format!("{left}{right}")));
    }
    if !a.is_number() || !b.is_number() {
        return Err(invalid());
    }
    if op == "%" {
        return integer(a)?
            .checked_rem(integer(b)?)
            .map(Value::from)
            .ok_or_else(invalid);
    }
    if a.is_integer() && b.is_integer() && op != "/" {
        let (x, y) = (integer(a.clone())?, integer(b.clone())?);
        let value = match op {
            "+" => x.checked_add(y),
            "-" => x.checked_sub(y),
            "*" => x.checked_mul(y),
            "^" if y >= 0 => Some((x as f64).powf(y as f64) as i64),
            "^" => return Ok(Value::from((x as f64).powf(y as f64))),
            _ => None,
        };
        return value.map(Value::from).ok_or_else(invalid);
    }
    let (x, y) = (f64::try_from(a)?, f64::try_from(b)?);
    let result = match op {
        "+" => x + y,
        "-" => x - y,
        "*" => x * y,
        "/" if y != 0.0 => x / y,
        "^" => x.powf(y),
        _ => return Err(invalid()),
    };
    result
        .is_finite()
        .then(|| Value::from(result))
        .ok_or_else(invalid)
}

fn builtins(env: &mut Environment<'_>) {
    env.add_function("__required", |v: Value| {
        if v.is_undefined() {
            Err(invalid())
        } else {
            Ok(v)
        }
    });
    env.add_function("__binary", binary);
    env.add_function("__literal", |s: &str| {
        serde_json::from_str::<serde_json::Value>(s)
            .map(Value::from_serialize)
            .map_err(|_| invalid())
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
    env.add_function("__contains", |item: Value, container: Value| {
        if item.is_undefined() {
            return Err(invalid());
        }
        for candidate in values(&container)? {
            if equal(&item, &candidate)? {
                return Ok(true);
            }
        }
        Ok(false)
    });
    env.add_function("at", |v: Value, key: Value| {
        let item = match v.kind() {
            ValueKind::Map if key.as_str().is_some() => v.get_item(&key)?,
            ValueKind::Seq | ValueKind::Iterable => {
                v.get_item_by_index(usize::try_from(integer(key)?).map_err(|_| invalid())?)?
            }
            _ => return Err(invalid()),
        };
        if item.is_undefined() {
            Err(invalid())
        } else {
            Ok(item)
        }
    });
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
    env.add_function("odd", |n: Value| integer(n).map(|v| v % 2 != 0));
    env.add_function("even", |n: Value| integer(n).map(|v| v % 2 == 0));
    env.add_function("divisibleBy", |n: Value, d: Value| {
        Ok::<_, Error>(integer(n)?.checked_rem(integer(d)?) == Some(0))
    });
    env.add_function("range", |v: Value| {
        let n = usize::try_from(integer(v)?).map_err(|_| invalid())?;
        functions::range(isize::try_from(n).map_err(|_| invalid())?, None, None)
    });
    env.add_function("upper", |s: &str| s.to_ascii_uppercase());
    env.add_function("lower", |s: &str| s.to_ascii_lowercase());
    env.add_function("capitalize", |s: &str| {
        let mut text = s.to_ascii_lowercase();
        if let Some(first) = text.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        text
    });
    env.add_function("first", |v: &Value| values(v)?.next().ok_or_else(invalid));
    env.add_function("last", |v: &Value| values(v)?.last().ok_or_else(invalid));
    env.add_function("int", |v: &Value| -> Result<i32, Error> {
        numeric_prefix(v, false)?.parse().map_err(|_| invalid())
    });
    env.add_function("float", float);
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
    env.add_function("min", |v: &Value| values(v)?.min().ok_or_else(invalid));
    env.add_function("max", |v: &Value| values(v)?.max().ok_or_else(invalid));
    env.add_function("sort", |v: Value| {
        if !matches!(v.kind(), ValueKind::Seq | ValueKind::Iterable) {
            return Err(invalid());
        }
        let mut items = v.try_iter()?.collect::<Vec<_>>();
        items.sort();
        Ok(Value::from(items))
    });
}
