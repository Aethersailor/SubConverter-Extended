use super::{Limits, files, http, node};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rquickjs::{Ctx, Function, Object, Result};
use std::{
    io::{self, Write},
    path::Path,
    sync::OnceLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn url_arg(url: String, key: String) -> String {
    let pattern = format!("{key}=");
    url.rmatch_indices(&pattern)
        .find_map(|(i, _)| {
            (i == 0 || matches!(url.as_bytes()[i - 1], b'&' | b'?')).then(|| {
                url[i + pattern.len()..]
                    .split('&')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
        })
        .unwrap_or_default()
}

// Historical names are reversed. btoa also accepts two required flags,
// URL-safe input and preservation of already decoded subscription links.
fn decode(input: String, url_safe: bool, preserve: bool) -> String {
    if preserve && input.contains("://") {
        return input;
    }
    let mut buf = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for b in input.bytes() {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            b'=' => break,
            b'\n' | b'\r' => continue,
            _ => {
                count = 0;
                buf.push(b);
                continue;
            }
        };
        bits = (bits << 6) | digit as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            buf.push((bits >> count) as u8);
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

// Rust's decimal conversion, like printf, rounds ties to even.
fn float(value: f64, kind: String, precision: i32, alternate: bool) -> String {
    let mut digits = if precision < 0 {
        6
    } else {
        precision.min(65535) as usize
    };
    let mut exponent = String::new();
    let mut mantissa = match kind.as_str() {
        "f" => format!("{value:.digits$}"),
        "a" => {
            let bits = value.to_bits();
            let raw = (bits >> 52) as i32;
            let exp = if value == 0.0 { 0 } else { raw.max(1) - 1023 };
            exponent = format!("p{exp:+}");
            let mut fraction = bits & ((1 << 52) - 1);
            if raw > 0 {
                fraction |= 1 << 52;
            }
            if precision < 0 {
                digits = 13;
            }
            let shift = 4 * (13_usize.saturating_sub(digits));
            if shift != 0 {
                let half = 1 << (shift - 1);
                fraction = (fraction + half - 1 + ((fraction >> shift) & 1)) >> shift;
            }
            let mut result = format!("{fraction:0width$x}", width = 1 + digits.min(13));
            result.insert(1, '.');
            if digits > 13 {
                result.push_str(&"0".repeat(digits - 13));
            }
            result
        }
        _ => {
            let general = kind == "g";
            if general {
                digits = digits.saturating_sub(1);
            }
            let scientific = format!("{value:.digits$e}");
            let Some((coefficient, exp)) = scientific.split_once('e') else {
                return scientific;
            };
            let exp = exp.parse::<i32>().unwrap_or(0);
            if general && (-4..=digits as i32).contains(&exp) {
                digits = (digits as i32 - exp).min(65535) as usize;
                format!("{value:.digits$}")
            } else {
                exponent = format!("e{exp:+03}");
                coefficient.to_owned()
            }
        }
    };
    if (kind == "g" && !alternate || kind == "a" && precision < 0) && mantissa.contains('.') {
        mantissa.truncate(mantissa.trim_end_matches('0').len());
    }
    if alternate && !mantissa.contains('.') {
        mantissa.push('.');
    }
    if !alternate && mantissa.ends_with('.') {
        mantissa.pop();
    }
    mantissa + &exponent
}

pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    root: &Path,
    limits: &Limits,
    tx: http::Sender,
) -> Result<Function<'js>> {
    let host = Object::new(ctx.clone())?;
    host.set(
        "time",
        Function::new(ctx.clone(), || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32
        })?,
    )?;
    host.set("arg", Function::new(ctx.clone(), url_arg)?)?;
    host.set(
        "atob",
        Function::new(ctx.clone(), |text: String| STANDARD.encode(text))?,
    )?;
    host.set("btoa", Function::new(ctx.clone(), decode)?)?;
    let stop = limits.clone();
    host.set(
        "sleep",
        Function::new(ctx.clone(), move |ms: i32| {
            let end = (Instant::now() + Duration::from_millis(ms.max(0) as u64)).min(stop.deadline);
            while let Some(left) = end.checked_duration_since(Instant::now()) {
                if stop.check().is_err() {
                    break;
                }
                std::thread::sleep(left.min(Duration::from_millis(10)));
            }
        })?,
    )?;
    files::install(ctx, &host, root, limits)?;
    let dir = root.to_owned();
    host.set(
        "kind",
        Function::new(ctx.clone(), move |name: String| {
            let path = dir.join(name);
            match path.metadata() {
                Ok(m) if m.is_dir() => "dir",
                Ok(m) if m.is_file() => "file",
                Ok(_) => "other",
                Err(_) => "",
            }
        })?,
    )?;
    host.set("float", Function::new(ctx.clone(), float)?)?;
    host.set(
        "puts",
        Function::new(ctx.clone(), |text: String| {
            let _ = io::stdout().write_all(text.as_bytes());
        })?,
    )?;
    host.set(
        "now",
        Function::new(ctx.clone(), || {
            static START: OnceLock<Instant> = OnceLock::new();
            START.get_or_init(Instant::now).elapsed().as_secs_f64() * 1000.0
        })?,
    )?;
    host.set(
        "gc",
        Function::new(ctx.clone(), |ctx: Ctx<'js>| ctx.run_gc())?,
    )?;
    host.set("cwd", root.to_string_lossy().as_ref())?;
    host.set(
        "platform",
        if cfg!(windows) {
            "win32"
        } else {
            std::env::consts::OS
        },
    )?;
    host.set("pid", std::process::id())?;
    host.set(
        "env",
        Function::new(ctx.clone(), |key: String| std::env::var(key).ok())?,
    )?;
    host.set(
        "log",
        Function::new(ctx.clone(), |line: String| {
            let _ = writeln!(io::stdout(), "{line}");
        })?,
    )?;
    host.set(
        "fetch",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, obj: Object<'js>| {
            http::fetch(ctx, obj, &tx)
        })?,
    )?;
    let defaults = node::project(
        ctx,
        &sce_core::Node {
            data: serde_json::Value::Null,
            group: 0,
            tag: String::new(),
        },
        0,
        false,
    )?;
    // Evaluate the declarations as expressions so the helpers stay off globalThis.
    let bootstrap: Function = ctx.eval(concat!("(", include_str!("bootstrap.js"), ")"))?;
    let stdio: Function = ctx.eval(concat!("(", include_str!("stdio.js"), ")"))?;
    bootstrap.call((host, defaults, stdio))
}
