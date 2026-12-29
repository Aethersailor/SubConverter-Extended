use super::{Limits, http, node};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rquickjs::{Ctx, Function, Object, Result};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) fn read(root: &Path, name: &str, confined: bool, max: usize) -> Option<String> {
    let path = root.join(name).canonicalize().ok()?;
    if (confined && !path.starts_with(root)) || !path.is_file() {
        return None;
    }
    let mut data = String::new();
    File::open(path)
        .ok()?
        .take(max as u64 + 1)
        .read_to_string(&mut data)
        .ok()?;
    (data.len() <= max).then_some(data)
}

// Trusted configuration can deliberately specify an absolute path. Script
// inputs from requests are never accepted here. Serialize append transactions
// so two successful writers cannot silently discard each other's updates.
fn write(path: &Path, content: &str, overwrite: bool, limits: &Limits) -> io::Result<i32> {
    static WRITES: Mutex<()> = Mutex::new(());
    let _guard = WRITES
        .lock()
        .map_err(|_| io::Error::other("script write lock"))?;
    if limits.check().is_err() || content.len() > limits.max_io {
        return Ok(-1);
    }
    let existing = match path.symlink_metadata() {
        Ok(_) => Some(path.canonicalize()?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let target = existing.as_deref().unwrap_or(path);
    let Some(parent) = target.parent() else {
        return Ok(-1);
    };
    if existing.is_some() && !target.is_file() {
        return Ok(-1);
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    if existing.is_some() {
        let metadata = target.metadata()?;
        if metadata.permissions().readonly() {
            return Ok(-1);
        }
        if !overwrite {
            let mut in_file = File::open(target)?;
            let mut buf = [0; 16 * 1024];
            loop {
                if limits.check().is_err() {
                    return Ok(-1);
                }
                let n = in_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                temp.write_all(&buf[..n])?;
            }
        }
        temp.as_file().set_permissions(metadata.permissions())?;
    }
    temp.write_all(content.as_bytes())?;
    temp.as_file().sync_all()?;
    if limits.check().is_err() {
        return Ok(-1);
    }
    temp.persist(target)?;
    #[cfg(unix)]
    if File::open(parent).and_then(|dir| dir.sync_all()).is_err() {
        return Ok(1);
    }
    Ok(0)
}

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

fn module(root: &Path, name: &str, limit: usize) -> Option<PathBuf> {
    let mut path = root.join(name);
    if path.is_dir() {
        let main = read(&path, "package.json", false, limit)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|pkg| Some(path.join(pkg["main"].as_str()?)));
        path = [
            main,
            Some(path.join("index.js")),
            Some(path.join("main.js")),
        ]
        .into_iter()
        .flatten()
        .find(|p| p.is_file())?;
    } else if !path.is_file() && !name.ends_with(".js") {
        path = root.join(format!("{name}.js"));
    }
    path.is_file().then(|| path.canonicalize().ok()).flatten()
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
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "write",
        Function::new(
            ctx.clone(),
            move |name: String, content: String, overwrite: bool| {
                write(&dir.join(name), &content, overwrite, &stop).unwrap_or(-1)
            },
        )?,
    )?;
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "read",
        Function::new(ctx.clone(), move |name: String, confined: bool| {
            stop.check().ok()?;
            read(&dir, &name, confined, stop.max_io)
        })?,
    )?;
    let dir = root.to_owned();
    let max = limits.max_io;
    host.set(
        "module",
        Function::new(ctx.clone(), move |name: String| {
            module(&dir, &name, max).map(|p| p.to_string_lossy().replace('\\', "/"))
        })?,
    )?;
    let dir = root.to_owned();
    host.set(
        "realpath",
        Function::new(ctx.clone(), move |name: String| {
            dir.join(name)
                .canonicalize()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        })?,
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
    let bootstrap: Function = ctx.eval(include_str!("bootstrap.js"))?;
    bootstrap.call((host, defaults))
}
