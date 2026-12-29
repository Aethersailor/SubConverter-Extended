//! The stdio facade has no native file descriptors. Open files live in
//! QuickJS-owned buffers and flush through the same atomic writer as fileWrite.
use super::Limits;
use rquickjs::{Array, ArrayBuffer, Ctx, Function, Object, Result, prelude::List};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

fn read_bytes(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    if !path.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut data = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(data)
}

pub(super) fn read(root: &Path, name: &str, confined: bool, max: usize) -> Option<String> {
    let path = root.join(name).canonicalize().ok()?;
    if confined && !path.starts_with(root) {
        return None;
    }
    let bytes = read_bytes(&path, max).ok()?;
    Some(
        String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
    )
}

// Trusted configuration can deliberately specify an absolute path. Script
// inputs from requests are never accepted here. Serialize append transactions
// so two successful writers cannot silently discard each other's updates.
fn write(
    path: &Path,
    content: &[u8],
    overwrite: bool,
    limits: &Limits,
    root: Option<&Path>,
) -> io::Result<i32> {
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
    if root.is_some_and(|root| !target.starts_with(root)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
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
    temp.write_all(content)?;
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

fn errno(err: io::Error) -> i32 {
    match err.kind() {
        io::ErrorKind::NotFound => 2,
        io::ErrorKind::PermissionDenied => 13,
        io::ErrorKind::NotADirectory => 20,
        io::ErrorKind::IsADirectory => 21,
        io::ErrorKind::InvalidInput => 22,
        io::ErrorKind::FileTooLarge => 27,
        _ => err.raw_os_error().unwrap_or(5),
    }
}

fn resolve(root: &Path, name: &str) -> io::Result<PathBuf> {
    if name.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    root.join(name).canonicalize()
}

// Restrict the additional std/os methods to the preference directory. Resolve
// the parent for lstat/readlink and for outputs that do not yet exist.
fn scoped(root: &Path, name: &str, follow: bool) -> io::Result<PathBuf> {
    let raw = root.join(name);
    let path = if !follow && let (Some(parent), Some(file)) = (raw.parent(), raw.file_name()) {
        parent.canonicalize()?.join(file)
    } else {
        resolve(root, name)?
    };
    if !path.starts_with(root) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

fn open(root: &Path, name: &str, mode: &str, limits: &Limits) -> io::Result<Vec<u8>> {
    let path = match scoped(root, name, true) {
        Ok(path) => path,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && !mode.starts_with('r')
                && !name.is_empty() =>
        {
            let path = scoped(root, name, false)?;
            if path.symlink_metadata().is_ok() {
                return Err(e);
            }
            path
        }
        Err(e) => return Err(e),
    };
    if path.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    if mode != "r" && path.metadata().is_ok_and(|m| m.permissions().readonly()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if mode.starts_with('w') || !path.exists() {
        if write(&path, &[], mode.starts_with('w'), limits, Some(root))? < 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok(Vec::new());
    }
    read_bytes(&path, limits.max_io)
}

fn stat<'js>(ctx: &Ctx<'js>, m: fs::Metadata) -> Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        obj.set("dev", m.dev())?;
        obj.set("ino", m.ino())?;
        obj.set("mode", m.mode())?;
        obj.set("nlink", m.nlink())?;
        obj.set("uid", m.uid())?;
        obj.set("gid", m.gid())?;
        obj.set("rdev", m.rdev())?;
        obj.set("size", m.size())?;
        obj.set("blocks", m.blocks())?;
        obj.set("atime", m.atime() * 1000 + m.atime_nsec() / 1_000_000)?;
        obj.set("mtime", m.mtime() * 1000 + m.mtime_nsec() / 1_000_000)?;
        obj.set("ctime", m.ctime() * 1000 + m.ctime_nsec() / 1_000_000)?;
    }
    #[cfg(not(unix))]
    {
        use std::time::UNIX_EPOCH;
        let kind = if m.is_dir() { 0o040000 } else { 0o100000 };
        let access = if m.permissions().readonly() {
            0o444
        } else {
            0o666
        };
        obj.set("dev", 0)?;
        obj.set("ino", 0)?;
        obj.set("mode", kind | access)?;
        obj.set("nlink", 1)?;
        obj.set("uid", 0)?;
        obj.set("gid", 0)?;
        obj.set("rdev", 0)?;
        obj.set("size", m.len())?;
        for (key, value) in [
            ("atime", m.accessed()),
            ("mtime", m.modified()),
            ("ctime", m.created()),
        ] {
            let stamp = value.ok().and_then(|v| v.duration_since(UNIX_EPOCH).ok());
            obj.set(key, stamp.unwrap_or_default().as_millis() as f64)?;
        }
    }
    Ok(obj)
}

pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    host: &Object<'js>,
    root: &Path,
    limits: &Limits,
) -> Result<()> {
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "write",
        Function::new(
            ctx.clone(),
            move |name: String, content: String, overwrite: bool| {
                write(&dir.join(name), content.as_bytes(), overwrite, &stop, None).unwrap_or(-1)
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
    host.set("maxIO", limits.max_io)?;
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "open",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, name: String, mode: String| -> Result<_> {
                let data = if stop.check().is_ok() {
                    open(&dir, &name, &mode, &stop)
                } else {
                    Err(io::ErrorKind::Interrupted.into())
                };
                match data {
                    Ok(bytes) => Ok(List((Some(ArrayBuffer::new_copy(ctx, bytes)?), 0))),
                    Err(e) => Ok(List((None, errno(e)))),
                }
            },
        )?,
    )?;
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "save",
        Function::new(
            ctx.clone(),
            move |name: String, buffer: ArrayBuffer<'js>, append: bool| {
                let Some(bytes) = buffer.as_bytes() else {
                    return -22;
                };
                let result = scoped(&dir, &name, true)
                    .and_then(|path| write(&path, bytes, !append, &stop, Some(&dir)));
                match result {
                    Ok(v) if v >= 0 => 0,
                    Ok(_) => -5,
                    Err(e) => -errno(e),
                }
            },
        )?,
    )?;
    let dir = root.to_owned();
    host.set(
        "realpath",
        Function::new(ctx.clone(), move |name: String| {
            match resolve(&dir, &name) {
                Ok(path) => List((path.to_string_lossy().into_owned(), 0)),
                Err(e) => List((String::new(), errno(e))),
            }
        })?,
    )?;
    let dir = root.to_owned();
    host.set(
        "readlink",
        Function::new(ctx.clone(), move |name: String| {
            match scoped(&dir, &name, false).and_then(fs::read_link) {
                Ok(path) => List((path.to_string_lossy().into_owned(), 0)),
                Err(e) => List((String::new(), errno(e))),
            }
        })?,
    )?;
    let dir = root.to_owned();
    host.set(
        "stat",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, name: String, follow: bool| -> Result<_> {
                match scoped(&dir, &name, follow).and_then(fs::symlink_metadata) {
                    Ok(m) => Ok(List((Some(stat(&ctx, m)?), 0))),
                    Err(e) => Ok(List((None, errno(e)))),
                }
            },
        )?,
    )?;
    let dir = root.to_owned();
    let stop = limits.clone();
    host.set(
        "readdir",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, name: String| -> Result<_> {
                let names = Array::new(ctx.clone())?;
                let entries = match scoped(&dir, &name, true).and_then(fs::read_dir) {
                    Ok(dir) => dir,
                    Err(e) => return Ok(List((names, errno(e)))),
                };
                names.set(0, ".")?;
                names.set(1, "..")?;
                let mut remaining = stop.max_io;
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => return Ok(List((names, errno(e)))),
                    };
                    let file = entry.file_name();
                    let name = file.to_string_lossy();
                    if name.len() > remaining || stop.check().is_err() {
                        return Ok(List((Array::new(ctx)?, 27)));
                    }
                    remaining -= name.len();
                    names.set(names.len(), name.as_ref())?;
                }
                Ok(List((names, 0)))
            },
        )?,
    )?;
    host.set(
        "strerror",
        Function::new(ctx.clone(), |n: i32| {
            let text = io::Error::from_raw_os_error(n).to_string();
            text.split(" (os error ")
                .next()
                .unwrap_or_default()
                .to_owned()
        })?,
    )?;
    host.set(
        "encode",
        Function::new(ctx.clone(), |ctx: Ctx<'js>, text: String| {
            ArrayBuffer::new_copy(ctx, text.as_bytes())
        })?,
    )?;
    host.set(
        "decode",
        Function::new(
            ctx.clone(),
            |buf: ArrayBuffer<'js>, start: usize, count: usize| {
                let bytes = buf.as_bytes().unwrap_or_default();
                let span = bytes
                    .get(start..start.saturating_add(count))
                    .unwrap_or_default();
                String::from_utf8_lossy(span).into_owned()
            },
        )?,
    )?;
    Ok(())
}
