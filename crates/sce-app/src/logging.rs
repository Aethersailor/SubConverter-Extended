use std::{
    fs,
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU8, Ordering},
};

// The CLI can redirect stderr before preferences have been read.
static THRESHOLD: AtomicU8 = AtomicU8::new(Level::Info as u8);

#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Level {
    Fatal,
    Error,
    Warn,
    Info,
    Debug,
    Verbose,
}

pub(crate) fn configure(level: &str) {
    // sce-config already normalizes the file and environment values.
    let level = match level {
        "fatal" => Level::Fatal,
        "error" => Level::Error,
        "warn" => Level::Warn,
        "debug" => Level::Debug,
        "verbose" => Level::Verbose,
        _ => Level::Info,
    };
    THRESHOLD.store(level as u8, Ordering::Relaxed);
}

pub(crate) fn enabled(level: Level) -> bool {
    level as u8 <= THRESHOLD.load(Ordering::Relaxed)
}

/// Callers supply only safe event fields. Check enabled before computing them.
pub(crate) fn write(level: Level, text: &str) {
    if !enabled(level) {
        return;
    }
    let label = match level {
        Level::Fatal => "FATL",
        Level::Error => "ERRO",
        Level::Warn => "WARN",
        Level::Info => "INFO",
        Level::Debug => "DEBG",
        Level::Verbose => "VERB",
    };
    let mut stderr = io::stderr().lock();
    #[cfg(unix)]
    limit_stderr_log(&stderr);
    let _ = writeln!(stderr, "[{label}] {text}");
}

#[cfg(unix)]
fn limit_stderr_log(stderr: &io::StderrLock<'_>) {
    use rustix::fs::{FileType, SeekFrom, fstat, ftruncate, seek};
    static LIMIT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::env::var("SUBCONVERTER_LOG_FILE_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim_start().parse().ok())
            .unwrap_or_default()
    });
    // OpenWrt redirects stderr in procd without passing --log. Check the
    // actual descriptor, leaving terminals and service manager pipes alone.
    if *LIMIT > 0
        && let Ok(stat) = fstat(stderr)
        && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_size >= *LIMIT
        && ftruncate(stderr, 0).is_ok()
    {
        let _ = seek(stderr, SeekFrom::Start(0));
    }
}

pub(crate) fn redirect(path: &Path) {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    let mut stage = "open";
    let result = options
        .create(true)
        .append(true)
        .open(path)
        .and_then(|file| {
            stage = "dup2";
            #[cfg(unix)]
            return rustix::stdio::dup2_stderr(file).map_err(io::Error::from);
            #[cfg(windows)]
            return sce_platform::redirect_stderr(file);
        });
    match result {
        Ok(()) => write(
            Level::Info,
            "LOG_REDIRECT_ACTIVE mode=append rotation=external",
        ),
        Err(e) if enabled(Level::Error) => write(
            Level::Error,
            &format!(
                "LOG_REDIRECT_FAILED stage={stage} errno={} action=continue-with-stderr",
                e.raw_os_error().unwrap_or_default()
            ),
        ),
        Err(_) => {}
    }
}
