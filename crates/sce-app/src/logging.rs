use std::{
    fs,
    io::{self, Write},
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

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

pub(crate) fn security_posture(settings: &sce_config::Settings) {
    use sce_config::{Format, SecurityProfile};
    let profile = settings.security_profile.as_str();
    if enabled(Level::Info) {
        let file = settings
            .document
            .get("security", "allow_public_upload")
            .map(|_| match settings.document.format {
                Format::Ini => "file:ini",
                Format::Toml => "file:toml",
                Format::Yaml => "file:yaml",
            });
        let from_environment =
            std::env::var("SUBCONVERTER_ALLOW_PUBLIC_UPLOAD").is_ok_and(|v| !v.is_empty());
        let source = match (from_environment, file) {
            (true, Some(file)) => format!("environment file_candidate={file}"),
            (true, None) => "environment".to_owned(),
            (false, file) => file.unwrap_or("builtin-default").to_owned(),
        };
        let effective = if settings.is_public_upload_allowed() {
            "allowed"
        } else {
            "blocked"
        };
        let reason = match settings.security_profile {
            SecurityProfile::Lan => "lan-compatibility",
            SecurityProfile::Strict => "strict-policy",
            SecurityProfile::Public => "public-upload-setting",
        };
        write(
            Level::Info,
            &format!(
                "SECURITY_UPLOAD_EFFECTIVE profile={profile} configured_allow_public_upload={} source={source} effective={effective} reason={reason}",
                settings.allow_public_upload
            ),
        );
    }
    if settings.security_profile == SecurityProfile::Lan
        && matches!(settings.listen_address.as_str(), "0.0.0.0" | "::" | "[::]")
    {
        let address = if settings.listen_address == "::" {
            "[::]"
        } else {
            &settings.listen_address
        };
        write(
            Level::Warn,
            &format!(
                "SECURITY_EXPOSURE_POSSIBLE profile=lan bind={address}:{} public_reachability=unknown 请核实端口发布、防火墙与反向代理。公网部署请显式使用 public 或 strict。",
                settings.listen_port
            ),
        );
    }
}

enum Message {
    Response(Level, String),
    Drain(oneshot::Sender<()>),
}

static WRITER: OnceLock<mpsc::Sender<Message>> = OnceLock::new();
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// A stalled stderr reader must never occupy a Tokio worker or a conversion
/// permit. Only service events use this queue. Startup and CLI logs stay synchronous.
pub(crate) fn response(level: Level, text: String) {
    if !enabled(level) {
        return;
    }
    let writer = WRITER.get_or_init(|| {
        let (tx, rx) = mpsc::channel(1024);
        // If the OS cannot create the thread, the channel closes. Never fall
        // back to a blocking write on the request thread.
        let _ = std::thread::Builder::new()
            .name("response-log".into())
            .spawn(move || consume(rx));
        tx
    });
    if writer.try_send(Message::Response(level, text)).is_err() {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

fn consume(mut rx: mpsc::Receiver<Message>) {
    while let Some(message) = rx.blocking_recv() {
        // Keep the level in effect at enqueue time across configuration reloads.
        if let Message::Response(level, ref text) = message {
            emit(level, text);
        }
        if rx.is_empty() || matches!(message, Message::Drain(_)) {
            let lost = DROPPED.swap(0, Ordering::Relaxed);
            if lost != 0 && enabled(Level::Warn) {
                emit(
                    Level::Warn,
                    &format!("HTTP_RESPONSE_LOG_DROPPED count={lost}"),
                );
            }
        }
        if let Message::Drain(done) = message {
            let _ = done.send(());
        }
    }
}

/// The caller applies the service's remaining shutdown deadline to both
/// waiting for a queue slot and waiting for previously queued writes.
pub(crate) async fn drain() {
    if let Some(writer) = WRITER.get() {
        let (done, pending) = oneshot::channel();
        if writer.send(Message::Drain(done)).await.is_ok() {
            let _ = pending.await;
        }
    }
}

/// Callers supply only safe event fields. Check enabled before computing them.
pub(crate) fn write(level: Level, text: &str) {
    if enabled(level) {
        emit(level, text);
    }
}

fn emit(level: Level, text: &str) {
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
