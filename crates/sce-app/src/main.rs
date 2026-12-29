#![forbid(unsafe_code)]
mod clash;
mod convert;
mod dashboard;
mod explain;
mod fetch;
mod generator;
mod pages;
mod portable;
mod rule_provider;
mod rules;
mod server;
mod shared;
mod template;
mod transform;
mod upload;

use sce_config::Settings;
use serde_json::json;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

const VERSION: &str = match option_env!("SCE_VERSION") {
    Some(v) => v,
    None => "dev",
};
const BUILD_ID: &str = match option_env!("SCE_BUILD_ID") {
    Some(v) => v,
    None => "",
};

struct RuntimeState(Option<PathBuf>);

#[cfg(unix)]
fn limit_stderr_log() {
    use rustix::fs::{FileType, SeekFrom, fstat, ftruncate, seek};
    static LIMIT: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        env::var("SUBCONVERTER_LOG_FILE_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim_start().parse().ok())
            .unwrap_or_default()
    });
    // OpenWrt redirects stderr in procd without passing --log. Check the
    // actual descriptor, leaving terminals and service manager pipes alone.
    if *LIMIT > 0
        && let Ok(stat) = fstat(io::stderr())
        && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_size >= *LIMIT
        && ftruncate(io::stderr(), 0).is_ok()
    {
        let _ = seek(io::stderr(), SeekFrom::Start(0));
    }
}

fn log(text: &str) {
    use std::io::Write;
    let mut stderr = io::stderr().lock();
    #[cfg(unix)]
    limit_stderr_log();
    let _ = writeln!(stderr, "{text}");
}

fn redirect_log(path: &Path) {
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
        Ok(()) => log("LOG_REDIRECT_ACTIVE mode=append rotation=external"),
        Err(e) => log(&format!(
            "LOG_REDIRECT_FAILED stage={stage} errno={} action=continue-with-stderr",
            e.raw_os_error().unwrap_or_default()
        )),
    }
}

impl RuntimeState {
    fn publish(s: &Settings) -> Self {
        let path = env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE")
            .filter(|v| !v.is_empty())
            .map(|p| s.root.join(p));
        let record = json!({"schema":1,"pid":std::process::id(),"listen_address":s.listen_address,
            "listen_port":s.listen_port,"statistics_enabled":s.statistics_enabled,"version":VERSION,"build_id":BUILD_ID});
        if let Some(p) = &path {
            let result = (|| -> io::Result<()> {
                let mut file =
                    tempfile::NamedTempFile::new_in(p.parent().unwrap_or(Path::new(".")))?;
                serde_json::to_writer(file.as_file_mut(), &record)?;
                file.as_file().sync_all()?;
                file.persist(p)?;
                Ok(())
            })();
            if result.is_err() {
                log("RUNTIME_STATE_WRITE_FAILED action=continue-without-state");
                return Self(None);
            }
        }
        Self(path)
    }
}
impl Drop for RuntimeState {
    fn drop(&mut self) {
        if let Some(p) = &self.0
            && let Ok(data) = fs::read(p)
            && let Ok(record) = serde_json::from_slice::<serde_json::Value>(&data)
            && record["pid"] == std::process::id()
        {
            let _ = fs::remove_file(p);
        }
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    portable::select()?;
    if !curl::Version::get().feature_ssl() {
        return Err("the selected libcurl has no TLS support".into());
    }
    let root = if env::var("SUBCONVERTER_PORTABLE_RUNTIME").as_deref() == Ok("1") {
        env::current_dir()?
    } else {
        env::current_exe()?
            .parent()
            .ok_or("invalid program location")?
            .to_owned()
    };
    let mut args = env::args_os().skip(1);
    let mut pref = None;
    let mut cfw = false;
    let mut generate = false;
    let mut artifacts = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-f" | "--file") => {
                pref = Some(PathBuf::from(args.next().ok_or("missing preference path")?))
            }
            Some("-cfw") => cfw = true,
            Some("-g" | "--gen") => generate = true,
            Some("--artifact") => {
                artifacts = Some(
                    args.next()
                        .ok_or("missing artifact name")?
                        .into_string()
                        .map_err(|_| "invalid artifact name")?,
                )
            }
            Some("-l" | "--log") => {
                if let Some(path) = args.next() {
                    redirect_log(&root.join(path));
                } else {
                    log("LOG_REDIRECT_FAILED reason=missing-path action=continue-with-stderr");
                }
            }
            // Legacy wrappers can supply options intended for the launcher.
            _ => {}
        }
    }
    let mut settings = Settings::discover_with(&root, pref.as_deref(), fetch::preference_import)?;
    for warning in &settings.warnings {
        log(&format!("PREFERENCE_WARNING {warning}"))
    }
    let controller = sce_runtime::Controller::new(&mut settings)?;
    if generate {
        std::process::exit(generator::run(&settings, artifacts.as_deref()))
    }
    let mut builder = if settings.resource_control == "compat" && controller.worker_threads() == 1 {
        // A single-core deployment can run socket I/O on the main thread.
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(controller.worker_threads());
        builder
    };
    let runtime = builder
        .enable_all()
        // Retire idle workers after bursts, before a subsequent serial
        // conversion can populate a separate heap on every parked thread.
        .thread_keep_alive(std::time::Duration::from_millis(100))
        .max_blocking_threads(controller.blocking_threads())
        .build()?;
    let remaining = runtime.block_on(server::serve(Arc::new(settings), cfw, controller))?;
    runtime.shutdown_timeout(remaining);
    Ok(())
}
