#![forbid(unsafe_code)]

// Network tasks and conversion workers frequently free each other's buffers.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod clash;
mod convert;
mod dashboard;
mod explain;
mod fetch;
mod generator;
mod logging;
mod output_file;
mod pages;
mod portable;
mod rule_provider;
mod rules;
mod server;
mod shared;
mod telemetry;
mod template;
mod transform;
mod upload;

use logging::Level;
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

fn log(text: &str) {
    if logging::enabled(Level::Warn) && sce_runtime::cancellation().is_some() {
        logging::response(Level::Warn, text.to_owned());
    } else {
        logging::write(Level::Warn, text);
    }
}

impl RuntimeState {
    fn publish(s: &Settings) -> Self {
        let path = sce_config::environment_os("SCE_RUNTIME_STATE_FILE").map(|p| s.root.join(p));
        let record = json!({"schema":1,"pid":std::process::id(),"listen_address":s.listen_address,
            "listen_port":s.listen_port,"statistics_enabled":s.statistics_enabled,"version":VERSION,"build_id":BUILD_ID});
        if let Some(p) = &path {
            let result = (|| -> io::Result<()> {
                let mut file =
                    tempfile::NamedTempFile::new_in(p.parent().unwrap_or(Path::new(".")))?;
                serde_json::to_writer(file.as_file_mut(), &record)?;
                file.as_file().sync_all()?;
                // On Windows a reader of the previous process's runtime.json
                // can briefly prevent replacement. Reuse the synced file and
                // leave the old record intact until the atomic rename succeeds.
                #[cfg(windows)]
                for delay in [5, 10, 20, 40, 80, 100] {
                    file = match file.persist(p) {
                        Ok(_) => return Ok(()),
                        // ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION
                        Err(e) if matches!(e.error.raw_os_error(), Some(5 | 32)) && p.is_file() => {
                            e.file
                        }
                        Err(e) => return Err(e.error),
                    };
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                }
                file.persist(p)?;
                Ok(())
            })();
            if let Err(err) = result {
                let reason = match err.raw_os_error() {
                    Some(code) => format!("errno={code}"),
                    None => format!("kind={:?}", err.kind()),
                };
                log(&format!(
                    "RUNTIME_STATE_WRITE_FAILED action=continue-without-state {reason}"
                ));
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
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Fatal startup failures are visible at every threshold.
            logging::write(Level::Fatal, &format!("Error: {error}"));
            portable::retry_startup().unwrap_or(std::process::ExitCode::FAILURE)
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    portable::select()?;
    if !curl::Version::get().feature_ssl() {
        return Err("the selected libcurl has no TLS support".into());
    }
    // A bare command found via PATH used the caller's working directory in
    // v1. Explicit executable paths still resolve relative to the binary.
    let mut args = env::args_os();
    let via_path = args
        .next()
        .is_some_and(|arg| Path::new(&arg).file_name() == Some(arg.as_os_str()));
    let root =
        if via_path || sce_config::environment("SCE_PORTABLE_RUNTIME").as_deref() == Some("1") {
            env::current_dir()?
        } else {
            env::current_exe()?
                .parent()
                .ok_or("invalid program location")?
                .to_owned()
        };
    // PREF_PATH belongs to the launchers. The packaged binary selector can
    // pass it through to its child, whereas a bare invocation uses discovery.
    let mut pref = sce_config::environment_os("SCE_PORTABLE_ROOT")
        .and_then(|_| env::var_os("PREF_PATH"))
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let mut cfw = false;
    let mut generate = false;
    let mut artifacts = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-f" | "--file") => {
                if let Some(path) = args.next() {
                    pref = Some(PathBuf::from(path));
                }
            }
            Some("-cfw") => cfw = true,
            Some("-g" | "--gen") => generate = true,
            Some("--artifact") => {
                if let Some(name) = args.next() {
                    artifacts = Some(name.into_string().map_err(|_| "invalid artifact name")?);
                }
            }
            Some("-l" | "--log") => {
                if let Some(path) = args.next() {
                    logging::redirect(&root.join(path));
                } else {
                    logging::write(
                        Level::Error,
                        "LOG_REDIRECT_FAILED reason=missing-path action=continue-with-stderr",
                    );
                }
            }
            // Legacy wrappers can supply options intended for the launcher.
            _ => {}
        }
    }
    let _run = if generate {
        None
    } else {
        portable::service_lock()?
    };
    let mut settings = Settings::discover_with(&root, pref.as_deref(), fetch::preference_import)?;
    logging::configure(&settings.log_level);
    if logging::enabled(Level::Debug) {
        logging::write(
            Level::Debug,
            &format!("LOG_LEVEL_CONFIGURED level={}", settings.log_level),
        );
    }
    if logging::enabled(Level::Warn) {
        // Only report conflicting names, once at startup. Do not expose values.
        for (key, value) in env::vars_os() {
            let Some(key) = key.to_str() else { continue };
            #[cfg(windows)]
            let key = key.to_ascii_uppercase();
            if let Some(suffix) = key.strip_prefix("SCE_")
                && !value.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                && env::var_os(format!("SUBCONVERTER_{suffix}"))
                    .is_some_and(|old| !old.is_empty() && old != value)
            {
                log(&format!("ENVIRONMENT_CONFLICT key=SCE_{suffix}"));
            }
        }
        for warning in &settings.warnings {
            log(&format!("PREFERENCE_WARNING {warning}"))
        }
    }
    let dedicated = settings.resource_control == "force_max";
    #[cfg(target_os = "linux")]
    if !generate && dedicated {
        use rustix::process::{Resource, getrlimit, setrlimit};
        let mut files = getrlimit(Resource::Nofile);
        if files.current != files.maximum {
            files.current = files.maximum;
            if setrlimit(Resource::Nofile, files).is_err() {
                log("NOFILE_RAISE_FAILED action=keep-current-limit");
            }
        }
    }
    let controller = sce_runtime::Controller::new(&mut settings)?;
    if dedicated || settings.resource_control == "compat" {
        sce_native::configure_conversion_runtime(dedicated);
    }
    rules::preload(&settings, cfw);
    if generate {
        std::process::exit(generator::run(&Arc::new(settings), artifacts.as_deref()))
    }
    logging::security_posture(&settings);
    let mut builder = if dedicated {
        tokio::runtime::Builder::new_multi_thread()
    } else if settings.resource_control == "compat" {
        // Socket I/O runs on main. Conversion and curl remain on blocking workers.
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(controller.worker_threads());
        builder
    };
    if !dedicated {
        builder.max_blocking_threads(controller.blocking_threads());
    }
    let runtime = builder
        .enable_all()
        // Retire idle workers after bursts, before a subsequent serial
        // conversion can populate a separate heap on every parked thread.
        .thread_keep_alive(std::time::Duration::from_millis(if dedicated {
            5000
        } else {
            100
        }))
        .build()?;
    let remaining = runtime.block_on(server::serve(Arc::new(settings), cfw, controller))?;
    runtime.shutdown_timeout(remaining);
    Ok(())
}
