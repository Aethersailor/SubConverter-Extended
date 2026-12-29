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
static LOG: std::sync::OnceLock<fs::File> = std::sync::OnceLock::new();
fn log(text: &str) {
    use std::io::Write;
    if let Some(mut f) = LOG.get() {
        let _ = writeln!(f, "{text}");
    } else {
        eprintln!("{text}")
    }
}

impl RuntimeState {
    fn publish(s: &Settings) -> Self {
        let path = env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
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
                eprintln!("RUNTIME_STATE_WRITE_FAILED action=continue-without-state");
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
                    match fs::OpenOptions::new().create(true).append(true).open(path) {
                        Ok(file) => {
                            let _ = LOG.set(file);
                            log("LOG_REDIRECT_ACTIVE mode=append rotation=external");
                        }
                        Err(_) => log("LOG_REDIRECT_FAILED action=continue-with-stderr"),
                    }
                }
            }
            _ => return Err("unsupported command-line argument".into()),
        }
    }
    let root = if env::var("SUBCONVERTER_PORTABLE_RUNTIME").as_deref() == Ok("1") {
        env::current_dir()?
    } else {
        env::current_exe()?
            .parent()
            .ok_or("invalid program location")?
            .to_owned()
    };
    let mut settings = Settings::discover_with(&root, pref.as_deref(), fetch::preference_import)?;
    for warning in &settings.warnings {
        log(&format!("PREFERENCE_WARNING {warning}"))
    }
    let controller = sce_runtime::Controller::new(&mut settings)?;
    if generate {
        std::process::exit(generator::run(&settings, artifacts.as_deref()))
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(controller.worker_threads())
        .max_blocking_threads(controller.blocking_threads())
        .build()?;
    runtime.block_on(server::serve(Arc::new(settings), cfw, controller))?;
    Ok(())
}
