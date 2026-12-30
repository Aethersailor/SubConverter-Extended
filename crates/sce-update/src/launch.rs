//! Direct invocation of the portable entry, including the two probes performed
//! by the original Go installer. The actual service runs in its own directory
//! with the original installation as the working directory.
use crate::{
    probe,
    state::{SERVICE, Store, private_dir},
};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn preference_argument(args: &[OsString]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-f" | "--file") => return args.next().is_some(),
            Some("--artifact" | "-l" | "--log") => {
                args.next();
            }
            _ => {}
        }
    }
    false
}

fn default_preference(root: &Path) -> Result<PathBuf> {
    let dir = root.join("base");
    for ext in ["toml", "yml", "ini"] {
        let path = dir.join(format!("pref.{ext}"));
        if path.is_file() {
            return Ok(path);
        }
    }
    for ext in ["toml", "yml", "ini"] {
        let example = dir.join(format!("pref.example.{ext}"));
        if !example.is_file() {
            continue;
        }
        let path = dir.join(format!("pref.{ext}"));
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
        std::io::copy(&mut fs::File::open(example)?, &mut tmp)?;
        tmp.as_file().sync_all()?;
        if let Err(e) = tmp.persist_noclobber(&path)
            && (e.error.kind() != std::io::ErrorKind::AlreadyExists || !path.is_file())
        {
            return Err(e.error.into());
        }
        crate::state::sync_dir(&dir)?;
        return Ok(path);
    }
    Ok(dir.join("pref.ini"))
}

fn execute(mut child: Command) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(child.exec().into())
    }
    #[cfg(windows)]
    {
        // The outer Windows launcher owns the kill-on-close job.
        std::process::exit(child.status()?.code().unwrap_or(1))
    }
}

pub fn run(args: &[OsString]) -> Result<()> {
    #[cfg(windows)]
    sce_platform::forward_console_interrupts()?;
    let exe = env::current_exe()?;
    let root = exe.parent().context("missing launcher directory")?;
    if env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1")
        && env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE").is_some_and(|file| {
            Path::new(&file)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("validation-runtime-") && name.ends_with(".json")
                })
        })
    {
        // Probe the exact binary with private inputs. Do not read the
        // temporary preference copies or run real cron jobs and uploads.
        let (runtime, state, staging) = Store::legacy_probe(root)?;
        let port = env::var("SUBCONVERTER_LISTEN_PORT")?.parse::<u16>()?;
        ensure!(port != 0, "invalid probe port");
        let scratch = tempfile::Builder::new()
            .prefix("probe-")
            .tempdir_in(staging)?;
        probe::write_inputs(scratch.path())?;
        #[cfg(windows)]
        let runtime = if runtime.parent() != Some(root.canonicalize()?.as_path()) {
            // The authenticated first probe uses a sibling worker. Keep the
            // service and any packaged runtime DLLs in its private scratch
            // directory so v1 can rename the candidate immediately.
            for entry in fs::read_dir(&runtime)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_name() == SERVICE
                    || path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
                {
                    crate::state::regular(&path, false)?;
                    let copy = scratch.path().join(entry.file_name());
                    fs::copy(&path, &copy)?;
                    ensure!(
                        crate::archive::digest(&path)? == crate::archive::digest(&copy)?,
                        "validation copy changed"
                    );
                }
            }
            scratch.path().to_owned()
        } else {
            runtime
        };
        let mut child = probe::program(&runtime, SERVICE, None)?;
        child
            .env_clear()
            .current_dir(scratch.path())
            .arg("-f")
            .arg("pref.ini")
            .env("SUBCONVERTER_UPDATE_VALIDATION", "1")
            .env("SUBCONVERTER_PORTABLE_RUNTIME", "1")
            .env("SUBCONVERTER_LISTEN_ADDRESS", "127.0.0.1")
            .env("SUBCONVERTER_LISTEN_PORT", port.to_string())
            .env("SUBCONVERTER_RUNTIME_STATE_FILE", state)
            .env("SUBCONVERTER_STATISTICS_ENABLED", "false");
        #[cfg(windows)]
        {
            // Go waits for the outer launcher only. Its job's descendants
            // can still be exiting when Go renames the candidate directory.
            // Release our handle before the probe is able to report ready.
            env::set_current_dir(scratch.path())?;
            if let Some(system) = env::var_os("SystemRoot") {
                child.env("SystemRoot", system);
            }
        }
        // The original installer owns staging and removes it after exit.
        let _ = scratch.keep();
        return execute(child);
    }
    let store = Store::open(Some(root))?;
    store.complete_legacy()?;
    ensure!(
        !store.pending()?,
        "recover interrupted update before starting"
    );
    let selected = store.selection()?.active;
    let dir = store.program(&selected)?;
    let service = store.service(&selected)?;
    ensure!(
        dir != store.root || service != SERVICE,
        "refusing to launch the dispatcher recursively"
    );
    let mut child = probe::program(&dir, service, None)?;
    private_dir(&store.dir)?;
    #[cfg(windows)]
    let root = probe::native_path(&store.root)?;
    #[cfg(unix)]
    let root = &store.root;
    child
        .current_dir(root)
        .env("SUBCONVERTER_PORTABLE_ROOT", root)
        .env("SUBCONVERTER_PROGRAM_DIR", &dir)
        .env("SUBCONVERTER_PORTABLE_RUNTIME", "1");
    if env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE").is_none() {
        let path = store.dir.join("runtime.json");
        #[cfg(windows)]
        let path = probe::native_path(&path)?;
        child.env("SUBCONVERTER_RUNTIME_STATE_FILE", path);
    }
    if !preference_argument(args) {
        let path = if let Some(p) = env::var_os("PREF_PATH").filter(|v| !v.is_empty()) {
            root.join(p)
        } else {
            default_preference(root)?
        };
        child.arg("-f").arg(path);
    }
    child.args(args);
    execute(child)
}
