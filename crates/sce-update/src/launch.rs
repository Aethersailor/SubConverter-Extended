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
    // This handshake is initiated by the v1 Go installer with its own port and state.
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
            .env("SCE_UPDATE_VALIDATION", "1")
            .env("SCE_PORTABLE_RUNTIME", "1")
            .env("SCE_LISTEN_ADDRESS", "127.0.0.1")
            .env("SCE_LISTEN_PORT", port.to_string())
            .env("SCE_RUNTIME_STATE_FILE", state)
            .env("SCE_STATISTICS_ENABLED", "false");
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
    let store = if root.join("PORTABLE-LAYOUT").is_file() {
        Store::open(None)?
    } else {
        Store::open(Some(root))?
    };
    store.complete_legacy()?;
    ensure!(
        !store.pending()?,
        "recover interrupted update before starting"
    );
    let mut forwarded = vec![OsString::from("launch")];
    forwarded.extend_from_slice(args);
    store.forward(&forwarded)?;
    let mut selection = store.selection()?;
    let mut trial = false;
    if selection.active.installed() && store.program(&selection.active).is_err() {
        store.broken_runtime(&selection)?;
        selection = store.selection()?;
    } else if let Ok(pid) = env::var("SCE_RETRY_STARTUP") {
        store.retry_failed(pid.parse()?)?;
        selection = store.selection()?;
    } else if selection.active.installed()
        && !args.iter().any(|a| a == "-g" || a == "--gen")
        && env::var("SCE_UPDATE_VALIDATION").as_deref() != Ok("1")
        && env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() != Ok("1")
        && store.program(&selection.active)?.join(SERVICE).is_file()
    {
        trial = store.first_start(&selection)?;
        if !trial {
            selection = store.selection()?;
        }
    }
    let selected = selection.active;
    let dir = store.program(&selected)?;
    let service = store.service(&selected, &dir)?;
    ensure!(
        dir != store.root || service == crate::state::ORIGIN,
        "refusing to launch the dispatcher recursively"
    );
    let mut child = probe::program(&dir, service, None)?;
    private_dir(&store.dir)?;
    #[cfg(windows)]
    let root = probe::native_path(&store.root)?;
    #[cfg(unix)]
    let root = &store.root;
    child
        .env_remove("SCE_RETRY_STARTUP")
        .env_remove("SCE_STARTUP_PID");
    if trial {
        child.env("SCE_STARTUP_PID", std::process::id().to_string());
    }
    child
        .current_dir(root)
        .env("SCE_PORTABLE_ROOT", root)
        .env("SCE_PORTABLE_RUNTIME", "1");
    let state = env::var_os("SCE_RUNTIME_STATE_FILE")
        .filter(|s| !s.is_empty())
        .or_else(|| env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE").filter(|s| !s.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| store.dir.join("runtime.json"));
    #[cfg(windows)]
    let state = probe::native_path(&state)?;
    child.env("SCE_RUNTIME_STATE_FILE", &state);
    if service != SERVICE {
        let version = crate::state::version(crate::migrate::display_version(&selected.build)?)?;
        let setting = |suffix: &str| {
            ["SCE", "SUBCONVERTER"].iter().find_map(|prefix| {
                env::var(format!("{prefix}_{suffix}"))
                    .ok()
                    .filter(|v| !v.is_empty())
            })
        };
        if version < [1, 8, 0] {
            if let Some(port) = setting("LISTEN_PORT") {
                let port = port.trim().parse::<u16>()?;
                ensure!(port > 0, "invalid legacy listener port");
                child.env("PORT", port.to_string());
            }
            ensure!(
                setting("LISTEN_ADDRESS").is_none_or(|s| s == "0.0.0.0"),
                "this v1 service cannot enforce a listener address override; configure the address in its preferences and remove the override before starting"
            );
        }
        if version < [1, 1, 4] {
            ensure!(
                setting("SECURITY_PROFILE").is_none_or(|s| s.eq_ignore_ascii_case("lan"))
                    && setting("ALLOW_PUBLIC_UPLOAD").is_none(),
                "this v1 service cannot enforce the requested security settings"
            );
        }
        // v1 would replace a strict file setting with LAN for any invalid
        // nonempty override. Pass only a recognized profile in either direction.
        let valid_profile = |value: &std::ffi::OsStr| {
            value.to_str().is_some_and(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "strict" | "public" | "lan"
                )
            })
        };
        let legacy_profile =
            env::var_os("SUBCONVERTER_SECURITY_PROFILE").is_some_and(|s| valid_profile(&s));
        if !legacy_profile {
            child.env_remove("SUBCONVERTER_SECURITY_PROFILE");
        }
        // A rollback can select a v1 executable. Keep the user's v2 settings
        // (especially the listener and security profile) effective there too.
        for (key, value) in env::vars_os() {
            let Some(key) = key.to_str() else { continue };
            #[cfg(windows)]
            let key = key.to_ascii_uppercase();
            if let Some(suffix) = key.strip_prefix("SCE_")
                && !value.is_empty()
            {
                if suffix == "SECURITY_PROFILE" && !valid_profile(&value) {
                    ensure!(legacy_profile, "invalid SCE_SECURITY_PROFILE for rollback");
                    continue;
                }
                child.env(format!("SUBCONVERTER_{suffix}"), value);
            }
        }
        child
            .env("SUBCONVERTER_PORTABLE_ROOT", root)
            .env("SUBCONVERTER_PORTABLE_RUNTIME", "1")
            .env("SUBCONVERTER_RUNTIME_STATE_FILE", &state);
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
    #[cfg(windows)]
    if service != SERVICE && state.is_absolute() && !state.as_os_str().is_ascii() {
        return legacy_state(child, state);
    }
    execute(child)
}

// The historical C++ process reads GetEnvironmentVariableA, so an absolute
// Unicode state path can fail even with a valid Unicode installation path.
// Relay the actual record, including its PID and bound port, without inventing
// state or changing the service working directory.
#[cfg(windows)]
fn legacy_state(mut command: Command, destination: &Path) -> Result<()> {
    use std::time::{Duration, Instant};
    let mut builder = tempfile::Builder::new();
    builder.prefix("sce-state-");
    let scratch = if env::temp_dir().as_os_str().is_ascii() {
        builder.tempdir()?
    } else {
        // The C++ service changes to the preference's directory before
        // publishing state. Use a private relative path there when its
        // account also has a Unicode temporary directory.
        let mut args = command.get_args();
        let mut pref = None;
        while let Some(arg) = args.next() {
            if arg == "-f" || arg == "--file" {
                pref = args.next();
            }
        }
        let cwd = command.get_current_dir().context("missing program root")?;
        let path = cwd
            .join(pref.context("missing preference path")?)
            .canonicalize()?;
        builder.tempdir_in(path.parent().context("missing preference directory")?)?
    };
    let path = scratch.path().join("runtime.json");
    let state_arg = if path.as_os_str().is_ascii() {
        path.clone()
    } else {
        PathBuf::from(scratch.path().file_name().unwrap()).join("runtime.json")
    };
    let mut published = false;
    let mut child = command
        .env("SUBCONVERTER_RUNTIME_STATE_FILE", state_arg)
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && child.try_wait()?.is_none() {
        if let Ok(record) = crate::state::read::<serde_json::Value>(&path)
            && record["pid"] == child.id()
        {
            if let Err(error) = crate::state::write(destination, &record) {
                eprintln!("Could not publish legacy runtime state: {error}");
            } else {
                published = true;
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait()?;
    if published
        && let Ok(record) = crate::state::read::<serde_json::Value>(destination)
        && record["pid"] == child.id()
    {
        let _ = fs::remove_file(destination);
    }
    drop(scratch);
    std::process::exit(status.code().unwrap_or(1))
}
