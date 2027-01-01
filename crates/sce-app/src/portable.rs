//! The original executable remains a stable entry point for users who start
//! the binary directly. Only a packaged installation can select another image.
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

fn has_preference_arg() -> bool {
    // Follow main's argument consumption. A trailing -f is ignored, and an
    // option-looking log path or artifact name is still a value.
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("-f" | "--file") => return args.next().is_some(),
            Some("-l" | "--log" | "--artifact") => {
                args.next();
            }
            _ => {}
        }
    }
    false
}

fn program(root: &Path, dir: &Path) -> io::Result<Command> {
    let mut exe = dir.join(format!("sce{}", env::consts::EXE_SUFFIX));
    if !exe.try_exists()? {
        exe = dir.join(format!("subconverter{}", env::consts::EXE_SUFFIX));
    }
    let mut child = Command::new(&exe);
    #[cfg(target_os = "linux")]
    for (arch, loader) in [
        ("x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
        ("aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
        ("arm-linux-gnueabihf", "ld-linux-armhf.so.3"),
    ] {
        let libs = [
            dir.join("lib64"),
            dir.join("lib").join(arch),
            dir.join("usr/lib").join(arch),
            dir.join("lib"),
            dir.join("usr/lib"),
        ];
        if let Some(path) = libs
            .iter()
            .map(|parent| parent.join(loader))
            .find(|path| path.is_file())
        {
            child = Command::new(path);
            child
                .arg("--library-path")
                .arg(env::join_paths(libs).map_err(io::Error::other)?)
                .arg(&exe);
            break;
        }
    }
    let mut state = root.as_os_str().to_owned();
    state.push(".update");
    let state = PathBuf::from(state);
    fs::create_dir_all(&state)?;
    if !fs::symlink_metadata(&state)?.is_dir() {
        return Err(io::Error::other("invalid updater state directory"));
    }
    child
        .env("SCE_PORTABLE_ROOT", root)
        .env("SCE_PORTABLE_RUNTIME", "1")
        .current_dir(root);
    if sce_config::environment_os("SCE_RUNTIME_STATE_FILE").is_none() {
        child.env("SCE_RUNTIME_STATE_FILE", state.join("runtime.json"));
    }
    if env::var_os("PREF_PATH").is_none_or(|s| s.is_empty()) && !has_preference_arg() {
        let base = root.join("base");
        let pref = sce_config::prepare_default_preference(base).map_err(io::Error::other)?;
        child.arg("-f").arg(pref);
    }
    child.args(env::args_os().skip(1));
    Ok(child)
}

pub fn select() -> io::Result<()> {
    if sce_config::environment("SCE_UPDATE_VALIDATION").as_deref() == Some("1")
        && let Some(file) = sce_config::environment_os("SCE_RUNTIME_STATE_FILE")
        && let Some(state) = Path::new(&file).parent()
        && let Ok(candidate) = state.join("staging/SubConverter-Extended").canonicalize()
        && env::current_dir()?.canonicalize()? == candidate
    {
        // A pre-selector updater swaps the complete installation after this
        // probe, losing custom assets omitted from its fixed copy list.
        // The old updater may write this diagnostic to disk. Keep operator
        // paths and preference names out of the log. Use the executable
        // directly so the shell wrapper cannot change the meaning of ".".
        #[cfg(windows)]
        let hint = "In PowerShell, from the original installation directory run & 'C:/path to new package/sce-update.exe' apply --root . and restart with ./start.bat";
        #[cfg(not(windows))]
        let hint = "From the original installation directory run '/path to new package/sce-update' apply --root . and restart with ./start.sh";
        return Err(io::Error::other(format!(
            "Update stopped to preserve your files. Stop the service and extract the new package separately. {hint} (replace the example path with the extracted package path)."
        )));
    }
    if sce_config::environment("SCE_PORTABLE_RUNTIME").as_deref() == Some("1")
        || sce_config::environment("SCE_UPDATE_VALIDATION").as_deref() == Some("1")
    {
        return Ok(());
    }
    let exe = env::current_exe()?;
    let Some(root) = exe.parent() else {
        return Ok(());
    };
    if !root.join("BUILD-INFO.json").is_file() || root.join("PORTABLE-LAYOUT").is_file() {
        return Ok(());
    }
    let mut updater = root.join(format!("sce-update{}", env::consts::EXE_SUFFIX));
    if !updater.try_exists()? {
        updater = root.join(format!("subconverter-update{}", env::consts::EXE_SUFFIX));
    }
    if !updater.is_file() {
        return Ok(());
    }
    let result = Command::new(updater)
        .arg("program-path")
        .env("SCE_PORTABLE_ROOT", root)
        .env("SUBCONVERTER_PORTABLE_ROOT", root)
        .output()?;
    if !result.status.success() {
        return Err(io::Error::other(
            "could not resolve active portable runtime",
        ));
    }
    let name = String::from_utf8(result.stdout).map_err(io::Error::other)?;
    let dir = PathBuf::from(name.trim_end_matches(['\r', '\n']));
    if !dir.is_absolute() || !fs::metadata(&dir)?.is_dir() {
        return Err(io::Error::other("invalid portable directory"));
    }
    let mut command = program(root, &dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec())
    }
    #[cfg(windows)]
    {
        sce_platform::bind_launcher()?;
        let status = command.status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

// v2 keeps its run lock independent of optional operator-selected telemetry.
// Only launchers operating from the installation root can supply this context.
fn state_dir() -> Option<PathBuf> {
    let root = PathBuf::from(env::var_os("SCE_PORTABLE_ROOT")?);
    if !root.is_absolute()
        || root.canonicalize().ok()? != env::current_dir().ok()?.canonicalize().ok()?
    {
        return None;
    }
    let mut name = root.into_os_string();
    name.push(".update");
    let dir = PathBuf::from(name);
    fs::symlink_metadata(&dir).ok()?.is_dir().then_some(dir)
}

pub fn service_lock() -> io::Result<Option<fs::File>> {
    let Some(dir) = state_dir() else {
        return Ok(None);
    };
    let path = dir.join("service.lock");
    if path.try_exists()? && !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("invalid portable service lock"));
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    file.try_lock_shared()?;
    Ok(Some(file))
}

// A synthetic probe never receives this PID. Confirm only a real startup,
// after preferences have loaded and the requested listener has been bound.
pub fn confirm_startup() -> io::Result<()> {
    let Some(pid) = env::var("SCE_STARTUP_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
    else {
        return Ok(());
    };
    let dir = state_dir().ok_or_else(|| io::Error::other("missing portable state"))?;
    let path = dir.join("startup.json");
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("invalid startup receipt"));
    }
    let mut trial: serde_json::Value = serde_json::from_reader(fs::File::open(&path)?)?;
    if pid == 0
        || trial["pid"] != pid
        || trial["build"]["version"] != crate::VERSION
        || !trial["build"]["revision"]
            .as_str()
            .is_some_and(|s| s.starts_with(crate::BUILD_ID))
    {
        return Err(io::Error::other("unexpected portable startup identity"));
    }
    trial["pid"] = 0.into();
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer(file.as_file_mut(), &trial)?;
    file.as_file().sync_all()?;
    file.persist(&path)?;
    Ok(())
}

// Preserve argv, stdio and the service PID on Unix. A successful startup
// clears the PID, so a later runtime error cannot cause a second launch.
pub fn retry_startup() -> Option<std::process::ExitCode> {
    let pid = env::var("SCE_STARTUP_PID").ok()?.parse::<u32>().ok()?;
    let path = state_dir()?.join("startup.json");
    let trial: serde_json::Value = serde_json::from_reader(fs::File::open(path).ok()?).ok()?;
    if pid == 0 || trial["pid"] != pid {
        return None;
    }
    let exe = env::current_exe().ok()?;
    let dir = exe
        .ancestors()
        .skip(1)
        .take(4)
        .find(|p| p.join("PORTABLE-LAYOUT").is_file())?;
    let mut retry = Command::new(dir.join(format!("sce-update{}", env::consts::EXE_SUFFIX)));
    retry
        .arg("launch")
        .args(env::args_os().skip(1))
        .env("SCE_RETRY_STARTUP", pid.to_string())
        .env_remove("SCE_STARTUP_PID");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = retry.exec();
        eprintln!("Cannot recover portable startup: {error}");
        None
    }
    #[cfg(windows)]
    {
        Some(if retry.status().ok()?.success() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        })
    }
}
