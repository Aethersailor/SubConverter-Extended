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
