//! Portable entry points. Released updaters require regular files under the
//! original names. Forward to the canonical binaries without shipping two copies.

// v1.16.2 inherits the operator's environment and then sets only the old
// names for its private validation listener. Keep these overrides probe-local.
fn runtime(command: &mut std::process::Command) -> &mut std::process::Command {
    if std::env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1") {
        for key in [
            "SCE_LISTEN_ADDRESS",
            "SCE_LISTEN_PORT",
            "SCE_RUNTIME_STATE_FILE",
            "SCE_STATISTICS_ENABLED",
            "SCE_PORTABLE_RUNTIME",
            "SCE_UPDATE_VALIDATION",
        ] {
            command.env_remove(key);
        }
    }
    command
}

#[cfg(windows)]
fn staging_area(root: &std::path::Path) -> Option<&std::path::Path> {
    // Only the first v1 probe runs under <install>.update/staging/.
    // Derive the scratch directory from our own executable, never from an
    // arbitrary location supplied by the process environment.
    let staging = root.parent()?;
    if root.file_name()? == "SubConverter-Extended"
        && staging.file_name()? == "staging"
        && staging
            .parent()?
            .file_name()?
            .to_str()?
            .ends_with(".update")
        && std::env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1")
    {
        Some(staging)
    } else {
        None
    }
}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::{env, fs, process};

    let exe = env::current_exe()?;
    let root = exe.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    sce_platform::bind_launcher()?;
    let mut updater = root.join("sce-update.exe");
    let name = exe.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let legacy_update = name.eq_ignore_ascii_case("subconverter-update.exe");
    if legacy_update
        || (name.eq_ignore_ascii_case("subconverter.exe") && root.join("PORTABLE-LAYOUT").is_file())
    {
        // v1.16.2 invokes the selected runtime directly, including for probes.
        let mut command = if legacy_update {
            process::Command::new(updater)
        } else if env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1") {
            let mut service = process::Command::new(root.join("sce.exe"));
            runtime(&mut service);
            service
        } else {
            from_legacy_host(&updater)?
        };
        let status = command.args(env::args_os().skip(1)).status()?;
        process::exit(status.code().unwrap_or(1));
    }
    // Both a double-click and the old validation probe start inside the
    // directory that will be renamed. Only the worker needs the initial
    // directory, and only until it has authenticated the caller.
    let cwd = env::current_dir()?;
    // v1 waits only for this launcher before renaming the staging tree.
    // Keep both child images out of the tree even while their job exits.
    let mut scratch = None;
    if let Some(parent) = staging_area(root)
        && cwd.canonicalize()? == root.canonicalize()?
    {
        let dir = tempfile::Builder::new()
            .prefix("probe-worker-")
            .tempdir_in(parent)?;
        let copy = dir.path().join("sce-update.exe");
        fs::copy(&updater, &copy)?;
        updater = copy;
        scratch = Some(dir);
    }
    let mut worker = process::Command::new(updater);
    if let Some(parent) = root.parent()
        && cwd.canonicalize()?.starts_with(root.canonicalize()?)
    {
        env::set_current_dir(parent)?;
        worker.current_dir(cwd);
    }
    let status = worker.arg("launch").args(env::args_os().skip(1)).status()?;
    drop(scratch);
    process::exit(status.code().unwrap_or(1));
}

// The v1.16.2 host sets the data directory before it runs the selected
// service. During normal startup use the selected updater's recovery logic.
fn from_legacy_host(updater: &std::path::Path) -> std::io::Result<std::process::Command> {
    let mut command = std::process::Command::new(updater);
    command
        .arg("launch")
        .env("SCE_PORTABLE_ROOT", std::env::current_dir()?);
    Ok(command)
}

#[cfg(unix)]
#[path = "../linux.rs"]
mod linux;

#[cfg(unix)]
fn main() -> anyhow::Result<()> {
    use anyhow::Context;
    use std::{env, os::unix::process::CommandExt, path::PathBuf};

    // v1.16.2 passes an absolute path to the bundled loader. current_exe()
    // would identify the loader itself, not the compatibility entry.
    let mut args = env::args_os();
    let entry = PathBuf::from(args.next().context("missing portable entry")?);
    let dir = entry.parent().context("missing portable entry")?;
    anyhow::ensure!(
        dir.is_absolute() && dir.join("PORTABLE-LAYOUT").is_file(),
        "invalid runtime directory"
    );
    if env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() != Ok("1") {
        return Err(from_legacy_host(&dir.join("sce-update"))?
            .args(args)
            .exec()
            .into());
    }
    Err(runtime(&mut linux::program(dir, "sce", None)?)
        .args(args)
        .exec()
        .into())
}
