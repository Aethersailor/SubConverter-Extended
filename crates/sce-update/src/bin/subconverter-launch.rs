//! Windows portable entry point. Keep the service and its DLLs in SCE-RUNTIME.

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
    let mut updater = root.join("subconverter-update.exe");
    sce_platform::bind_launcher()?;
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
        let copy = dir.path().join("subconverter-update.exe");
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

// Cargo's --all-features also enables the Windows target on other hosts.
#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
