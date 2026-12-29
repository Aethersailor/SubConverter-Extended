//! Windows portable entry point. Keep the service and its DLLs in SCE-RUNTIME.

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::{env, process};

    let exe = env::current_exe()?;
    let root = exe.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let updater = root.join("subconverter-update.exe");
    sce_platform::bind_launcher()?;
    let mut worker = process::Command::new(updater);
    // Both a double-click and the old validation probe start inside the
    // directory that will be renamed. Only the worker needs the initial
    // directory, and only until it has authenticated the caller.
    let cwd = env::current_dir()?;
    if let Some(parent) = root.parent()
        && cwd.canonicalize()?.starts_with(root.canonicalize()?)
    {
        env::set_current_dir(parent)?;
        worker.current_dir(cwd);
    }
    let status = worker.arg("launch").args(env::args_os().skip(1)).status()?;
    process::exit(status.code().unwrap_or(1));
}

// Cargo's --all-features also enables the Windows target on other hosts.
#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
