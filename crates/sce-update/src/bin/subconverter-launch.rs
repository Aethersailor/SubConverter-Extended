//! Windows portable entry point. Keep the service and its DLLs in SCE-RUNTIME.

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::{env, process};

    let exe = env::current_exe()?;
    let root = exe.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let updater = root.join("subconverter-update.exe");
    sce_platform::bind_launcher()?;
    let mut worker = process::Command::new(updater);
    if env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() != Ok("1") {
        // A double-click starts this waiting parent inside the installation.
        // Release its current-directory handle before the worker restores the
        // original directory, while retaining the child's initial directory.
        let cwd = env::current_dir()?;
        if let Some(parent) = root.parent()
            && cwd.canonicalize()?.starts_with(root.canonicalize()?)
        {
            env::set_current_dir(parent)?;
            worker.current_dir(cwd);
        }
    }
    let status = worker.arg("launch").args(env::args_os().skip(1)).status()?;
    process::exit(status.code().unwrap_or(1));
}

// Cargo's --all-features also enables the Windows target on other hosts.
#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}
