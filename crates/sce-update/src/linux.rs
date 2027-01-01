//! The installed service and the v1.16.2 compatibility entry use the same loader.
use anyhow::{Result, ensure};
use std::{env, os::unix::fs::PermissionsExt, path::Path, process::Command};

pub(crate) fn program(dir: &Path, service: &str, scratch: Option<&Path>) -> Result<Command> {
    let mut cmd = Command::new(dir.join(service));
    for (arch, abi, name) in [
        ("x86_64", "x86_64-linux-gnu", "ld-linux-x86-64.so.2"),
        ("aarch64", "aarch64-linux-gnu", "ld-linux-aarch64.so.1"),
        ("arm", "arm-linux-gnueabi", "ld-linux.so.3"),
        ("arm", "arm-linux-gnueabihf", "ld-linux-armhf.so.3"),
    ] {
        if arch != env::consts::ARCH {
            continue;
        }
        let dirs = [
            dir.join("lib").join(abi),
            dir.join("usr/lib").join(abi),
            dir.join("usr").join(abi).join("lib"),
            dir.join("lib64"),
            dir.join("lib"),
            dir.join("usr/lib"),
        ];
        if let Some(loader) = dirs.iter().map(|p| p.join(name)).find(|p| p.is_file()) {
            let meta = loader.symlink_metadata()?;
            ensure!(
                meta.is_file() && meta.len() > 0 && meta.permissions().mode() & 0o111 != 0,
                "invalid portable loader"
            );
            cmd = Command::new(loader);
            if let Some(scratch) = scratch.filter(|_| !dir.join("PORTABLE-LAYOUT").is_file()) {
                cmd.arg("--argv0").arg(scratch.join(service));
            }
            cmd.arg("--library-path")
                .arg(env::join_paths(dirs)?)
                .arg(dir.join(service));
            break;
        }
    }
    Ok(cmd)
}
