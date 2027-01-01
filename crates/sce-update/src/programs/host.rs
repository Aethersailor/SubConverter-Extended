//! v1.16.2 is a permanent outer launcher. It delegates updates only to a
//! "version" entry. When rolling back to a native v1 runtime, keep the Rust
//! dispatcher in front of the original executable so SCE settings and the
//! failed-build hold survive rollback. Never edit the embedded installation.
use super::*;

impl Store {
    pub(super) fn legacy_slot(&self, active: &Program, target: &Program) -> Result<Program> {
        // A damaged service is a reason to roll back. Use only the launcher
        // and updater from the verified package containing the running tool.
        let exe = std::env::current_exe()?.canonicalize()?;
        let parent = exe.parent().context("missing updater directory")?;
        let source = if parent.join("PORTABLE-LAYOUT").is_file() {
            parent.to_owned()
        } else if parent.join(RUNTIME).is_dir() {
            parent.join(RUNTIME)
        } else {
            self.version_path(&active.build)
        };
        directory(&source)?;
        for name in [UPDATER, LEGACY_SERVICE, LEGACY_UPDATER] {
            regular(&source.join(name), true)?;
        }
        ensure!(
            digest(&source.join(UPDATER))? == digest(&exe)?,
            "mismatched rollback updater"
        );
        let old = self.program(target)?;
        let slot = self.version_path(&target.build);
        let result = Program {
            kind: Kind::Version,
            build: target.build.clone(),
        };
        if target.kind == Kind::Origin {
            // A flat installation adopted by v1.16.2 can later select its
            // original program. Its libraries stay in the installation root.
            // The Go host only needs a versioned entry to reach our dispatcher.
            if !exists(&slot)? {
                private_dir(&self.dir.join("versions"))?;
                let staging = tempfile::Builder::new()
                    .prefix("origin-")
                    .tempdir_in(&self.dir)?;
                for (name, sha) in archive::tree(&source)? {
                    if name == Path::new(SERVICE) {
                        continue;
                    }
                    let dest = staging.path().join(&name);
                    fs::create_dir_all(dest.parent().unwrap())?;
                    fs::copy(source.join(name), &dest)?;
                    ensure!(digest(&dest)? == sha, "launcher changed during rollback");
                }
                for script in SCRIPTS {
                    let src = old.join(script);
                    regular(&src, true)?;
                    install_file(&src, &staging.path().join(script), &digest(&src)?, None)?;
                }
                write(&staging.path().join("BUILD-INFO.json"), &target.build)?;
                write(&staging.path().join("SCE-ORIGIN.json"), &target.build)?;
                fs::rename(staging.path(), &slot)?;
                sync_dir(slot.parent().unwrap())?;
            }
            ensure!(
                self.program(&result)? == self.root,
                "unexpected original program slot"
            );
            return Ok(result);
        }
        if target.kind == Kind::Embedded && !exists(&slot)? {
            private_dir(&self.dir.join("versions"))?;
            let staging = tempfile::Builder::new()
                .prefix("legacy-")
                .tempdir_in(&self.dir)?;
            for (name, sha) in archive::tree(&old)? {
                let dest = staging.path().join(&name);
                fs::create_dir_all(dest.parent().unwrap())?;
                let src = old.join(name);
                fs::copy(&src, &dest)?;
                File::options().write(true).open(&dest)?.sync_all()?;
                ensure!(
                    digest(&dest)? == sha,
                    "legacy runtime changed during rollback"
                );
            }
            sync_dir(staging.path())?;
            fs::rename(staging.path(), &slot)?;
            sync_dir(slot.parent().unwrap())?;
        }
        validate_runtime(&slot, &target.build)?;
        ensure!(
            !exists(&slot.join(SERVICE))?,
            "unexpected modern entry in v1 rollback slot"
        );
        let backup = slot.join(ORIGIN);
        let old_tool = slot.join(if cfg!(windows) {
            "v1-update.exe"
        } else {
            "v1-update"
        });
        // Save both binaries before switching either compatibility entry.
        // Interrupted attempts can resume only from identical bytes.
        for (name, saved) in [(LEGACY_SERVICE, &backup), (LEGACY_UPDATER, &old_tool)] {
            let entry = slot.join(name);
            let current = digest(&entry)?;
            if !exists(saved)? {
                install_file(&entry, saved, &current, None)?;
            }
            regular(saved, true)?;
            ensure!(
                digest(saved)? == current || current == digest(&source.join(name))?,
                "unexpected legacy program in rollback slot"
            );
            if target.kind == Kind::Embedded {
                ensure!(
                    digest(saved)? == digest(&old.join(name))?,
                    "rollback copy differs from embedded program"
                );
            }
        }
        // Publish the canonical updater last; it commits the two verified
        // compatibility entries. A partial slot is never selected.
        for name in [LEGACY_UPDATER, LEGACY_SERVICE, UPDATER] {
            let dest = slot.join(name);
            let from = source.join(name);
            let sha = digest(&from)?;
            if exists(&dest)? && digest(&dest)? == sha {
                continue;
            }
            ensure!(
                name != UPDATER || !exists(&dest)?,
                "unrecognized updater in rollback slot"
            );
            install_file(&from, &dest, &sha, None)?;
        }
        self.validate(&slot, ORIGIN, &result.build)?;
        Ok(result)
    }
}
