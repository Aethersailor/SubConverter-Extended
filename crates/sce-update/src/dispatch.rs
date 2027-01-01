//! Stable entries only locate the installation. An installed program owns
//! its launch, update and recovery behavior. Never forward an explicit --root.
use crate::{
    programs::Selection,
    state::{Build, Store, UPDATER, alive, exists, private_dir, read, write},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{env, ffi::OsString, fs, process::Command};

#[derive(Serialize, Deserialize)]
struct Boot {
    build: Build,
    // Zero is the receipt written by the real service after listening.
    pid: u32,
}

impl Store {
    pub fn forward(&self, args: &[OsString]) -> Result<()> {
        if !exists(&self.dir.join("active.json"))? || self.pending()? {
            return Ok(());
        }
        let selected = self.selection()?;
        if !selected.active.installed() {
            return Ok(());
        }
        // Keep local rollback and recovery usable if a selected runtime has
        // gone missing. Don't execute an unvalidated download or a v1 tool.
        let Ok(dir) = self.program(&selected.active) else {
            return Ok(());
        };
        let target = dir.join(UPDATER);
        if !exists(&target)? || env::current_exe()?.canonicalize()? == target.canonicalize()? {
            return Ok(());
        }
        let mut next = Command::new(target);
        next.args(args).env("SCE_PORTABLE_ROOT", &self.root);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            Err(next.exec().into())
        }
        #[cfg(windows)]
        std::process::exit(next.status()?.code().unwrap_or(1))
    }

    pub fn blocked(&self, build: &Build) -> Result<bool> {
        let path = self.dir.join("failed-build.json");
        Ok(exists(&path)? && read::<Build>(&path)? == *build)
    }

    pub fn hold(&self, build: &Build) -> Result<()> {
        write(&self.dir.join("failed-build.json"), build)
    }

    // A lock is held only while selecting a first launch, never while
    // serving requests. Keep all new fields outside v1.16.2's strict schema.
    pub fn first_start(&self, selection: &Selection) -> Result<bool> {
        if !selection.active.installed() {
            return Ok(false);
        }
        if let Some(previous) = &selection.previous
            && self.blocked(&previous.build)?
        {
            // Recovery already selected this fallback. Never bounce back to
            // the failed version if both programs share a bad preference.
            return Ok(false);
        }
        let build = &selection.active.build;
        let path = self.dir.join("startup.json");
        let _lock = self.lock()?;
        ensure!(
            self.selection()? == *selection,
            "selection changed before startup"
        );
        if exists(&path)? {
            let previous: Boot = read(&path)?;
            if previous.build == *build {
                if previous.pid == 0 {
                    return Ok(false);
                }
                ensure!(!alive(previous.pid), "another startup is in progress");
                self.restore_failed(selection)?;
                return Ok(false);
            }
        }
        write(
            &path,
            &Boot {
                build: build.clone(),
                pid: std::process::id(),
            },
        )?;
        Ok(true)
    }

    pub fn broken_runtime(&self, selected: &Selection) -> Result<()> {
        let _lock = self.lock()?;
        ensure!(
            self.selection()? == *selected && !self.running()?,
            "cannot switch a running or changed installation"
        );
        self.restore_failed(selected)
    }

    pub fn retry_failed(&self, pid: u32) -> Result<()> {
        private_dir(&self.dir)?;
        let _lock = self.lock()?;
        let boot: Boot = read(&self.dir.join("startup.json"))?;
        let selected = self.selection()?;
        ensure!(
            pid != 0 && boot.pid == pid && selected.active.build == boot.build,
            "stale startup failure"
        );
        self.restore_failed(&selected)
    }

    fn restore_failed(&self, selected: &Selection) -> Result<()> {
        if let Some(previous) = &selected.previous {
            ensure!(
                !self.blocked(&previous.build)?,
                "both builds failed; check preferences before retrying"
            );
        }
        self.hold(&selected.active.build)?;
        self.rollback()?;
        let path = self.dir.join("startup.json");
        if exists(&path)? {
            fs::remove_file(path)?;
        }
        self.log("Restored the previous program after startup failed. Automatic retries of this build are paused.");
        Ok(())
    }
}
