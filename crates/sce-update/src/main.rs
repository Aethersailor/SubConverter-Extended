mod archive;
mod dispatch;
mod launch;
#[cfg(unix)]
mod linux;
mod migrate;
mod probe;
mod programs;
mod release;
mod state;

use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use release::{Client, Release};
use state::{ARCH, Config, Status, Store, exists, private_dir, read, valid_proxy, version, write};
use std::{cmp::Ordering, env, fs, io::Write, path::Path, process::ExitCode};

const CHANGED: u8 = 10;

impl Store {
    fn status(&self, cached: bool) -> Result<Status> {
        let selection = self.selection()?;
        let previous = selection
            .previous
            .as_ref()
            .filter(|p| self.program(p).is_ok());
        let mut status = Status {
            schema: 1,
            ok: true,
            state: "idle".into(),
            latest_version: "unknown".into(),
            updated_at: Utc::now().timestamp(),
            message: "Updater is idle.".into(),
            ..Default::default()
        };
        if cached
            && let Ok(saved) = read::<Status>(&self.dir.join("status.json"))
            && saved.schema == 1
            && saved.current_version == migrate::display_version(&selection.active.build)?
        {
            status = saved;
        }
        status.architecture = ARCH.into();
        status.current_version = migrate::display_version(&selection.active.build)?.into();
        status.rollback_version = previous
            .map(|p| migrate::display_version(&p.build).map(str::to_owned))
            .transpose()?
            .unwrap_or_default();
        status.rollback_available = previous.is_some();
        Ok(status)
    }

    fn emit(&self, status: &Status, silent: bool) -> Result<()> {
        write(&self.dir.join("status.json"), status)?;
        if !silent {
            let _ = status.print();
        }
        Ok(())
    }

    fn changed(&self, action: &str, message: &str, latest: &str, release: Option<&Release>) -> u8 {
        // The selection is durable. A broken stdout or failed status write must
        // never turn a committed update into a launcher "no change" response.
        let result = (|| -> Result<()> {
            let mut status = self.status(false)?;
            status.state = action.into();
            status.message = message.into();
            status.latest_version = latest.into();
            if let Some(source) = release {
                status.metadata_source = source.metadata_source.clone();
                status.download_source = source.download_source.clone();
            }
            status.restart_required = self.running().unwrap_or(true);
            self.emit(&status, false)
        })();
        if let Err(err) = result {
            eprintln!("updated selection, failed to record status: {err:#}");
        }
        self.log(message);
        CHANGED
    }

    fn check(&self, config: &Config, command: &str, explicit_root: bool) -> Result<u8> {
        let auto = command == "auto";
        let apply = command == "apply" || auto && config.auto_install;
        if auto {
            if !config.enabled || !config.auto_check {
                return Ok(0);
            }
            let last = self.status(true)?;
            if last.current_version == "dev" {
                return Ok(0);
            }
            if last.ok
                && !matches!(last.state.as_str(), "idle" | "error")
                && last.updated_at > 0
                && Utc::now().timestamp().saturating_sub(last.updated_at)
                    < config.check_interval_seconds
            {
                return Ok(0);
            }
        }
        let mut state = self.status(false)?;
        // Dev builds have no ordering relative to stable releases. Only an
        // operator naming the target explicitly can move a dev installation.
        let dev = state.current_version == "dev";
        ensure!(
            !dev || !apply || explicit_root,
            "Switching a dev build to stable requires apply --root <portable-directory>"
        );
        let client = Client::new(&config.proxy_mode, apply);
        let mut release = match client.resolve() {
            Ok(r) => r,
            Err(err) => {
                state.state = "error".into();
                state.ok = false;
                state.error = err.to_string();
                state.message = "Unable to check the latest stable Release.".into();
                let _ = self.emit(&state, true);
                return if auto { Ok(0) } else { Err(err) };
            }
        };
        let latest = &release.build.version;
        state.latest_version = latest.clone();
        state.metadata_source = release.metadata_source.clone();
        state.download_source = release.download_source.clone();
        if auto && self.blocked(&release.build)? {
            state.state = "held".into();
            state.message =
                "Automatic installation paused for this build. Use apply to retry explicitly."
                    .into();
            self.emit(&state, true)?;
            return Ok(0);
        }
        let comparison = if dev {
            None
        } else {
            Some(version(&state.current_version)?.cmp(&version(latest)?))
        };
        match comparison {
            None => {
                state.available = true;
                state.state = "available".into();
                state.message = format!(
                    "Stable Release {latest} is available. Switching from dev requires apply --root <portable-directory>."
                );
            }
            Some(Ordering::Less) => {
                state.available = true;
                state.state = "available".into();
                state.message = format!("Stable Release {latest} is available.");
            }
            Some(Ordering::Equal) => {
                state.state = "up_to_date".into();
                state.message = "The portable installation is up to date.".into();
            }
            Some(Ordering::Greater) => {
                state.state = "newer_local".into();
                state.message =
                    "The portable installation is newer than the latest stable Release.".into();
            }
        }
        if !apply || !state.available {
            self.emit(&state, auto)?;
            if auto && state.available {
                eprintln!("{} Run the portable updater with apply.", state.message);
            }
            return Ok(0);
        }
        if self.selection()?.adopting() {
            ensure!(
                !self.running()?,
                "stop the legacy portable runtime before adoption"
            );
        }
        let mut archive = client.download(&mut release, &self.dir)?;
        self.install(&mut archive, release.build.clone())?;
        let latest = &release.build.version;
        Ok(self.changed(
            "installed",
            &format!("Installed stable Release {latest}."),
            latest,
            Some(&release),
        ))
    }

    fn run(&self, command: &str, mode: Option<&str>, explicit_root: bool) -> Result<u8> {
        ensure!(
            ARCH != "unsupported" && (!cfg!(windows) || ARCH == "amd64"),
            "unsupported portable target"
        );
        if self.complete_legacy()? && command == "recover" {
            return Ok(self.changed(
                "recovered",
                "Selected the updated portable program and restored the original data directory.",
                &self.selection()?.active.build.version,
                None,
            ));
        }
        if command == "program-path" {
            ensure!(
                !self.pending()?,
                "recover interrupted update before starting"
            );
            let path = self.program(&self.selection()?.active)?;
            let value = path.to_str().context("program path is not valid UTF-8")?;
            #[cfg(windows)]
            let value = value
                .strip_prefix(r"\\?\")
                .filter(|s| !s.starts_with("UNC\\"))
                .unwrap_or(value);
            ensure!(!value.contains(['\n', '\r']), "unsafe program path");
            writeln!(std::io::stdout().lock(), "{value}")?;
            return Ok(0);
        }
        if command == "status" {
            private_dir(&self.dir)?;
            self.config()?;
            self.status(true)?.print()?;
            return Ok(0);
        }
        let _lock = self.lock()?;
        let mut config = self.config()?;
        if matches!(command, "recover" | "rollback" | "apply" | "auto") {
            if (cfg!(windows) || self.legacy_running()?)
                && (self.pending()?
                    || matches!(command, "rollback" | "apply")
                    || (command == "auto"
                        && config.enabled
                        && config.auto_check
                        && config.auto_install))
            {
                ensure!(
                    !self.running()?,
                    "stop the portable runtime before updating"
                );
            }
            if self.recover()? {
                return Ok(self.changed(
                    "recovered",
                    "Recovered the selected portable program.",
                    &self.selection()?.active.build.version,
                    None,
                ));
            }
        }
        match command {
            "recover" => return Ok(0),
            "check" | "apply" | "auto" => return self.check(&config, command, explicit_root),
            "rollback" => {
                let active = self.selection()?.active.build;
                let current = migrate::display_version(&active)?.to_owned();
                self.hold(&active)?;
                self.rollback()?;
                return Ok(self.changed(
                    "rolled_back",
                    "Rolled back to the previous portable program.",
                    &current,
                    None,
                ));
            }
            "enable-auto" => {
                config.enabled = true;
                config.auto_check = true;
                config.auto_install = true;
            }
            "disable-auto" => config.auto_install = false,
            "set-proxy" => config.proxy_mode = mode.context("missing proxy mode")?.into(),
            _ => bail!("unsupported command"),
        }
        write(&self.dir.join("config.json"), &config)?;
        let status = self.dir.join("status.json");
        if command == "enable-auto" && exists(&status)? {
            fs::remove_file(status)?;
        }
        Ok(0)
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let command = args
        .first()
        .map(|a| a.to_str().unwrap_or(""))
        .unwrap_or("status");
    if command == "--version" && args.len() == 1 {
        println!(
            "sce-update {} {}",
            option_env!("SCE_VERSION").unwrap_or("dev"),
            option_env!("SCE_BUILD_ID").unwrap_or("")
        );
        return ExitCode::SUCCESS;
    }
    if command == "migrate" && args.len() == 3 && args[1] == "--from" && !args[2].is_empty() {
        return match migrate::run(Path::new(&args[2])) {
            Ok(code) => ExitCode::from(code),
            Err(err) => {
                eprintln!("Portable migration failed: {err:#}");
                ExitCode::FAILURE
            }
        };
    }
    if command == "launch" {
        return match launch::run(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("Portable startup failed: {err:#}");
                ExitCode::FAILURE
            }
        };
    }
    let (root, mode) = match command {
        "status" | "check" | "apply" | "rollback" | "recover" | "auto" | "enable-auto"
        | "disable-auto" | "program-path"
            if args.len() <= 1 =>
        {
            (None, None)
        }
        "status" | "check" | "apply" | "rollback" | "recover"
            if args.len() == 3 && args[1] == "--root" && !args[2].is_empty() =>
        {
            (Some(Path::new(&args[2])), None)
        }
        "set-proxy" if args.len() == 2 && args[1].to_str().is_some_and(valid_proxy) => {
            (None, args[1].to_str())
        }
        _ => {
            eprintln!(
                "Usage: sce-update migrate --from <portable-directory>
       sce-update {{status|check|apply|rollback|recover}} [--root <portable-directory>]\n       sce-update {{auto|enable-auto|disable-auto|program-path|set-proxy <auto|gh-proxy|yylx|direct>}}"
            );
            return ExitCode::from(2);
        }
    };
    let result = Store::open(root).and_then(|store| {
        if root.is_none()
            && !exists(&store.dir.join("handoff.json"))?
            && !exists(&store.dir.join("pending.json"))?
            && !exists(&store.dir.join("adoption.json"))?
        {
            store.forward(&args)?;
        }
        store.run(command, mode, root.is_some()).inspect_err(|err| {
            if command != "program-path" && state::directory(&store.dir).is_ok() {
                store.log(&format!("{command} failed: {err:#}"));
            }
        })
    });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{err:#}");
            ExitCode::FAILURE
        }
    }
}
