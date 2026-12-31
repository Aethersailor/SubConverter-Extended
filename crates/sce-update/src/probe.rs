#[cfg(unix)]
use crate::state::regular;
#[cfg(unix)]
use std::process::Child;
#[cfg(windows)]
mod windows;
use crate::state::{Build, Store, exists, read, write};
use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    io::Read,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
#[cfg(windows)]
use windows::Probe;

pub(crate) const INPUTS: [(&str, &str); 2] = [
    (
        "pref.ini",
        "[common]\ndefault_external_config=local.ini\n[advanced]\nenable_cache=false\n",
    ),
    ("local.ini", "[custom]\nenable_rule_generator=false\n"),
];

pub(crate) fn write_inputs(dir: &Path) -> Result<()> {
    for (name, content) in INPUTS {
        fs::write(dir.join(name), content)?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn native_path(path: &Path) -> Result<&Path> {
    // Keep the normal Win32 spelling for the C++ launchers. MinGW's path
    // handling can mistake the extended drive prefix for a relative path.
    use std::path::{Component, Prefix};
    if matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimDisk(_)))
    {
        let native = path
            .to_str()
            .and_then(|s| s.strip_prefix(r"\\?\"))
            .context("invalid drive path")?;
        return Ok(Path::new(native));
    }
    Ok(path)
}

#[cfg(windows)]
pub(crate) fn program(dir: &Path, service: &str, _: Option<&Path>) -> Result<Command> {
    Ok(Command::new(native_path(dir)?.join(service)))
}

#[cfg(unix)]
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
            regular(&loader, true)?;
            cmd = Command::new(loader);
            if let Some(scratch) = scratch {
                cmd.arg("--argv0").arg(scratch.join("subconverter"));
            }
            cmd.arg("--library-path")
                .arg(env::join_paths(dirs)?)
                .arg(dir.join(service));
            break;
        }
    }
    Ok(cmd)
}

#[cfg(unix)]
fn protect_probe(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // A killed updater must not orphan a validation server.
    let parent = std::process::id();
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
struct Probe(Child);
#[cfg(unix)]
impl Drop for Probe {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(unix)]
impl Probe {
    fn pid(&self) -> u32 {
        self.0.id()
    }
    fn running(&mut self) -> Result<bool> {
        Ok(self.0.try_wait()?.is_none())
    }
    fn stop(&mut self, state: &Path) -> Result<()> {
        // This is our unreaped child, not a PID supplied by a state file.
        ensure!(
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) } == 0,
            "cannot stop validation server"
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(exit) = self.0.try_wait()? {
                ensure!(
                    exit.success() && !exists(state)?,
                    "validation server did not shut down cleanly"
                );
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "validation server shutdown timed out"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Store {
    pub fn validate(&self, dir: &Path, service: &str, expected: &Build) -> Result<()> {
        let scratch = tempfile::Builder::new()
            .prefix("validation-")
            .tempdir_in(&self.dir)?;
        let work = scratch.path();
        #[cfg(unix)]
        let pref = work.join("pref.ini");
        let state = work.join("runtime.json");
        // Legacy Windows builds decode both argv and the environment using
        // the system code page. Both files live in the isolated working directory.
        #[cfg(windows)]
        let (pref_arg, state_arg) = (Path::new("pref.ini"), Path::new("runtime.json"));
        #[cfg(unix)]
        let (pref_arg, state_arg) = (pref.as_path(), state.as_path());
        write(&work.join("BUILD-INFO.json"), expected)?;
        write_inputs(work)?;
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let mut command = program(dir, service, Some(work))?;
        #[cfg(unix)]
        protect_probe(&mut command);
        command
            .env_clear()
            .current_dir(work)
            .arg("-f")
            .arg(pref_arg)
            .env("PREF_PATH", pref_arg)
            .env("SUBCONVERTER_UPDATE_VALIDATION", "1")
            .env("SUBCONVERTER_PORTABLE_RUNTIME", "1")
            .env("SUBCONVERTER_SKIP_AUTO_UPDATE", "1")
            .env("SUBCONVERTER_STATISTICS_ENABLED", "false")
            .env("SUBCONVERTER_RUNTIME_STATE_FILE", state_arg)
            .env("SUBCONVERTER_LISTEN_ADDRESS", "127.0.0.1")
            .env("SUBCONVERTER_LISTEN_PORT", port.to_string())
            .env("PORT", port.to_string())
            .env("TEMP", work)
            .env("TMP", work)
            .env("TMPDIR", work)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        if let Some(system) = env::var_os("SystemRoot") {
            command.env("SystemRoot", system);
        }
        #[cfg(unix)]
        let mut probe = Probe(
            command
                .spawn()
                .context("start isolated validation server")?,
        );
        #[cfg(windows)]
        let mut probe = Probe::spawn(&command, work).context("start isolated validation server")?;
        let client: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(3)))
            .build()
            .into();
        let get = |path: &str, limit: u64| -> Result<String> {
            let mut request = client.get(format!("http://127.0.0.1:{port}{path}"));
            if path == "/version" {
                request = request.header("Origin", "http://127.0.0.1");
            }
            let response = request.call()?;
            ensure!(response.status() == 200, "unexpected validation response");
            let mut body = String::new();
            response
                .into_body()
                .into_reader()
                .take(limit + 1)
                .read_to_string(&mut body)?;
            ensure!(body.len() as u64 <= limit, "oversized validation response");
            Ok(body)
        };
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            ensure!(
                probe.running()?,
                "validation server exited before readiness"
            );
            if exists(&state)? && get("/healthz", 32).is_ok_and(|s| s.trim() == "ok") {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "validation server readiness timed out"
            );
            thread::sleep(Duration::from_millis(100));
        }
        let identity: serde_json::Value = read(&state)?;
        // v1.8 through v1.13 publish six fields. Never treat explicit
        // statistics enablement as a successful isolated probe.
        let old_schema = crate::state::version(&expected.version)
            .is_ok_and(|v| ([1, 8, 0]..[1, 14, 0]).contains(&v));
        ensure!(
            identity["schema"] == 1
                && identity["pid"] == probe.pid()
                && identity["listen_address"] == "127.0.0.1"
                && identity["listen_port"] == port
                && (identity["statistics_enabled"] == false
                    || (old_schema
                        && identity.get("statistics_enabled").is_none()
                        && identity["version"] == expected.version
                        && identity["build_id"] == expected.revision[..7])),
            "unexpected validation server identity"
        );
        let version = get("/version", 512)?;
        let prefix = format!("SubConverter-Extended {}", expected.version);
        ensure!(
            version.trim() == format!("{prefix} backend")
                || version.trim() == format!("{prefix}-{} backend", &expected.revision[..7]),
            "unexpected validation version"
        );
        let body = get(
            "/sub?target=clash&url=ss%3A%2F%2FYWVzLTEyOC1nY206cGFzc3dvcmQ%40example.com%3A8388%23Smoke&insert=false&emoji=false&list=true",
            1 << 20,
        )?;
        ensure!(
            body.contains("name: Smoke") && body.contains("server: example.com"),
            "validation conversion failed"
        );
        #[cfg(unix)]
        probe.stop(&state)?;
        #[cfg(windows)]
        probe.stop()?;
        Ok(())
    }
}
