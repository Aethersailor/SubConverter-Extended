use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process,
};
use tempfile::NamedTempFile;

pub const ARCH: &str = if cfg!(target_arch = "x86_64") {
    "amd64"
} else if cfg!(target_arch = "aarch64") {
    "arm64"
} else if cfg!(target_arch = "arm") {
    "armv7"
} else {
    "unsupported"
};

#[cfg(windows)]
pub const SERVICE: &str = "sce.exe";
#[cfg(not(windows))]
pub const SERVICE: &str = "sce";
#[cfg(windows)]
pub const UPDATER: &str = "sce-update.exe";
#[cfg(not(windows))]
pub const UPDATER: &str = "sce-update";
#[cfg(windows)]
pub const LEGACY_SERVICE: &str = "subconverter.exe";
#[cfg(not(windows))]
pub const LEGACY_SERVICE: &str = "subconverter";
#[cfg(windows)]
pub const LEGACY_UPDATER: &str = "subconverter-update.exe";
#[cfg(not(windows))]
pub const LEGACY_UPDATER: &str = "subconverter-update";
#[cfg(windows)]
pub const ORIGIN: &str = "sce-origin.exe";
#[cfg(not(windows))]
pub const ORIGIN: &str = "sce-origin";

/// Old roots and previous runtimes can remain active after a rollback.
pub fn entry_name(dir: &Path) -> Result<&'static str> {
    Ok(if exists(&dir.join(SERVICE))? {
        SERVICE
    } else {
        LEGACY_SERVICE
    })
}

pub fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(info) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    info.file_attributes() & 0x400 == 0,
                    "unexpected reparse point at {}",
                    path.display()
                );
            }
            ensure!(
                info.is_file() || info.is_dir(),
                "unsafe path {}",
                path.display()
            );
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub fn directory(path: &Path) -> Result<()> {
    ensure!(
        exists(path)? && path.is_dir(),
        "expected directory {}",
        path.display()
    );
    Ok(())
}

pub fn private_dir(path: &Path) -> Result<()> {
    #[cfg(windows)]
    let created = fs::create_dir(path);
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    };
    if let Err(err) = created
        && err.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(err.into());
    }
    directory(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = path.metadata()?;
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

pub fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(windows)]
    let _ = path;
    Ok(())
}

pub fn regular(path: &Path, executable: bool) -> Result<u64> {
    ensure!(exists(path)?, "missing {}", path.display());
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() > 0,
        "invalid file {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            !executable || meta.permissions().mode() & 0o111 != 0,
            "missing execute permission on {}",
            path.display()
        );
    }
    #[cfg(windows)]
    let _ = executable;
    Ok(meta.len())
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    ensure!(
        regular(path, false)? <= 1 << 20,
        "oversized JSON at {}",
        path.display()
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take((1 << 20) + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 1 << 20,
        "oversized JSON at {}",
        path.display()
    );
    serde_json::from_slice(&bytes).with_context(|| format!("invalid JSON at {}", path.display()))
}

pub fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let dir = path.parent().context("invalid state path")?;
    let mut file = NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    sync_dir(dir)
}

#[cfg(unix)]
pub fn alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // A signal number of zero only checks liveness and permissions.
    pid > 0
        && (unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

#[cfg(windows)]
pub fn alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError},
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    if pid == 0 {
        return false;
    }
    // No termination rights. An inaccessible process may still own the lock.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0;
        let active = GetExitCodeProcess(handle, &mut code) == 0 || code == 259;
        CloseHandle(handle);
        active
    }
}

pub fn version(value: &str) -> Result<[u64; 3]> {
    let mut components = value
        .strip_prefix('v')
        .context("expected stable vX.Y.Z")?
        .split('.');
    let mut numbers = [0; 3];
    for number in &mut numbers {
        let s = components.next().context("missing version component")?;
        ensure!(s.bytes().all(|c| c.is_ascii_digit()), "invalid version");
        *number = s.parse()?;
    }
    ensure!(components.next().is_none(), "invalid version");
    Ok(numbers)
}

pub fn hex(value: &str, n: usize) -> bool {
    value.len() == n
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Build {
    pub build_date: String,
    pub revision: String,
    pub version: String,
}

impl Build {
    pub fn validate(&self, dev: bool) -> Result<()> {
        if !dev || self.version != "dev" {
            version(&self.version)?;
        }
        ensure!(hex(&self.revision, 40), "invalid build revision");
        ensure!(
            self.build_date.ends_with('Z')
                && DateTime::parse_from_rfc3339(&self.build_date).is_ok(),
            "invalid build date"
        );
        Ok(())
    }

    pub fn load(dir: &Path, dev: bool) -> Result<Self> {
        directory(dir)?;
        let build: Self = read(&dir.join("BUILD-INFO.json"))?;
        build.validate(dev)?;
        Ok(build)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub schema: u8,
    pub enabled: bool,
    pub auto_check: bool,
    pub auto_install: bool,
    pub check_interval_seconds: i64,
    pub proxy_mode: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema: 1,
            enabled: true,
            auto_check: false,
            auto_install: false,
            check_interval_seconds: 86400,
            proxy_mode: "auto".into(),
        }
    }
}

pub fn valid_proxy(mode: &str) -> bool {
    matches!(mode, "auto" | "gh-proxy" | "yylx" | "direct")
}

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub schema: u8,
    pub ok: bool,
    pub state: String,
    pub current_version: String,
    pub latest_version: String,
    pub architecture: String,
    pub available: bool,
    pub updated_at: i64,
    pub metadata_source: String,
    pub download_source: String,
    pub message: String,
    pub error: String,
    pub rollback_available: bool,
    pub rollback_version: String,
    pub restart_required: bool,
}

impl Status {
    pub fn print(&self) -> Result<()> {
        writeln!(std::io::stdout().lock(), "{}", serde_json::to_string(self)?)?;
        Ok(())
    }
}

pub struct Store {
    pub root: PathBuf,
    pub dir: PathBuf,
}

impl Store {
    pub fn open(root: Option<&Path>) -> Result<Self> {
        let exe = env::current_exe()?;
        // A selected worker lives under <installation>.update/versions.
        // Its physical slot wins over variables inherited from other roots.
        let slot_root = || {
            let slot = exe.parent()?;
            let versions = slot.parent()?;
            let state = versions.parent()?;
            if versions.file_name()? != "versions" || !slot.join("PORTABLE-LAYOUT").is_file() {
                return None;
            }
            let name = state.file_name()?.to_str()?.strip_suffix(".update")?;
            (!matches!(name, "" | "." | "..")).then(|| state.with_file_name(name))
        };
        let root = root
            .map(Path::to_owned)
            .or_else(slot_root)
            .or_else(|| {
                env::var_os("SCE_PORTABLE_ROOT")
                    .filter(|s| !s.is_empty())
                    .or_else(|| env::var_os("SUBCONVERTER_PORTABLE_ROOT"))
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| exe.parent().unwrap().into());
        let root = std::path::absolute(root)?;
        ensure!(root.file_name().is_some(), "refusing filesystem root");
        let parent = root.parent().unwrap().canonicalize()?;
        let root = parent.join(root.file_name().unwrap());
        let mut name = root.as_os_str().to_owned();
        name.push(".update");
        let dir = PathBuf::from(name);
        if exists(&dir)? {
            directory(&dir)?;
        }
        // Non-exchange filesystems can lose the process between the two
        // renames. A sibling journal and the retained new shell are required
        // before the external recovery entry can open a temporarily absent root.
        if exists(&root)? {
            directory(&root)?;
            regular(&root.join(entry_name(&root)?), true)?;
            if exists(&root.join("BUILD-INFO.json"))? {
                Build::load(&root, true)?;
            } else if !exists(&dir.join("active.json"))? {
                crate::migrate::origin_build(&root)?;
            }
        } else {
            regular(&dir.join("handoff.json"), false)?;
            directory(&dir.join("first-update-copy"))?;
        }
        Ok(Self { root, dir })
    }

    pub fn lock(&self) -> Result<Lock> {
        private_dir(&self.dir)?;
        // The persistent OS lock serializes stale-PID cleanup. Publish the PID
        // atomically for the v1.16.2 host, which recognises only update.lock.
        let guard = self.dir.join("update.guard");
        if exists(&guard)? {
            ensure!(guard.is_file(), "invalid lock guard");
        }
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(guard)?;
        guard
            .try_lock()
            .context("another updater process is active")?;
        let path = self.dir.join("update.lock");
        if exists(&path)? {
            ensure!(regular(&path, false)? <= 32, "malformed update lock");
            let pid = fs::read_to_string(&path)?
                .trim()
                .parse::<u32>()
                .context("invalid update lock")?;
            ensure!(
                !alive(pid),
                "another updater process is active with pid {pid}"
            );
            fs::remove_file(&path)?;
        }
        let mut file = NamedTempFile::new_in(&self.dir)?;
        writeln!(file, "{}", process::id())?;
        file.as_file().sync_all()?;
        file.persist_noclobber(&path)
            .context("cannot acquire update.lock")?;
        Ok(Lock {
            path,
            _guard: guard,
        })
    }

    pub fn legacy_running(&self) -> Result<bool> {
        if !exists(&self.root)? || exists(&self.dir.join("handoff.json"))? {
            return Ok(false);
        }
        let active = self.selection()?.active;
        if !active.build.version.starts_with("v1.") && active.build.version != "legacy" {
            return Ok(false);
        }
        // Failed recovery still needs the external rollback command when
        // the selected runtime has been damaged.
        let Ok(dir) = self.program(&active) else {
            return Ok(false);
        };
        let binary = dir.join(self.service(&active, &dir)?);
        crate::migrate::running(&binary)
    }

    pub fn running(&self) -> Result<bool> {
        #[derive(Deserialize)]
        struct Runtime {
            pid: u32,
        }
        let guard = self.dir.join("service.lock");
        if exists(&guard)? {
            match File::open(&guard)?.try_lock() {
                Ok(()) => (),
                Err(std::fs::TryLockError::WouldBlock) => return Ok(true),
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        let path = self.dir.join("runtime.json");
        if exists(&path)? && alive(read::<Runtime>(&path)?.pid) {
            return Ok(true);
        }
        self.legacy_running()
    }

    pub fn config(&self) -> Result<Config> {
        let path = self.dir.join("config.json");
        if !exists(&path)? {
            let c = Config::default();
            write(&path, &c)?;
            return Ok(c);
        }
        let c: Config = read(&path)?;
        if c.schema != 1
            || !(300..=604800).contains(&c.check_interval_seconds)
            || !valid_proxy(&c.proxy_mode)
        {
            bail!("invalid updater configuration");
        }
        Ok(c)
    }

    pub fn log(&self, msg: &str) {
        let path = self.dir.join("update.log");
        if exists(&path).is_err() {
            return;
        }
        if let Ok(meta) = path.symlink_metadata() {
            if !meta.is_file() {
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 {
                    return;
                }
            }
            if meta.len() > 256 * 1024 {
                let _ = fs::rename(&path, self.dir.join("update.log.1"));
            }
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let text: String = msg
                .chars()
                .filter(|ch| !ch.is_control())
                .take(800)
                .collect();
            let _ = writeln!(file, "{} {text}", Utc::now().to_rfc3339());
        }
    }
}

pub struct Lock {
    path: PathBuf,
    _guard: File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
