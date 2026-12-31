//! Import a completed flat v1 update. The old updater owns both validation
//! processes, the directory exchange and pending.json. The second probe
//! records the verified program but never switches the active installation.
//! The first normal entry, under our own lock, reclaims the original user
//! directory from rollback/ and selects just the new program.
use super::*;
use crate::state::{alive, version};
use std::env;

const HANDOFF: &str = "handoff.json";
const PACKAGE: &str = "SubConverter-Extended";
const RETAINED: &str = "first-update-copy";

#[cfg(windows)]
fn probe_dir(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

#[cfg(windows)]
fn remove_probe_images(staging: &Path, runtime: &Path) -> Result<()> {
    // Old apply normally removes staging. Its recover path can leave private
    // probe images. Remove only verified copies, never the staging tree.
    if !exists(staging)? {
        return Ok(());
    }
    directory(staging)?;
    'probes: for entry in fs::read_dir(staging)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let image = if probe_dir(name, "probe-worker-") {
            UPDATER
        } else if probe_dir(name, "probe-") {
            SERVICE
        } else {
            continue;
        };
        let dir = entry.path();
        if directory(&dir).is_err() {
            continue;
        }
        let mut verified = Vec::new();
        for item in fs::read_dir(&dir)? {
            let path = item?.path();
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let Ok(size) = regular(&path, false) else {
                continue 'probes;
            };
            if name == image
                || (image == SERVICE
                    && path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("dll")))
            {
                let original = runtime.join(name);
                if regular(&original, false).ok() != Some(size)
                    || digest(&path)? != digest(&original)?
                {
                    continue 'probes;
                }
            } else if image != SERVICE
                || !crate::probe::INPUTS.iter().any(|(input, text)| {
                    name == *input
                        && text.len() as u64 == size
                        && fs::read(&path).is_ok_and(|data| data == text.as_bytes())
                })
            {
                continue 'probes;
            }
            verified.push(path);
        }
        if verified.is_empty() {
            continue;
        }
        for path in verified {
            fs::remove_file(path)?;
        }
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyTransaction {
    schema: u8,
    phase: String,
    root: PathBuf,
    candidate_root: PathBuf,
    old: Build,
    new: Build,
    #[serde(rename = "started_at")]
    _started_at: i64,
}

fn identity(path: &Path, build: &Build) -> bool {
    Build::load(path, false).is_ok_and(|observed| observed == *build)
}

fn parent_dir(path: &Path) -> Result<&Path> {
    path.parent().context("missing parent directory")
}

#[cfg(unix)]
fn owned_by(pid: u32) -> bool {
    // start.sh and the direct entry both exec their child.
    // SAFETY: apply the death signal only to this validation process.
    // Re-check the installer after arming it to close the parent exit race.
    unsafe {
        libc::getppid() as u32 == pid
            && libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0
            && libc::getppid() as u32 == pid
    }
}

#[cfg(windows)]
fn owned_by(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
    };
    // The old updater starts the packaged .exe, which starts this process.
    let mut parents = std::collections::HashMap::new();
    // SAFETY: the entry has the size required by ToolHelp. Read only the
    // process IDs on success, and close the snapshot handle exactly once.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut valid = Process32FirstW(snap, &mut entry);
        while valid != 0 {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            valid = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
    }
    if parents
        .get(&std::process::id())
        .and_then(|p| parents.get(p))
        != Some(&pid)
    {
        return false;
    }
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // The v1 installer does not own the launcher's job. If it dies, exit
    // the intermediary so the outer launcher closes its kill-on-close job.
    // SAFETY: open only for waiting, and give sole ownership to the waiter.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let owner = unsafe { OwnedHandle::from_raw_handle(handle) };
    std::thread::Builder::new()
        .name("installer-watch".into())
        .spawn(move || {
            // SAFETY: the owned handle remains open throughout the wait.
            unsafe {
                WaitForSingleObject(owner.as_raw_handle(), INFINITE);
            }
            std::process::exit(1)
        })
        .is_ok()
}

fn verify_flat(root: &Path, next: &Build) -> Result<Build> {
    let old = Build::load(root, false)?;
    let v = version(&old.version)?;
    ensure!(
        v >= [1, 8, 0] && v != [1, 16, 2] && v < version(&next.version)?,
        "unexpected portable upgrade versions"
    );
    ensure!(
        !exists(&root.join(ORIGIN))?,
        "original program path already occupied"
    );
    regular(&root.join(SERVICE), true)?;
    regular(&root.join(UPDATER), true)?;
    for name in SCRIPTS {
        let script = root.join(name);
        if exists(&script)? {
            check_launcher(name, &script)?;
        }
    }
    Ok(old)
}

fn tree_digest(dir: &Path) -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&archive::tree(dir)?)?)
    ))
}

// Windows may briefly deny moving a directory when an installer or scanner
// has opened it or a child without FILE_SHARE_DELETE. Retry only the failed
// rename, never the download, journal writes or a completed move.
#[cfg(windows)]
fn rename_for_handoff(from: &Path, to: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };

    let mut waits_ms = [20, 40, 80, 160, 250, 250, 250].into_iter();
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = matches!(
                    err.raw_os_error().map(|code| code as u32),
                    Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
                );
                let Some(delay) = waits_ms.next().filter(|_| retryable) else {
                    return Err(err.into());
                };
                std::thread::sleep(std::time::Duration::from_millis(delay));
                directory(from)?;
                ensure!(!exists(to)?, "destination already exists during handoff");
            }
        }
    }
}

fn move_dir(from: &Path, to: &Path) -> Result<()> {
    directory(from)?;
    ensure!(!exists(to)?, "destination already exists during handoff");
    #[cfg(windows)]
    rename_for_handoff(from, to)?;
    #[cfg(not(windows))]
    fs::rename(from, to)?;
    sync_dir(parent_dir(to)?)?;
    sync_dir(parent_dir(from)?)
}

fn restore_root(root: &Path, original: &Path, retained: &Path) -> Result<()> {
    ensure!(
        !exists(retained)?,
        "temporary installation already retained"
    );
    #[cfg(target_os = "linux")]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let a = CString::new(root.as_os_str().as_bytes())?;
        let b = CString::new(original.as_os_str().as_bytes())?;
        // SAFETY: both paths are nul-terminated, owned, and refer to the two
        // checked directories in the same legacy update transaction.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                a.as_ptr(),
                libc::AT_FDCWD,
                b.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        } == 0
        {
            sync_dir(parent_dir(root)?)?;
            sync_dir(parent_dir(original)?)?;
            return move_dir(original, retained);
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
        ) {
            return Err(err.into());
        }
    }
    #[cfg(windows)]
    if env::current_dir()?.canonicalize()?.starts_with(root) {
        env::set_current_dir(parent_dir(root)?)?;
    }
    // The journal and a separate updater under versions/ survive the gap.
    move_dir(root, retained)?;
    if let Err(err) = move_dir(original, root) {
        if !exists(root)? {
            move_dir(retained, root)?;
        }
        return Err(err);
    }
    Ok(())
}

impl Store {
    fn previous_root(&self) -> Result<PathBuf> {
        // A power loss after exchange can leave the old installation in the
        // legacy staging location. Never accept an arbitrary path from JSON.
        if exists(&self.dir.join("pending.json"))? && exists(&self.dir.join("staging"))? {
            let staging = self.dir.join("staging");
            directory(&staging)?;
            let normal = staging.join(PACKAGE);
            let intermediate = staging.join("SubConverter-Extended.exchange-old");
            if exists(&intermediate)? {
                ensure!(!exists(&normal)?, "ambiguous legacy staging paths");
                return Ok(intermediate);
            }
            if exists(&normal)? {
                return Ok(normal);
            }
        }
        let base = self.dir.join("rollback");
        directory(&base)?;
        Ok(base.join(PACKAGE))
    }

    fn exchanged(&self) -> Result<LegacyTransaction> {
        let tx: LegacyTransaction = read(&self.dir.join("pending.json"))?;
        tx.old.validate(false)?;
        tx.new.validate(false)?;
        let expected = self.dir.join("staging").join(PACKAGE);
        ensure!(
            tx.schema == 1
                && matches!(tx.phase.as_str(), "exchanged" | "prepared")
                && tx.root.canonicalize()? == self.root
                && tx.candidate_root.file_name() == expected.file_name()
                && parent_dir(parent_dir(&tx.candidate_root)?)?.canonicalize()? == self.dir
                && parent_dir(&tx.candidate_root)?.file_name()
                    == expected.parent().unwrap().file_name(),
            "unrecognized legacy update transaction"
        );
        Ok(tx)
    }

    fn record_exchange(&self) -> Result<()> {
        let tx = self.exchanged()?;
        ensure!(
            identity(&self.root, &tx.new),
            "legacy installer has not exchanged the program"
        );
        let held = self.previous_root()?;
        ensure!(
            verify_flat(&held, &tx.new)? == tx.old,
            "legacy original program identity changed"
        );
        check_package(&self.root, &tx.new)?;
        ensure!(!exists(&self.dir.join(RETAINED))?, "existing handoff copy");
        let original = Self {
            root: held,
            dir: self.dir.clone(),
        };
        let before = original.selection()?;
        ensure!(
            before.adopting(),
            "legacy installation already has an active version"
        );
        let after = before.next(Program {
            kind: Kind::Version,
            build: tx.new,
        });
        let handoff = Adoption {
            before,
            after,
            runtime_sha256: tree_digest(&self.root.join(RUNTIME))?,
            bootstrap: original.stage_launchers(&self.root)?,
        };
        write(&self.dir.join(HANDOFF), &handoff)
    }

    pub(crate) fn legacy_probe(package: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let state = PathBuf::from(
            env::var_os("SUBCONVERTER_RUNTIME_STATE_FILE").context("missing installer state")?,
        );
        let dir = parent_dir(&state)?.canonicalize()?;
        let lock = dir.join("update.lock");
        ensure!(regular(&lock, false)? <= 32, "invalid installer lock");
        let pid = fs::read_to_string(lock)?.trim().parse::<u32>()?;
        ensure!(
            alive(pid)
                && owned_by(pid)
                && state.file_name()
                    == Some(std::ffi::OsStr::new(&format!(
                        "validation-runtime-{pid}.json"
                    ))),
            "unrecognized legacy validation process"
        );
        let root_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".update"))
            .context("unexpected updater directory")?;
        ensure!(
            !matches!(root_name, "" | "." | ".."),
            "invalid portable root"
        );
        let root = dir.with_file_name(root_name);
        directory(&root)?;
        let store = Self { root, dir };
        let staging = store.dir.join("staging");
        directory(&staging)?;
        let package = package.canonicalize()?;
        #[cfg(windows)]
        let package = if package.parent() == Some(&staging)
            && package
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| probe_dir(name, "probe-worker-"))
        {
            let candidate = staging.join(PACKAGE);
            directory(&candidate)?;
            regular(&candidate.join(UPDATER), true)?;
            ensure!(
                digest(&candidate.join(UPDATER))? == digest(&env::current_exe()?)?,
                "unexpected validation worker"
            );
            candidate
        } else {
            package
        };
        ensure!(
            env::current_dir()?.canonicalize()? == package
                && !exists(&store.dir.join("active.json"))?
                && !exists(&store.dir.join("adoption.json"))?
                && !exists(&store.dir.join("switch.json"))?,
            "conflicting portable installer"
        );
        if package == staging.join(PACKAGE) {
            let next = Build::load(&package, false)?;
            check_package(&package, &next)?;
            verify_flat(&store.root, &next)?;
        } else {
            ensure!(
                package == store.root,
                "unrecognized portable probe directory"
            );
            store.record_exchange()?;
        }
        Ok((package.join(RUNTIME), state, staging))
    }

    pub(crate) fn complete_legacy(&self) -> Result<bool> {
        let journal = self.dir.join(HANDOFF);
        let pending = self.dir.join("pending.json");
        if !exists(&journal)? && !exists(&pending)? {
            return Ok(false);
        }
        let _lock = self.lock()?;
        ensure!(
            !exists(&self.dir.join("adoption.json"))? && !exists(&self.dir.join("switch.json"))?,
            "conflicting portable transactions"
        );
        if !exists(&journal)? {
            if !exists(&pending)? {
                return Ok(false);
            }
            // The former installer died between the swap and its second
            // probe. Reconstruct only an already exchanged, verified layout.
            ensure!(
                self.root.join("SCE-RUNTIME").is_dir() && !exists(&self.dir.join("active.json"))?,
                "recover the original portable transaction first"
            );
            self.record_exchange()?;
        }
        let tx: Adoption = read(&journal)?;
        tx.before.validate()?;
        tx.after.validate()?;
        let old = &tx.before.active.build;
        let new = &tx.after.active.build;
        ensure!(
            tx.before.adopting()
                && tx.after.active.kind == Kind::Version
                && tx.after.previous.as_ref() == Some(&tx.before.active)
                && version(&old.version)? < version(&new.version)?
                && installer_files().eq(tx.bootstrap.iter().map(|e| e.name.as_str())),
            "invalid handoff record"
        );
        if exists(&pending)? && exists(&self.root)? {
            let prior = self.exchanged()?;
            ensure!(
                prior.old == *old && prior.new == *new,
                "conflicting interrupted update"
            );
        }
        let retained = self.dir.join(RETAINED);
        let restored = identity(&self.root, old);
        if restored
            && !exists(&pending)?
            && !exists(&retained)?
            && !exists(&self.dir.join("active.json"))?
            && !exists(&self.root.join(ORIGIN))?
        {
            // The old installer rejected the second probe and rolled back.
            // The validation receipt alone never authorizes an installation.
            for entry in &tx.bootstrap {
                ensure!(
                    entry.current(&self.root)? == entry.original,
                    "original entry changed after cancelled upgrade"
                );
            }
            fs::remove_file(journal)?;
            sync_dir(&self.dir)?;
            return Ok(false);
        }
        // Once both directory moves are durable, staging may have vanished
        // and rollback/ may already contain an unrelated earlier version.
        let complete = restored && identity(&retained, new);
        if exists(&self.dir.join("active.json"))? {
            ensure!(
                complete && self.selection()? == tx.after,
                "selection changed during legacy update"
            );
        }
        let held = if complete {
            None
        } else {
            Some(self.previous_root()?)
        };
        // Only known points in the two- or three-rename sequence may resume.
        // Reject an unrelated root before changing either program directory.
        let new_root = identity(&self.root, new);
        if let Some(held) = &held {
            let valid = if restored {
                !exists(&retained)? && identity(held, new)
            } else if new_root {
                !exists(&retained)? && identity(held, old)
            } else {
                !exists(&self.root)? && identity(&retained, new) && identity(held, old)
            };
            ensure!(valid, "ambiguous directories during legacy handoff");
        }
        let versions = self.dir.join("versions");
        private_dir(&versions)?;
        let dir = self.version_path(new);
        if new_root {
            let runtime = self.root.join(RUNTIME);
            if exists(&runtime)? {
                ensure!(
                    tree_digest(&runtime)? == tx.runtime_sha256,
                    "candidate runtime changed"
                );
                if !exists(&dir)? {
                    move_dir(&runtime, &dir)?;
                }
            }
        }
        ensure!(
            tree_digest(&dir)? == tx.runtime_sha256,
            "installed runtime changed"
        );
        self.program(&tx.after.active)?;
        self.validate(&dir, SERVICE, new)?;
        if let Some(held) = held.as_ref().filter(|p| identity(p, old)) {
            let original = Self {
                root: held.clone(),
                dir: self.dir.clone(),
            };
            original.install_launchers(&tx)?;
            if new_root {
                restore_root(&self.root, held, &retained)?;
            } else {
                move_dir(held, &self.root)?;
            }
        }
        ensure!(
            identity(&self.root, old),
            "original portable directory was not restored"
        );
        if let Some(held) = held {
            if identity(&held, new) {
                move_dir(&held, &retained)?;
            }
            ensure!(!exists(&held)?, "ambiguous retained directory");
        }
        ensure!(identity(&retained, new), "missing retained directory");
        if restored {
            self.install_launchers(&tx)?;
        }
        self.select(&tx.after)?;
        if exists(&pending)? {
            fs::remove_file(pending)?;
        }
        fs::remove_file(journal)?;
        sync_dir(&self.dir)?;
        #[cfg(windows)]
        if remove_probe_images(&self.dir.join("staging"), &dir).is_err() {
            self.log("A temporary validation image is still in staging.");
        }
        self.log("Restored the original data directory. Edits to the temporary copy between apply and first launch are preserved under first-update-copy.");
        Ok(true)
    }
}
