use crate::{
    archive::{self, digest},
    state::{
        Build, LEGACY_SERVICE, LEGACY_UPDATER, ORIGIN, SERVICE, Store, UPDATER, directory,
        entry_name, exists, private_dir, read, regular, sync_dir, write,
    },
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};
mod host;
mod legacy;

#[cfg(windows)]
const SCRIPTS: &[&str] = &["start.ps1", "start.bat", "update.ps1", "update.bat"];
#[cfg(unix)]
const SCRIPTS: &[&str] = &["start.sh", "update.sh"];

pub(crate) const RUNTIME: &str = "SCE-RUNTIME";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Embedded,
    Version,
    Origin,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Program {
    kind: Kind,
    pub build: Build,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    schema: u8,
    pub active: Program,
    pub previous: Option<Program>,
}

impl Program {
    fn validate(&self) -> Result<()> {
        if self.kind == Kind::Origin && self.build.version == "legacy" {
            ensure!(
                crate::state::hex(&self.build.revision, 64) && self.build.build_date.is_empty(),
                "invalid local origin"
            );
            return Ok(());
        }
        self.build.validate(self.kind != Kind::Version)
    }

    pub(crate) fn installed(&self) -> bool {
        self.kind == Kind::Version
    }
}

impl Selection {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1 && self.previous.as_ref() != Some(&self.active),
            "invalid program selection"
        );
        for p in std::iter::once(&self.active).chain(self.previous.iter()) {
            // The operator's original program may be a dev build. Versions
            // from the Release store must always carry a stable tag.
            p.validate()?;
        }
        Ok(())
    }

    fn next(&self, new: Program) -> Self {
        Self {
            schema: 1,
            active: new,
            previous: Some(self.active.clone()),
        }
    }

    pub fn adopting(&self) -> bool {
        self.active.kind == Kind::Origin && self.previous.is_none()
    }
}

fn validate_runtime(path: &Path, build: &Build) -> Result<()> {
    ensure!(
        Build::load(path, true)? == *build,
        "portable runtime identity mismatch"
    );
    let marker = path.join("PORTABLE-LAYOUT");
    ensure!(
        regular(&marker, false)? <= 16 && fs::read_to_string(marker)?.trim() == "1",
        "unsupported portable runtime layout"
    );
    // The two v1 aliases in a v2 package are dispatchers, not a second
    // runtime. Falling back to them on a missing service would recurse.
    let modern = entry_name(path)? == SERVICE
        || (!build.version.starts_with("v1.")
            && (build.version != "dev" || exists(&path.join(UPDATER))?));
    let names = if modern {
        &[SERVICE, UPDATER, LEGACY_SERVICE, LEGACY_UPDATER][..]
    } else if exists(&path.join("SCE-ORIGIN.json"))? {
        &[UPDATER, LEGACY_SERVICE, LEGACY_UPDATER][..]
    } else if exists(&path.join(UPDATER))? {
        // A v1.16.2 rollback slot has a real v1 executable behind its alias.
        &[ORIGIN, UPDATER, LEGACY_SERVICE, LEGACY_UPDATER][..]
    } else {
        &[LEGACY_SERVICE, LEGACY_UPDATER][..]
    };
    for name in names {
        regular(&path.join(name), true)?;
    }
    directory(&path.join("base"))?;
    for name in [
        "BASE-RESOURCES.json",
        "BASE-V1.16.1.json",
        "base/pref.example.toml",
    ] {
        regular(&path.join(name), false)?;
    }
    Ok(())
}

fn check_legacy_updater(dir: &Path, build: &Build) -> Result<()> {
    let output = std::process::Command::new(dir.join(LEGACY_UPDATER))
        .arg("--version")
        .current_dir(dir)
        .output()?;
    let expected = format!("sce-update {} {}", build.version, &build.revision[..7]);
    ensure!(
        output.status.success() && output.stdout.trim_ascii() == expected.as_bytes(),
        "v1.16.2 updater entry does not reach the selected build"
    );
    Ok(())
}

fn check_package(root: &Path, build: &Build) -> Result<()> {
    ensure!(
        Build::load(root, false)? == *build,
        "package identity differs from Release manifest"
    );
    for file in installer_files() {
        regular(&root.join(file), true)?;
    }
    regular(&root.join("base/pref.example.toml"), false)?;
    let runtime = root.join(RUNTIME);
    regular(&runtime.join(SERVICE), true)?;
    validate_runtime(&runtime, build)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Adoption {
    before: Selection,
    after: Selection,
    // Bind interrupted installs to the payload verified during download.
    runtime_sha256: String,
    // Only needed for a first import of a flat installation.
    bootstrap: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    original: Option<String>,
    replacement: String,
}

impl Entry {
    fn current(&self, root: &Path) -> Result<Option<String>> {
        let path = root.join(&self.name);
        if !exists(&path)? {
            return Ok(None);
        }
        regular(&path, true)?;
        digest(&path).map(Some)
    }
}

fn legacy_files() -> impl Iterator<Item = &'static str> {
    std::iter::once(LEGACY_UPDATER)
        .chain(SCRIPTS.iter().copied())
        .chain([LEGACY_SERVICE])
}

fn valid_launchers(entries: &[Entry]) -> bool {
    let names = entries.iter().map(|e| e.name.as_str());
    installer_files().eq(names.clone())
        || ((SCRIPTS.len() + 1..=SCRIPTS.len() + 2).contains(&entries.len())
            && legacy_files().take(entries.len()).eq(names))
}

pub(crate) fn installer_files() -> impl Iterator<Item = &'static str> {
    // The compatibility entries need their targets before they can run.
    [UPDATER, SERVICE].into_iter().chain(legacy_files())
}

// Windows can deny a rename while an installer or scanner has a file or
// directory open without FILE_SHARE_DELETE. Give each move a bounded wait.
// The caller must revalidate both paths before retrying the failed move.
#[cfg(windows)]
fn handoff_wait() -> impl FnMut(&io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    let mut waits_ms = [20, 40, 80, 160, 250, 250, 250].into_iter();
    move |err| {
        if matches!(
            err.raw_os_error().map(|code| code as u32),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        ) && let Some(delay) = waits_ms.next()
        {
            std::thread::sleep(std::time::Duration::from_millis(delay));
            return true;
        }
        false
    }
}

fn install_file(source: &Path, target: &Path, sha: &str, _entry: Option<&Entry>) -> Result<()> {
    let parent = target.parent().unwrap();
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    regular(source, true)?;
    io::copy(&mut File::open(source)?, &mut tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    tmp.as_file().sync_all()?;
    ensure!(
        digest(tmp.path())? == sha,
        "launcher changed during handoff"
    );
    #[cfg(windows)]
    if let Some(entry) = _entry {
        let mut wait = handoff_wait();
        while let Err(err) = tmp.persist(target) {
            if !wait(&err.error) {
                return Err(err.into());
            }
            tmp = err.file;
            directory(parent)?;
            ensure!(
                entry.current(parent)? == entry.original,
                "launcher modified during adoption"
            );
            regular(tmp.path(), true)?;
            ensure!(
                digest(tmp.path())? == sha,
                "launcher changed during handoff"
            );
        }
        return sync_dir(parent);
    }
    tmp.persist(target)?;
    sync_dir(parent)
}

// LF-normalized scripts from the official flat packages since v1.8.
// Unknown/custom scripts must remain in place until ownership is resolved.
fn check_launcher(name: &str, file: &Path) -> Result<()> {
    ensure!(regular(file, true)? <= 1 << 20, "unexpected launcher size");
    let data = fs::read_to_string(file)?.replace("\r\n", "\n");
    let known: &[&str] = match name {
        "start.sh" => &[
            "d2fa917a744bf9fd8fd50cff1e1287b2b04512caf25e0932fe048bd8fa99c9eb",
            "95ccfce0941e413390b03bf6595e04e82a133d79323835918907e7be45ab0fa2",
            "9463db3db3f0bc4ecc280f5a43dc05cf1ec2fbd2870167d01cbcd95b499243e5",
            "74490e5ffc10154561cdf2f4458cb87f49919f7bf3890e6d8b89204cf4e38c72",
            "e59fadddbed95232632e1d0cc8f52ca2705221d4c683415f93358c08b8c44683",
            "8e53b1243704b9f7d12d461e97192f432c6be1ef61d986db36f796b82c1e3adf",
        ],
        "update.sh" => &["b8fc88a16f80a50e015fb57147978b252c365de89a7fdfdda93f5c7994cc4f5d"],
        "start.ps1" => &[
            "89ec8f575de79160c9349783aa748e783a3826c088daa8d5fe58d832a43be825",
            "2b82bbb684c6a05d0746d66bcec93b82ab673a2cf092387bec7d17531c292f5a",
        ],
        "start.bat" => &[
            "872555cfa53ea738af9b91970aab88ac3ce0c35a13169ff8ef1b2c576c235caa",
            "312b3607cc4592015b6477a28ea2a64c76a616f21ff5faac1f2d1a63fdd1d61f",
        ],
        "update.ps1" => &["81e295261094482f173186914ecf05e28fb23f5dd530adb4e78e476a43070978"],
        "update.bat" => &["2099b87af3452452d56eb3d71a8fc38e7ca850f698f4611664b072b6a018e4c7"],
        _ => bail!("unrecognized launcher"),
    };
    ensure!(
        known.contains(&format!("{:x}", Sha256::digest(data)).as_str()),
        "preserving customized launcher {}",
        file.display()
    );
    Ok(())
}

impl Store {
    pub fn selection(&self) -> Result<Selection> {
        let path = self.dir.join("active.json");
        if exists(&path)? {
            let selected: Selection = read(&path)?;
            ensure!(selected.previous.is_some(), "missing rollback reference");
            selected.validate()?;
            return Ok(selected);
        }
        let build = crate::migrate::origin_build(&self.root)?;
        // Flat dev archives also include SCE-RUNTIME for the v1.16.2
        // installer. Their own start script still launches the root program.
        let launcher = self.root.join(SCRIPTS[0]);
        let bundled = exists(&self.root.join(RUNTIME))?;
        let selects_program = bundled
            && (build.version == "v1.16.2"
                || exists(&self.root.join(RUNTIME).join(SERVICE))?
                || (exists(&launcher)?
                    && regular(&launcher, true)? <= 1 << 20
                    && fs::read_to_string(launcher)?.contains("program-path")));
        let kind = if selects_program {
            Kind::Embedded
        } else {
            Kind::Origin
        };
        Ok(Selection {
            schema: 1,
            active: Program { kind, build },
            previous: None,
        })
    }

    fn version_path(&self, id: &Build) -> PathBuf {
        self.dir
            .join("versions")
            .join(format!("{}-{}", id.version, id.revision))
    }

    pub fn program(&self, p: &Program) -> Result<PathBuf> {
        p.validate()?;
        let path = match p.kind {
            Kind::Origin => {
                ensure!(
                    crate::migrate::origin_build(&self.root)? == p.build,
                    "origin identity mismatch"
                );
                regular(&self.root.join(self.origin_service()?), true)?;
                return Ok(self.root.clone());
            }
            Kind::Embedded => self.root.join(RUNTIME),
            Kind::Version => {
                directory(&self.dir.join("versions"))?;
                self.version_path(&p.build)
            }
        };
        validate_runtime(&path, &p.build)?;
        if p.installed() && exists(&path.join("SCE-ORIGIN.json"))? {
            ensure!(
                p.build.version.starts_with("v1.")
                    && read::<Build>(&path.join("SCE-ORIGIN.json"))? == p.build
                    && Build::load(&self.root, false)? == p.build,
                "unexpected origin identity"
            );
            regular(&self.root.join(ORIGIN), true)?;
            return Ok(self.root.clone());
        }
        Ok(path)
    }

    pub(crate) fn service(&self, p: &Program, dir: &Path) -> Result<&'static str> {
        if p.kind == Kind::Origin {
            self.origin_service()
        } else {
            if p.installed()
                && p.build.version.starts_with("v1.")
                && exists(&dir.join(ORIGIN))?
                && !exists(&dir.join(SERVICE))?
            {
                regular(&dir.join(ORIGIN), true)?;
                return Ok(ORIGIN);
            }
            entry_name(dir)
        }
    }

    fn origin_service(&self) -> Result<&'static str> {
        if exists(&self.root.join(ORIGIN))? {
            Ok(ORIGIN)
        } else {
            // A non-archived flat build also uses the canonical service name.
            if exists(&self.root.join(LEGACY_SERVICE))? {
                Ok(LEGACY_SERVICE)
            } else {
                Ok(SERVICE)
            }
        }
    }

    fn stage_launchers(&self, package: &Path) -> Result<Vec<Entry>> {
        // These paths were not owned by the old flat installer.
        for name in [SERVICE, UPDATER] {
            ensure!(
                !exists(&self.root.join(name))?,
                "refusing to replace user file {name}"
            );
        }
        let origin = crate::migrate::origin_build(&self.root)?;
        let early = origin.version == "legacy"
            || origin.version != "dev" && crate::state::version(&origin.version)? < [1, 8, 0];
        let backup = self.dir.join("original-launchers");
        let replacements = self.dir.join("new-launchers");
        private_dir(&backup)?;
        private_dir(&replacements)?;
        let mut files = Vec::new();
        for name in installer_files() {
            let path = self.root.join(name);
            let original = if exists(&path)? {
                regular(&path, true)?;
                ensure!(
                    !matches!(name, SERVICE | UPDATER),
                    "new launcher path already occupied"
                );
                let sha = digest(&path)?;
                if early {
                    crate::migrate::check_legacy(name, &path, &sha, &origin)?;
                } else if SCRIPTS.contains(&name) {
                    check_launcher(name, &path)?;
                }
                let old = backup.join(name);
                if exists(&old)? {
                    ensure!(digest(&old)? == sha, "previous launcher backup differs");
                } else {
                    install_file(&path, &old, &sha, None)?;
                }
                Some(sha)
            } else {
                None
            };
            let source = package.join(name);
            if name.starts_with("start.") {
                let marker = match name {
                    "start.bat" => "start.ps1",
                    "start.ps1" => "'sce.exe'",
                    _ => "\"$ROOT/sce\"",
                };
                ensure!(
                    regular(&source, true)? <= 1 << 20
                        && fs::read_to_string(&source)?.contains(marker),
                    "candidate cannot select a portable runtime"
                );
            }
            let replacement = digest(&source)?;
            install_file(&source, &replacements.join(name), &replacement, None)?;
            files.push(Entry {
                name: name.into(),
                original,
                replacement,
            });
        }
        Ok(files)
    }

    // v1.16.2 forwards commands only while a downloaded version is active.
    // Rolling back to its embedded runtime returns control to that host,
    // which cannot consume a Rust journal. Commit both refs in one rename.
    fn select(&self, after: &Selection) -> Result<()> {
        after.validate()?;
        regular(&self.root.join(entry_name(&self.root)?), true)?;
        self.program(&after.active)?;
        write(&self.dir.join("active.json"), after)
    }

    fn finish_adoption(&self, tx: &Adoption) -> Result<()> {
        tx.before.validate()?;
        tx.after.validate()?;
        ensure!(
            tx.before.adopting()
                && tx.after.active.kind == Kind::Version
                && tx.after.previous.as_ref() == Some(&tx.before.active),
            "invalid previous program"
        );
        let selected = self.selection()?;
        // During adoption start.sh/start.ps1 can already have been replaced
        // when the process dies. BUILD-INFO is intentionally never replaced.
        let adopting =
            selected.previous.is_none() && selected.active.build == tx.before.active.build;
        ensure!(
            selected == tx.after || adopting,
            "selection changed during update"
        );
        self.program(&tx.after.active)?;
        ensure!(!self.running()?, "stop the legacy runtime before adoption");
        if !exists(&self.root.join(ORIGIN))? {
            ensure!(
                !crate::migrate::running(&self.root.join(LEGACY_SERVICE))?,
                "stop the original service before adoption"
            );
        }
        self.install_launchers(tx)?;
        if selected != tx.after {
            self.select(&tx.after)?;
        }
        fs::remove_file(self.dir.join("switch.json"))?;
        sync_dir(&self.dir)
    }

    fn install_launchers(&self, tx: &Adoption) -> Result<()> {
        // Older Rust journals only installed scripts and the updater.
        ensure!(valid_launchers(&tx.bootstrap), "invalid launcher list");
        let staged = self.dir.join("new-launchers");
        directory(&staged)?;
        // Check all paths before the first replacement. In particular, a
        // modified start script must not leave just the updater switched.
        for entry in &tx.bootstrap {
            let current = entry.current(&self.root)?;
            ensure!(
                current == entry.original || current.as_ref() == Some(&entry.replacement),
                "launcher modified during adoption"
            );
            let source = staged.join(&entry.name);
            regular(&source, true)?;
            ensure!(
                digest(&source)? == entry.replacement,
                "staged launcher changed"
            );
            if entry.name == LEGACY_SERVICE {
                let origin = self.root.join(ORIGIN);
                if exists(&origin)? {
                    regular(&origin, true)?;
                    ensure!(
                        Some(digest(&origin)?) == entry.original,
                        "invalid original program"
                    );
                } else {
                    ensure!(
                        entry.original.is_some() && current == entry.original,
                        "original program missing"
                    );
                }
            }
        }
        // v1 flat packages have no root inventory. Match the actual original
        // executable, not its version string. Never inventory a live user tree.
        if let Some(sha) = tx
            .bootstrap
            .iter()
            .find(|entry| entry.name == LEGACY_SERVICE)
            .and_then(|entry| entry.original.as_deref())
        {
            let catalog: serde_json::Value =
                serde_json::from_str(include_str!("../legacy-resources.json"))?;
            if let Some(index) = catalog["programs"][sha].as_u64() {
                let inventory = &catalog["sets"][index as usize];
                ensure!(inventory.is_object(), "invalid factory inventory");
                write(&self.dir.join("original-resources.json"), inventory)?;
            }
        }
        for entry in &tx.bootstrap {
            let target = self.root.join(&entry.name);
            let sha = entry.current(&self.root)?;
            if entry.name == LEGACY_SERVICE {
                let original = entry
                    .original
                    .as_deref()
                    .context("missing original program")?;
                let origin = self.root.join(ORIGIN);
                if !exists(&origin)? {
                    ensure!(sha.as_deref() == Some(original), "original program changed");
                    // Reserve a distinct rollback entry before installing the
                    // new dispatcher. Never overwrite an unrelated file.
                    let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
                    io::copy(&mut File::open(&target)?, &mut temp)?;
                    temp.as_file()
                        .set_permissions(target.metadata()?.permissions())?;
                    temp.as_file().sync_all()?;
                    ensure!(digest(temp.path())? == original, "original program changed");
                    temp.persist_noclobber(&origin)?;
                    sync_dir(&self.root)?;
                }
                ensure!(digest(&origin)? == original, "invalid original program");
            }
            if sha.as_ref() == Some(&entry.replacement) {
                continue;
            }
            ensure!(sha == entry.original, "launcher modified during adoption");
            install_file(
                &staged.join(&entry.name),
                &target,
                &entry.replacement,
                Some(entry),
            )?;
        }
        Ok(())
    }

    pub fn pending(&self) -> Result<bool> {
        ensure!(
            !exists(&self.dir.join("pending.json"))? && !exists(&self.dir.join("adoption.json"))?,
            "an interrupted legacy installer owns this transaction; recover it before using the new updater"
        );
        exists(&self.dir.join("switch.json"))
    }

    pub fn recover(&self) -> Result<bool> {
        if !self.pending()? {
            return Ok(false);
        }
        let tx: Adoption = read(&self.dir.join("switch.json"))?;
        tx.before.validate()?;
        tx.after.validate()?;
        let p = &tx.after.active;
        ensure!(
            tx.before.adopting() && p.kind == Kind::Version,
            "invalid adoption transaction"
        );
        let path = self.program(p)?;
        let tree = serde_json::to_vec(&archive::tree(&path)?)?;
        ensure!(
            tx.runtime_sha256 == format!("{:x}", Sha256::digest(tree)),
            "interrupted install payload changed"
        );
        self.validate(&path, self.service(p, &path)?, &p.build)?;
        self.finish_adoption(&tx)?;
        Ok(true)
    }

    pub fn rollback(&self) -> Result<()> {
        let selected = self.selection()?;
        let target = selected
            .previous
            .clone()
            .context("no previously selected program")?;
        let program = self.program(&target)?;
        let service = self.service(&target, &program)?;
        if target.kind == Kind::Origin
            && (target.build.version == "legacy"
                || target.build.version != "dev"
                    && crate::state::version(&target.build.version)? < [1, 8, 0])
        {
            // Early services predate the private HTTP validation protocol.
            let path = program.join(service);
            crate::migrate::check_legacy(LEGACY_SERVICE, &path, &digest(&path)?, &target.build)?;
        } else {
            self.validate(&program, service, &target.build)?;
        }
        let mut target = target;
        if self.uses_v1_host()? {
            if service == SERVICE {
                self.validate(&program, LEGACY_SERVICE, &target.build)?;
                check_legacy_updater(&program, &target.build)?;
            } else if target.kind == Kind::Origin
                || (program != self.root && !exists(&program.join(UPDATER))?)
            {
                target = self.legacy_slot(&selected.active, &target)?;
            }
        }
        self.select(&selected.next(target))
    }

    pub(crate) fn uses_v1_host(&self) -> Result<bool> {
        // A v1.16.2 launcher that originally adopted a flat root left its
        // original BUILD-INFO intact. The active selector is authoritative.
        Ok(!exists(&self.root.join(SERVICE))?
            && (exists(&self.dir.join("active.json"))?
                || (exists(&self.root.join("BUILD-INFO.json"))?
                    && Build::load(&self.root, true)?.version == "v1.16.2")))
    }

    pub fn install(&self, archive: &mut File, build: Build) -> Result<()> {
        let temp = tempfile::Builder::new()
            .prefix("staging-")
            .tempdir_in(&self.dir)?;
        archive::unpack(archive, temp.path())?;
        self.install_package(temp, build)
    }

    pub(crate) fn install_package(&self, temp: tempfile::TempDir, build: Build) -> Result<()> {
        let selected = self.selection()?;
        if selected.adopting() {
            ensure!(
                !exists(&self.root.join(ORIGIN))?,
                "ambiguous legacy program ownership"
            );
        }
        self.program(&selected.active)?;
        let root = temp.path();
        check_package(root, &build)?;
        let source = root.join(RUNTIME);
        let expected = archive::tree(&source)?;
        let dest = self.version_path(&build);
        let versions = dest.parent().unwrap();
        private_dir(versions)?;
        if exists(&dest)? {
            ensure!(
                archive::tree(&dest)? == expected,
                "installed program tree differs from verified download"
            );
        } else {
            fs::rename(&source, &dest)?;
            sync_dir(versions)?;
            sync_dir(root)?;
            sync_dir(&self.dir)?;
        }
        let new = Program {
            kind: Kind::Version,
            build,
        };
        // Only adoption needs the outer launchers after the runtime is staged.
        let package = selected.adopting().then_some(temp);
        let dir = self.program(&new)?;
        self.validate(&dir, SERVICE, &new.build)?;
        if self.uses_v1_host()? {
            self.validate(&dir, LEGACY_SERVICE, &new.build)?;
            check_legacy_updater(&dir, &new.build)?;
        }
        let Some(package) = package else {
            return self.select(&selected.next(new));
        };
        let tx = Adoption {
            after: selected.next(new),
            before: selected,
            runtime_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&expected)?)),
            bootstrap: self.stage_launchers(package.path())?,
        };
        write(&self.dir.join("switch.json"), &tx)?;
        self.finish_adoption(&tx)
    }
}
