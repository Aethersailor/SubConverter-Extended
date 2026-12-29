use crate::{
    archive::{self, digest},
    state::{
        Build, ORIGIN, SERVICE, Store, UPDATER, directory, exists, private_dir, read, regular,
        sync_dir, write,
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

#[cfg(windows)]
const SCRIPTS: &[&str] = &["start.ps1", "start.bat", "update.ps1", "update.bat"];
#[cfg(unix)]
const SCRIPTS: &[&str] = &["start.sh", "update.sh"];

const RUNTIME: &str = "SCE-RUNTIME";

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

impl Selection {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == 1 && self.previous.as_ref() != Some(&self.active),
            "invalid program selection"
        );
        for p in std::iter::once(&self.active).chain(self.previous.iter()) {
            // The operator's original program may be a dev build. Versions
            // from the Release store must always carry a stable tag.
            p.build.validate(p.kind != Kind::Version)?;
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
    for name in [SERVICE, UPDATER] {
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

fn check_package(root: &Path, build: &Build) -> Result<()> {
    ensure!(
        Build::load(root, false)? == *build,
        "package identity differs from Release manifest"
    );
    for file in SCRIPTS.iter().copied().chain([SERVICE, UPDATER]) {
        regular(&root.join(file), true)?;
    }
    regular(&root.join("base/pref.example.toml"), false)?;
    validate_runtime(&root.join(RUNTIME), build)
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

fn installer_files() -> impl Iterator<Item = &'static str> {
    std::iter::once(UPDATER).chain(SCRIPTS.iter().copied())
}

fn install_file(source: &Path, target: &Path, sha: &str) -> Result<()> {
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
    tmp.persist(target)?;
    sync_dir(parent)
}

// Hashes of LF-normalized v1.16.1 and dev 9fed3a31 launcher templates.
// Unknown/custom scripts must remain in place until ownership is resolved.
fn check_launcher(name: &str, file: &Path) -> Result<()> {
    ensure!(regular(file, true)? <= 1 << 20, "unexpected launcher size");
    let data = fs::read_to_string(file)?.replace("\r\n", "\n");
    let known = match name {
        "start.sh" => "8e53b1243704b9f7d12d461e97192f432c6be1ef61d986db36f796b82c1e3adf",
        "update.sh" => "b8fc88a16f80a50e015fb57147978b252c365de89a7fdfdda93f5c7994cc4f5d",
        "start.ps1" => "2b82bbb684c6a05d0746d66bcec93b82ab673a2cf092387bec7d17531c292f5a",
        "start.bat" => "312b3607cc4592015b6477a28ea2a64c76a616f21ff5faac1f2d1a63fdd1d61f",
        "update.ps1" => "81e295261094482f173186914ecf05e28fb23f5dd530adb4e78e476a43070978",
        "update.bat" => "2099b87af3452452d56eb3d71a8fc38e7ca850f698f4611664b072b6a018e4c7",
        _ => bail!("unrecognized launcher"),
    };
    ensure!(
        format!("{:x}", Sha256::digest(data)) == known,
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
        let build = Build::load(&self.root, true)?;
        // Flat dev archives also include SCE-RUNTIME for the v1.16.2
        // installer. Their own start script still launches the root program.
        let launcher = self.root.join(SCRIPTS[0]);
        let bundled = exists(&self.root.join(RUNTIME))?;
        let selects_program = bundled
            && (build.version == "v1.16.2"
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
        p.build.validate(p.kind != Kind::Version)?;
        let path = match p.kind {
            Kind::Origin => {
                ensure!(
                    Build::load(&self.root, true)? == p.build,
                    "origin identity mismatch"
                );
                regular(&self.root.join(self.service(p)?), true)?;
                return Ok(self.root.clone());
            }
            Kind::Embedded => self.root.join(RUNTIME),
            Kind::Version => {
                directory(&self.dir.join("versions"))?;
                self.version_path(&p.build)
            }
        };
        validate_runtime(&path, &p.build)?;
        Ok(path)
    }

    fn service(&self, p: &Program) -> Result<&'static str> {
        Ok(
            if p.kind == Kind::Origin && exists(&self.root.join(ORIGIN))? {
                ORIGIN
            } else {
                SERVICE
            },
        )
    }

    fn stage_launchers(&self, package: &Path) -> Result<Vec<Entry>> {
        let backup = self.dir.join("original-launchers");
        let replacements = self.dir.join("new-launchers");
        private_dir(&backup)?;
        private_dir(&replacements)?;
        let mut files = Vec::new();
        for name in installer_files() {
            let path = self.root.join(name);
            let original = if exists(&path)? {
                regular(&path, true)?;
                if name != UPDATER {
                    check_launcher(name, &path)?;
                }
                let sha = digest(&path)?;
                let old = backup.join(name);
                if exists(&old)? {
                    ensure!(digest(&old)? == sha, "previous launcher backup differs");
                } else {
                    install_file(&path, &old, &sha)?;
                }
                Some(sha)
            } else {
                None
            };
            let source = package.join(name);
            if name.starts_with("start.") {
                let marker = if name == "start.bat" {
                    "start.ps1"
                } else {
                    "program-path"
                };
                ensure!(
                    regular(&source, true)? <= 1 << 20
                        && fs::read_to_string(&source)?.contains(marker),
                    "candidate cannot select a portable runtime"
                );
            }
            let replacement = digest(&source)?;
            install_file(&source, &replacements.join(name), &replacement)?;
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
        regular(&self.root.join(SERVICE), true)?;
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
        ensure!(
            installer_files().eq(tx.bootstrap.iter().map(|e| e.name.as_str())),
            "invalid launcher list"
        );
        let staged = self.dir.join("new-launchers");
        directory(&staged)?;
        for entry in &tx.bootstrap {
            let target = self.root.join(&entry.name);
            let sha = if exists(&target)? {
                Some(digest(&target)?)
            } else {
                None
            };
            if sha.as_ref() == Some(&entry.replacement) {
                continue;
            }
            ensure!(sha == entry.original, "launcher modified during adoption");
            install_file(&staged.join(&entry.name), &target, &entry.replacement)?;
        }
        if selected != tx.after {
            self.select(&tx.after)?;
        }
        fs::remove_file(self.dir.join("switch.json"))?;
        sync_dir(&self.dir)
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
        self.validate(&path, self.service(p)?, &p.build)?;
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
        self.validate(&program, self.service(&target)?, &target.build)?;
        self.select(&selected.next(target))
    }

    pub fn install(&self, archive: &mut File, build: Build) -> Result<()> {
        let selected = self.selection()?;
        if selected.adopting() {
            ensure!(
                !exists(&self.root.join(ORIGIN))?,
                "ambiguous legacy program ownership"
            );
        }
        self.program(&selected.active)?;
        let temp = tempfile::Builder::new()
            .prefix("staging-")
            .tempdir_in(&self.dir)?;
        let root = temp.path();
        archive::unpack(archive, root)?;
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
        self.validate(&self.program(&new)?, SERVICE, &new.build)?;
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
