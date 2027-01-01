//! One-time adoption from a separately extracted copy of the normal release.
//! Early packages have no updater, validation protocol, or process state.
use crate::{
    archive::{self, digest},
    programs::{RUNTIME, installer_files},
    state::{
        ARCH, Build, LEGACY_SERVICE, LEGACY_UPDATER, ORIGIN, SERVICE, Store, UPDATER, directory,
        exists, regular, version,
    },
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    fs::{self, File},
    io,
    path::Path,
    sync::OnceLock,
};

// Generated from the actual release archives by scripts/ci/legacy_portable.py.
#[derive(Deserialize)]
struct Catalog {
    programs: HashMap<String, HashMap<String, String>>,
    launchers: HashMap<String, Vec<String>>,
}

fn catalog() -> &'static Catalog {
    static TABLE: OnceLock<Catalog> = OnceLock::new();
    TABLE.get_or_init(|| {
        serde_json::from_str(include_str!("../legacy-programs.json"))
            .expect("invalid embedded portable catalog")
    })
}

fn release_tag(sha: &str) -> Result<&'static str> {
    let platform = format!("{}-{ARCH}", env::consts::OS);
    catalog()
        .programs
        .get(&platform)
        .and_then(|programs| programs.get(sha))
        .map(String::as_str)
        .context(
            "unrecognized legacy program for this platform; preserving the original installation",
        )
}

pub(crate) fn display_version(build: &Build) -> Result<&str> {
    if build.version == "legacy" {
        release_tag(&build.revision)
    } else {
        Ok(&build.version)
    }
}

pub(crate) fn origin_build(root: &Path) -> Result<Build> {
    let recorded = if exists(&root.join("BUILD-INFO.json"))? {
        let build = Build::load(root, true)?;
        if build.version == "dev" || version(&build.version)? >= [1, 8, 0] {
            return Ok(build);
        }
        Some(build)
    } else {
        None
    };
    let original = root.join(ORIGIN);
    let binary = if exists(&original)? {
        original
    } else {
        root.join(LEGACY_SERVICE)
    };
    regular(&binary, true)?;
    let sha = digest(&binary)?;
    let tag = release_tag(&sha)?;
    if let Some(build) = recorded {
        ensure!(
            build.version == tag,
            "legacy program and BUILD-INFO.json disagree"
        );
        return Ok(build);
    }
    // The digest identifies the original executable across the rename. Never
    // manufacture a Git revision, build date or BUILD-INFO.json for old roots.
    Ok(Build {
        version: "legacy".into(),
        revision: sha,
        build_date: String::new(),
    })
}

pub(crate) fn check_legacy(name: &str, path: &Path, sha: &str, old: &Build) -> Result<()> {
    if name == LEGACY_SERVICE {
        ensure!(
            release_tag(sha)? == display_version(old)?,
            "legacy program changed before adoption"
        );
        ensure!(!running(path)?, "stop the legacy service before migrating");
        return Ok(());
    }
    // These releases shipped only start scripts. An updater or update script
    // already at this location belongs to the operator.
    let known = catalog()
        .launchers
        .get(name)
        .with_context(|| format!("preserving unrecognized entry {name}"))?;
    ensure!(regular(path, true)? <= 1 << 20, "unexpected launcher size");
    if known.iter().any(|digest| digest == sha) {
        return Ok(());
    }
    let data = fs::read_to_string(path)?;
    ensure!(
        format!("{:x}", Sha256::digest(&data)) == sha
            && known.contains(&format!("{:x}", Sha256::digest(data.replace("\r\n", "\n")))),
        "preserving customized launcher {name}"
    );
    Ok(())
}

#[cfg(windows)]
pub(crate) fn running(binary: &Path) -> Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    // Windows denies write access to a mapped executable image. Request a
    // handle without creating, truncating or modifying the file.
    match fs::OpenOptions::new().write(true).open(binary) {
        Ok(_) => Ok(false),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => Ok(true),
        Err(e) => {
            Err(e).context("stop the legacy service and check access to the original program")
        }
    }
}

#[cfg(unix)]
pub(crate) fn running(binary: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = binary.metadata()?;
    let device = format!(
        "{:02x}:{:02x}",
        libc::major(meta.dev()),
        libc::minor(meta.dev())
    );
    let inode = meta.ino().to_string();
    for process in fs::read_dir("/proc")?.flatten() {
        if !process
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let dir = process.path();
        let Ok(exe) = fs::read_link(dir.join("exe")) else {
            continue;
        };
        if exe == binary {
            return Ok(true);
        }
        // start.sh execs the bundled glibc loader. Its /proc/PID/exe is
        // the loader, so look for this installation's mapped image.
        if !exe
            .file_name()
            .is_some_and(|n| n.as_encoded_bytes().starts_with(b"ld-linux"))
        {
            continue;
        }
        let Ok(maps) = fs::read(dir.join("maps")) else {
            continue;
        };
        let mapped = String::from_utf8_lossy(&maps).lines().any(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields.nth(3) == Some(device.as_str()) && fields.next() == Some(inode.as_str())
        });
        if mapped {
            return Ok(true);
        }
    }
    Ok(false)
}

fn copy_file(source: &Path, target: &Path, expected: &str) -> Result<()> {
    regular(source, false)?;
    fs::create_dir_all(target.parent().unwrap())?;
    let mut file = File::create_new(target)?;
    io::copy(&mut File::open(source)?, &mut file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if source.metadata()?.permissions().mode() & 0o111 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
    }
    file.sync_all()?;
    ensure!(
        digest(target)? == expected,
        "installation package changed during migration"
    );
    Ok(())
}

fn stage(package: &Path, store: &Store) -> Result<tempfile::TempDir> {
    let temp = tempfile::Builder::new()
        .prefix("migration-")
        .tempdir_in(&store.dir)?;
    // Never move the supplied package or enumerate either installation's
    // working data. Only the factory runtime and required entries are inputs.
    directory(&package.join("base"))?;
    for name in installer_files().chain(["BUILD-INFO.json", "base/pref.example.toml"]) {
        let source = package.join(name);
        regular(&source, false)?;
        copy_file(&source, &temp.path().join(name), &digest(&source)?)?;
    }
    let source = package.join(RUNTIME);
    let destination = temp.path().join(RUNTIME);
    for (path, sha) in archive::tree(&source)? {
        copy_file(&source.join(&path), &destination.join(path), &sha)?;
    }
    // The online path checks the downloaded archive's digest. For local
    // migration, bind the staged copies to the updater the operator ran.
    let root = temp.path();
    let updater = digest(&env::current_exe()?)?;
    ensure!(
        digest(&destination.join(UPDATER))? == updater && digest(&root.join(UPDATER))? == updater,
        "mismatched portable updaters"
    );
    let entry = digest(&root.join(SERVICE))?;
    let update_entry = if cfg!(windows) {
        &entry
    } else {
        &digest(&root.join("update.sh"))?
    };
    ensure!(
        digest(&root.join(LEGACY_SERVICE))? == entry
            && digest(&root.join(LEGACY_UPDATER))? == *update_entry
            && digest(&destination.join(LEGACY_UPDATER))? == *update_entry,
        "mismatched portable launchers"
    );
    Ok(temp)
}

pub(crate) fn run(from: &Path) -> Result<u8> {
    ensure!(
        ARCH != "unsupported" && (!cfg!(windows) || ARCH == "amd64"),
        "unsupported portable target"
    );
    let exe = env::current_exe()?;
    let package = exe
        .parent()
        .context("missing package directory")?
        .canonicalize()?;
    let build = Build::load(&package, false)?;
    ensure!(
        option_env!("SCE_VERSION").is_none_or(|v| v == build.version)
            && option_env!("SCE_BUILD_ID").is_none_or(|id| id == &build.revision[..7])
            && Build::load(&package.join(RUNTIME), false)? == build,
        "portable updater and package identity mismatch"
    );
    let store = Store::open(Some(from))?;
    ensure!(
        !package.starts_with(&store.root) && !store.root.starts_with(&package),
        "extract the new package separately from the original installation"
    );
    let completed = store.complete_legacy()?;
    let _lock = store.lock()?;
    ensure!(
        !store.running()?,
        "stop the portable service before migrating"
    );
    if store.recover()? || completed {
        return Ok(store.changed(
            "recovered",
            "Recovered the interrupted portable installation.",
            display_version(&store.selection()?.active.build)?,
            None,
        ));
    }
    let selected = store.selection()?;
    let current = &selected.active.build;
    if current == &build {
        store.program(&selected.active)?;
        store.status(false)?.print()?;
        return Ok(0);
    }
    ensure!(
        current.version == "dev" || version(display_version(current)?)? < version(&build.version)?,
        "the supplied portable package must be newer than the installed version"
    );
    let temp = stage(&package, &store)?;
    let latest = build.version.clone();
    store.install_package(temp, build)?;
    Ok(store.changed(
        "installed",
        &format!("Migrated to stable Release {latest} from the local package."),
        &latest,
        None,
    ))
}
