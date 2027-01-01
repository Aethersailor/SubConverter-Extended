//! Resolve shipped templates without overwriting an operator's working copy.
//! Manifests are immutable for a settings generation. Edits to individual
//! templates must still be detected without a preference reload.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, Metadata},
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

type Manifest = HashMap<String, String>;
const LIMIT: u64 = 1 << 20;

pub(super) struct Factory {
    base: PathBuf,
    changed: HashMap<String, Option<String>>,
    normalized: bool,
    checked: Mutex<HashMap<PathBuf, (Metadata, bool)>>,
}

fn manifest(path: PathBuf) -> Option<Manifest> {
    let file = File::open(path).ok()?;
    serde_json::from_reader(file.take(LIMIT)).ok()
}

fn unchanged(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (a.dev(), a.ino(), a.ctime(), a.ctime_nsec())
            != (b.dev(), b.ino(), b.ctime(), b.ctime_nsec())
        {
            return false;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if a.creation_time() != b.creation_time() {
            return false;
        }
    }
    a.len() == b.len()
        && a.modified()
            .is_ok_and(|time| b.modified().ok() == Some(time))
}

impl Factory {
    pub fn load(config: &Path) -> Option<Self> {
        if crate::environment("SCE_PORTABLE_RUNTIME").as_deref() != Some("1") {
            return None;
        }
        let root = std::env::current_dir().ok()?.canonicalize().ok()?;
        if config != root.join("base") {
            return None;
        }
        // Under the bundled ELF loader current_exe identifies the loader.
        let program = std::env::current_exe()
            .ok()?
            .ancestors()
            .skip(1)
            .take(4)
            .find(|dir| dir.join("PORTABLE-LAYOUT").is_file())?
            .canonicalize()
            .ok()?;
        if root == program || program == root.join("SCE-RUNTIME") {
            return None;
        }
        let current = manifest(program.join("BASE-RESOURCES.json"))?;
        let mut state = root.as_os_str().to_owned();
        state.push(".update");
        let original = manifest(root.join("BASE-RESOURCES.json"))
            .or_else(|| manifest(Path::new(&state).join("original-resources.json")));
        let normalized = original.is_none();
        let mut original = original.or_else(|| {
            // Previously migrated v1.16.1 roots do not have an inventory.
            let file = File::open(root.join("BUILD-INFO.json")).ok()?;
            let build: serde_json::Value = serde_json::from_reader(file.take(LIMIT)).ok()?;
            if build["version"] != "v1.16.1"
                || build["revision"] != "cc86ec5413c78220c5fc42ed395f056519cb66cf"
            {
                return None;
            }
            manifest(program.join("BASE-V1.16.1.json"))
        })?;
        let changed = current
            .into_iter()
            .filter_map(|(key, digest)| {
                let previous = original.remove(&key);
                (previous.as_ref() != Some(&digest)).then_some((key, previous))
            })
            .collect();
        Some(Self {
            base: program.join("base"),
            changed,
            normalized,
            checked: Mutex::default(),
        })
    }

    pub fn resolve(&self, root: &Path, target: &Path) -> Option<PathBuf> {
        let relative = target.strip_prefix(root).ok()?;
        if !(relative.starts_with("base") || relative.starts_with("snippets")) {
            return None;
        }
        let key = relative.to_str()?;
        #[cfg(windows)]
        let normalized = key.replace('\\', "/");
        #[cfg(windows)]
        let key = normalized.as_str();
        match self.changed.get(key)? {
            Some(expected) if self.matches(target, expected)? => (),
            None if target
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
            _ => return None,
        }
        let path = self.base.join(relative).canonicalize().ok()?;
        (path.starts_with(&self.base) && path.is_file()).then_some(path)
    }

    fn matches(&self, target: &Path, expected: &str) -> Option<bool> {
        let meta = target.symlink_metadata().ok()?;
        if !meta.is_file() || meta.len() > LIMIT {
            return None;
        }
        if let Some((old, matched)) = self.checked.lock().ok()?.get(target)
            && unchanged(old, &meta)
        {
            return Some(*matched);
        }
        let mut data = Vec::new();
        File::open(target)
            .ok()?
            .take(LIMIT + 1)
            .read_to_end(&mut data)
            .ok()?;
        if !unchanged(&meta, &target.symlink_metadata().ok()?) {
            return None;
        }
        if self.normalized {
            data = String::from_utf8(data)
                .ok()?
                .replace("\r\n", "\n")
                .into_bytes();
        }
        let matched = format!("{:x}", Sha256::digest(data)) == expected;
        self.checked
            .lock()
            .ok()?
            .insert(target.to_owned(), (meta, matched));
        Some(matched)
    }
}
