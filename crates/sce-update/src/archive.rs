use crate::state::{directory, sync_dir};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

const ROOT: &str = "SubConverter-Extended";
const MAX_BYTES: u64 = 512 << 20;
const MAX_FILES: usize = 8192;

struct Extract<'a> {
    root: &'a Path,
    left: u64,
}

impl Extract<'_> {
    fn entry(
        &mut self,
        name: &str,
        dir: bool,
        mode: u32,
        size: u64,
        reader: impl Read,
    ) -> Result<()> {
        let name = name.strip_prefix("./").unwrap_or(name);
        let name = name.strip_suffix('/').unwrap_or(name);
        if name == ROOT && dir {
            return Ok(());
        }
        let mut parts = name.split('/');
        ensure!(
            parts.next() == Some(ROOT) && name.len() > ROOT.len(),
            "entry outside portable archive root"
        );
        let mut path = self.root.to_owned();
        for part in parts {
            ensure!(
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && !part.contains(['\\', ':', '\0']),
                "unsafe archive entry"
            );
            #[cfg(windows)]
            {
                let stem = part
                    .split('.')
                    .next()
                    .unwrap()
                    .trim_end()
                    .to_ascii_uppercase();
                ensure!(
                    !part.ends_with([' ', '.'])
                        && !part.contains(['*', '?', '<', '>', '|', '"'])
                        && !matches!(
                            stem.as_str(),
                            "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
                        )
                        && !(stem.chars().count() == 4
                            && (stem.starts_with("COM") || stem.starts_with("LPT"))
                            && stem.ends_with([
                                '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³'
                            ])),
                    "unsafe Windows archive path"
                );
            }
            path.push(part);
        }
        ensure!(size <= self.left, "extracted-size limit exceeded");
        self.left -= size;
        if dir {
            ensure!(size == 0, "unexpected directory payload");
            fs::create_dir_all(path)?;
            return Ok(());
        }
        fs::create_dir_all(path.parent().unwrap())?;
        let mut output = File::create_new(&path)?;
        ensure!(
            io::copy(&mut reader.take(size + 1), &mut output)? == size,
            "invalid archive entry size"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if mode & 0o111 != 0 {
                output.set_permissions(fs::Permissions::from_mode(0o755))?;
            }
        }
        #[cfg(windows)]
        let _ = mode;
        output.sync_all()?;
        Ok(())
    }
}

pub fn unpack(archive: &mut File, root: &Path) -> Result<()> {
    let mut target = Extract {
        root,
        left: MAX_BYTES,
    };
    #[cfg(unix)]
    {
        let source = flate2::read::GzDecoder::new(archive).take(MAX_BYTES + 32 * 1024 * 1024);
        let mut tar = tar::Archive::new(source);
        for (index, entry) in tar.entries()?.enumerate() {
            ensure!(index < MAX_FILES, "too many archive entries");
            let entry = entry?;
            let kind = entry.header().entry_type();
            ensure!(
                kind.is_dir() || kind.is_file(),
                "archive contains a link or unsupported entry"
            );
            let name = String::from_utf8(entry.path_bytes().into_owned())?;
            target.entry(
                &name,
                kind.is_dir(),
                entry.header().mode()?,
                entry.size(),
                entry,
            )?;
        }
        let mut tail = tar.into_inner();
        io::copy(&mut tail, &mut io::sink())?;
        ensure!(tail.limit() > 0, "archive exceeds expansion limit");
    }
    #[cfg(windows)]
    {
        let mut zip = zip::ZipArchive::new(archive)?;
        ensure!(zip.len() <= MAX_FILES, "too many archive entries");
        for index in 0..zip.len() {
            let entry = zip.by_index(index)?;
            let mode = entry.unix_mode().unwrap_or_default();
            ensure!(
                !entry.is_symlink() && matches!(mode & 0o170000, 0 | 0o040000 | 0o100000),
                "unsupported Windows archive entry"
            );
            let name = entry.name()?.into_owned();
            target.entry(&name, entry.is_dir(), mode, entry.size(), entry)?;
        }
    }
    Ok(())
}

pub fn digest(path: &Path) -> Result<String> {
    let mut h = Sha256::new();
    io::copy(&mut File::open(path)?, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

// Only walk the factory runtime, never the installation's base/ or stats/.
pub fn tree(root: &Path) -> Result<BTreeMap<PathBuf, String>> {
    let mut stack = vec![root.to_owned()];
    let mut files = BTreeMap::new();
    while let Some(dir) = stack.pop() {
        directory(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else {
                ensure!(
                    entry.file_type()?.is_file() && crate::state::exists(&path)?,
                    "unsupported program entry"
                );
                files.insert(path.strip_prefix(root)?.to_owned(), digest(&path)?);
            }
        }
        sync_dir(&dir)?;
    }
    Ok(files)
}
