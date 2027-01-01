//! The launcher and rpcd own update locking and service reload. Serialize editor
//! writes on the directory inode so an atomic rename doesn't release the lock.
use crate::{INVALID, Result};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;

#[cfg(target_os = "linux")]
use rustix::fs as unix;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

const CONFIG_DIRS: [&str; 2] = ["/etc/subconverter-extended", "/etc/subconverter"];
const UCI: &str = "/etc/config/subconverter-extended";

/// rpcd compares this change token to the launcher's md5sum of the raw file.
pub fn revision(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", md5::compute(bytes))
}

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(target_os = "linux")]
    options.custom_flags((unix::OFlags::NOFOLLOW | unix::OFlags::NONBLOCK).bits() as i32);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub struct Source<'a> {
    path: &'a Path,
    config_dir: &'static Path,
    directory: File,
    original: Option<(File, Metadata)>,
    pub text: String,
}

impl<'a> Source<'a> {
    pub fn open(path: &'a Path, writing: bool) -> Result<Self> {
        let ext = path
            .extension()
            .and_then(|v| v.to_str())
            .ok_or("unsupported_path")?;
        let name = path.file_name().ok_or("unsupported_path")?;
        let config_dir = CONFIG_DIRS
            .into_iter()
            .map(Path::new)
            .find(|dir| path.as_os_str() == dir.join(name).as_os_str())
            .ok_or("unsupported_path")?;
        if !cfg!(target_os = "linux")
            || !matches!(ext, "toml" | "ini" | "yaml" | "yml")
            || path.is_symlink()
            || config_dir.is_symlink()
        {
            return Err("unsupported_path");
        }
        let directory = File::open(config_dir).map_err(|_| "read_failed")?;
        if writing {
            directory.lock().map_err(|_| "write_failed")?;
        }
        let mut text = String::new();
        let original = match open_regular(path) {
            Ok(mut file) => {
                let metadata = file.metadata().map_err(|_| "read_failed")?;
                file.read_to_string(&mut text).map_err(|_| INVALID)?;
                Some((file, metadata))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let suffix = if ext == "yaml" { "yml" } else { ext };
                let example = format!("/opt/subconverter-extended/base/pref.example.{suffix}");
                open_regular(Path::new(&example))
                    .map_err(|_| "read_failed")?
                    .read_to_string(&mut text)
                    .map_err(|_| INVALID)?;
                None
            }
            Err(_) => return Err("read_failed"),
        };
        if text.is_empty() {
            return Err(INVALID);
        }
        Ok(Self {
            path,
            config_dir,
            directory,
            original,
            text,
        })
    }

    pub fn missing(&self) -> bool {
        self.original.is_none()
    }

    pub fn backup(&self) -> Result<()> {
        let mut uci = Vec::new();
        open_regular(Path::new(UCI))
            .and_then(|mut file| file.read_to_end(&mut uci))
            .map_err(|_| "backup_failed")?;
        self.backup_file("uci-v1.bak", &uci)?;
        if !self.missing() {
            self.backup_file("pre-luci.bak", self.text.as_bytes())?;
        }
        Ok(())
    }

    fn backup_file(&self, suffix: &str, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Err("backup_failed");
        }
        let mut path = self.path.with_added_extension(suffix);
        for attempt in 0..2 {
            match open_regular(&path) {
                Ok(mut existing) => {
                    let mut bytes = Vec::new();
                    existing
                        .read_to_end(&mut bytes)
                        .map_err(|_| "backup_failed")?;
                    if bytes == data {
                        return Ok(());
                    }
                    // An older package may have reintroduced overrides after rollback.
                    if attempt == 0 {
                        path = path.with_added_extension(revision(data));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return self.commit(&path, data, None).map_err(|_| "backup_failed");
                }
                Err(_) => return Err("backup_failed"),
            }
        }
        Err("backup_failed")
    }

    pub fn write(&self, text: &str, private: bool) -> Result<()> {
        self.commit(
            self.path,
            text.as_bytes(),
            self.original.as_ref().map(|original| (original, private)),
        )
    }

    fn commit(
        &self,
        path: &Path,
        data: &[u8],
        replace: Option<(&(File, Metadata), bool)>,
    ) -> Result<()> {
        // NamedTempFile uses 0600 on Unix. Install in the same directory only
        // after copying metadata and flushing the replacement to disk.
        let mut temp = NamedTempFile::new_in(self.config_dir).map_err(|_| "write_failed")?;
        temp.write_all(data).map_err(|_| "write_failed")?;
        #[cfg(target_os = "linux")]
        if let Some(((original, metadata), private)) = replace {
            if private
                && (metadata.uid() != rustix::process::geteuid().as_raw() || metadata.nlink() != 1)
            {
                return Err("private_file_required");
            }
            if metadata.nlink() != 1 || unix::access(path, unix::Access::WRITE_OK).is_err() {
                return Err("write_failed");
            }
            copy_metadata(original, metadata, temp.as_file(), private)
                .map_err(|_| "write_failed")?;
        }
        temp.as_file().sync_all().map_err(|_| "write_failed")?;
        if let Some(((_file, _metadata), _)) = replace {
            #[cfg(target_os = "linux")]
            if !fs::symlink_metadata(path).is_ok_and(|current| same_file(_metadata, &current)) {
                return Err("preferences_changed");
            }
            temp.persist(path).map_err(|_| "write_failed")?;
        } else {
            temp.persist_noclobber(path).map_err(|_| "write_failed")?;
        }
        self.directory.sync_all().map_err(|_| "write_failed")
    }
}

#[cfg(target_os = "linux")]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    b.is_file()
        && b.nlink() == 1
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

#[cfg(target_os = "linux")]
fn copy_metadata(
    source: &File,
    metadata: &Metadata,
    target: &File,
    private: bool,
) -> io::Result<()> {
    let temp = target.metadata()?;
    if metadata.uid() != temp.uid() || metadata.gid() != temp.gid() {
        unix::fchown(
            target,
            Some(unix::Uid::from_raw(metadata.uid())),
            Some(unix::Gid::from_raw(metadata.gid())),
        )?;
    }
    let size = match unix::flistxattr_query(source) {
        Err(rustix::io::Errno::OPNOTSUPP) => 0,
        result => result?,
    };
    if size > 0 {
        let mut names = vec![0; size];
        unix::flistxattr(source, &mut names[..])?;
        for name in names.split(|b| *b == 0).filter(|item| !item.is_empty()) {
            let mut data = vec![0; unix::fgetxattr_query(source, name)?];
            unix::fgetxattr(source, name, &mut data[..])?;
            let mut existing = vec![0; data.len()];
            if unix::fgetxattr(target, name, &mut existing[..]) != Ok(data.len())
                || existing != data
            {
                unix::fsetxattr(target, name, &data, unix::XattrFlags::empty())?;
            }
        }
    }
    // Set mode last so a copied POSIX ACL cannot re-expose credentials.
    let mode = if private && metadata.mode() & 0o077 != 0 {
        0o600
    } else {
        metadata.mode() & 0o7777
    };
    target.set_permissions(fs::Permissions::from_mode(mode))
}
