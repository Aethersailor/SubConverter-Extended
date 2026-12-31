//! Atomic writes for generator artifacts and existing Gist preferences.
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
fn copy_attributes(path: &Path, file: &fs::File) -> io::Result<()> {
    use rustix::fs as unix;
    let size = match unix::llistxattr_query(path) {
        Err(rustix::io::Errno::OPNOTSUPP) | Ok(0) => return Ok(()),
        result => result?,
    };
    let mut names = vec![0; size];
    if unix::llistxattr(path, &mut names[..])? != size {
        return Err(io::Error::other("output attributes changed"));
    }
    for name in names.split(|b| *b == 0).filter(|name| !name.is_empty()) {
        let mut value = vec![0; unix::lgetxattr_query(path, name)?];
        if unix::lgetxattr(path, name, &mut value[..])? != value.len() {
            return Err(io::Error::other("output attribute changed"));
        }
        let mut current = vec![0; value.len()];
        if unix::fgetxattr(file, name, &mut current[..]) != Ok(value.len()) || current != value {
            unix::fsetxattr(file, name, &value, unix::XattrFlags::empty())?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn preserve_metadata(path: &Path, original: &fs::Metadata, file: &fs::File) -> io::Result<()> {
    use rustix::fs as unix;
    let tmp = file.metadata()?;
    if tmp.uid() != original.uid() || tmp.gid() != original.gid() {
        unix::fchown(
            file,
            Some(unix::Uid::from_raw(original.uid())),
            Some(unix::Gid::from_raw(original.gid())),
        )?;
    }
    #[cfg(target_os = "linux")]
    copy_attributes(path, file)?;
    file.set_permissions(fs::Permissions::from_mode(original.mode() & 0o7777))
}

pub(super) struct Destination {
    path: PathBuf,
    #[cfg(unix)]
    original: Option<fs::Metadata>,
    #[cfg(windows)]
    identity: Option<sce_platform::FileIdentity>,
}

impl Destination {
    pub(super) fn capture(path: &Path) -> Result<Self> {
        // Follow an operator-selected output symlink, including a new target.
        let resolved;
        let path = if path.is_symlink() {
            let target = path
                .parent()
                .ok_or("invalid output location")?
                .join(path.read_link()?);
            resolved = match target.canonicalize() {
                Ok(path) => path,
                Err(e) if e.kind() == io::ErrorKind::NotFound => target,
                Err(e) => return Err(e.into()),
            };
            &resolved
        } else {
            path
        };
        let original = match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => Some(meta),
            Ok(_) => return Err("invalid output file".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        #[cfg(windows)]
        let identity = original
            .as_ref()
            .map(|_| sce_platform::FileIdentity::read(path))
            .transpose()?;
        Ok(Self {
            path: path.to_owned(),
            #[cfg(unix)]
            original,
            #[cfg(windows)]
            identity,
        })
    }

    pub(super) fn write(self, content: &[u8], bom: bool) -> Result<()> {
        let path = self.path.as_path();
        let dir = path.parent().ok_or("invalid output location")?;
        #[cfg(unix)]
        let original = self.original;
        #[cfg(unix)]
        let mut file = if let Some(meta) = &original {
            if meta.nlink() != 1 {
                return Err("output has multiple links".into());
            }
            rustix::fs::access(path, rustix::fs::Access::WRITE_OK)?;
            tempfile::NamedTempFile::new_in(dir)?
        } else {
            // The OS applies the caller's umask at creation.
            tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o644))
                .tempfile_in(dir)?
        };
        #[cfg(windows)]
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        if bom {
            file.write_all(b"\xef\xbb\xbf")?;
        }
        file.write_all(content)?;
        #[cfg(unix)]
        if let Some(meta) = &original {
            preserve_metadata(path, meta, file.as_file())?;
        }
        file.as_file().sync_all()?;
        #[cfg(unix)]
        if let Some(meta) = original {
            let current = path.symlink_metadata()?;
            if !current.is_file()
                || current.nlink() != 1
                || current.dev() != meta.dev()
                || current.ino() != meta.ino()
                || current.len() != meta.len()
                || current.modified()? != meta.modified()?
                || current.ctime() != meta.ctime()
                || current.ctime_nsec() != meta.ctime_nsec()
            {
                return Err("output changed".into());
            }
            file.persist(path)?;
        } else {
            file.persist_noclobber(path)?;
        }
        #[cfg(windows)]
        if let Some(identity) = self.identity {
            identity.replace(path, &file.into_temp_path())?;
        } else {
            file.persist_noclobber(path)?;
        }
        #[cfg(unix)]
        if fs::File::open(dir).and_then(|d| d.sync_all()).is_err() {
            crate::log("ARTIFACT_WRITE_VISIBLE durability=unconfirmed");
        }
        Ok(())
    }
}
