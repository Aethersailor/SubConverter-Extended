use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::{
    model::Image,
    wire::{self, Format, Position},
};

const SLOTS: [&str; 2] = ["statistics-v2-a.bin", "statistics-v2-b.bin"];
const WAL: &str = "statistics-v2.wal";
const WAL_LIMIT: usize = 16 * 1024 * 1024;
const FILE_LIMIT: usize = wire::CHECKPOINT_ENVELOPE + wire::CHECKPOINT_LIMIT;

fn options() -> OpenOptions {
    #[cfg(not(unix))]
    return OpenOptions::new();
    #[cfg(unix)]
    {
        let mut options = OpenOptions::new();
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o660)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    }
}

fn read(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let mut file = match options().read(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("expected regular statistics file"));
    }
    if metadata.len() > limit as u64 {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut bytes = vec![0; metadata.len() as usize];
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

#[derive(Default)]
struct Journal {
    bytes: usize,
    records: usize,
}

pub(crate) struct Recovery {
    pub position: Position,
    pub image: Image,
    journal: Journal,
    bad_tail: bool,
}

impl Recovery {
    // Read-only. No frame mutates the image until its entire payload is valid.
    pub fn read(dir: &Path) -> io::Result<Self> {
        let mut best = None;
        let mut found = false;
        for slot in SLOTS {
            let bytes = match read(&dir.join(slot), FILE_LIMIT) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                    found = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            found = true;
            if let Some((pos, image, _)) = wire::decode(&bytes, Format::Checkpoint)
                && best.as_ref().is_none_or(|(prior, _)| pos > *prior)
            {
                best = Some((pos, image));
            }
        }
        let wal = read(&dir.join(WAL), WAL_LIMIT)?.unwrap_or_default();
        if best.is_none() && (found || !wal.is_empty()) {
            return Err(io::Error::other(
                "no valid statistics checkpoint, keeping existing files",
            ));
        }
        let (mut position, mut image) = best.unwrap_or_default();
        let mut journal = Journal::default();
        while let Some((next, patch, size)) = wire::decode(&wal[journal.bytes..], Format::Patch) {
            if next.generation != position.generation
                || next.sequence > position.sequence.saturating_add(1)
            {
                break;
            }
            if next.sequence > position.sequence {
                image.apply(patch);
                position = next;
            }
            journal.bytes += size;
            journal.records += 1;
        }
        let bad_tail = journal.bytes != wal.len();
        Ok(Self {
            position,
            image,
            journal,
            bad_tail,
        })
    }
}

pub struct Store {
    dir: PathBuf,
    _lock: File,
    position: Position,
    journal: Journal,
    last_checkpoint: Instant,
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<(Self, Image)> {
        fs::create_dir_all(dir)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::other("expected statistics directory"));
        }
        let mut permissions = options();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            permissions.share_mode(0);
        }
        let lock = permissions
            .create(true)
            .read(true)
            .write(true)
            .open(dir.join("statistics-v2.lock"))?;
        lock.try_lock()?;
        let recovered = Recovery::read(dir)?;
        let store = Self {
            dir: dir.to_owned(),
            _lock: lock,
            position: recovered.position,
            journal: recovered.journal,
            last_checkpoint: Instant::now(),
        };
        if recovered.bad_tail {
            store.truncate(store.journal.bytes)?;
        }
        Ok((store, recovered.image))
    }

    pub fn empty(&self) -> bool {
        self.position.generation == 0
    }

    pub fn compact_due(&self) -> bool {
        self.journal.bytes >= 4 * 1024 * 1024
            || self.journal.records >= 256
            || self.last_checkpoint.elapsed() >= Duration::from_secs(6 * 3600)
    }

    fn sync_dir(&self) -> io::Result<()> {
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    fn truncate(&self, length: usize) -> io::Result<()> {
        let file = options()
            .create(true)
            .write(true)
            .open(self.dir.join(WAL))?;
        file.set_len(length as u64)?;
        file.sync_all()?;
        self.sync_dir()
    }

    pub fn append(&mut self, patch: &Image) -> io::Result<()> {
        let next = Position {
            generation: self.position.generation,
            sequence: self
                .position
                .sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("statistics sequence exhausted"))?,
        };
        let bytes = wire::encode(next, patch, Format::Patch)?;
        let mut file = options()
            .create(true)
            .append(true)
            .open(self.dir.join(WAL))?;
        let size = file.metadata()?.len();
        if size != self.journal.bytes as u64 || self.journal.bytes + bytes.len() > WAL_LIMIT {
            return Err(io::Error::other("unexpected statistics WAL length"));
        }
        if let Err(err) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            file.set_len(size)?;
            file.sync_all()?;
            return Err(err);
        }
        self.position = next;
        self.journal.bytes += bytes.len();
        self.journal.records += 1;
        Ok(())
    }

    pub fn checkpoint(&mut self, image: &Image) -> io::Result<()> {
        let next = Position {
            generation: self
                .position
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("statistics generation exhausted"))?,
            sequence: self.position.sequence,
        };
        let target = self.dir.join(SLOTS[((next.generation - 1) % 2) as usize]);
        let bytes = wire::encode(next, image, Format::Checkpoint)?;
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        if read(tmp.path(), FILE_LIMIT)?.as_deref() != Some(bytes.as_slice()) {
            return Err(io::Error::other(
                "statistics checkpoint write verification failed",
            ));
        }
        drop(bytes);
        tmp.persist(&target)?;
        self.sync_dir()?;
        let valid = read(&target, FILE_LIMIT)?.and_then(|bytes| {
            wire::decode(&bytes, Format::Checkpoint).map(|(position, _, _)| position)
        });
        if valid != Some(next) {
            return Err(io::Error::other("statistics checkpoint failed to validate"));
        }
        self.position = next;
        self.truncate(0)?;
        self.journal = Journal::default();
        self.last_checkpoint = Instant::now();
        Ok(())
    }
}
