use super::{FetchContext, Fetched, Kind, Request, Result, Settings, transfer};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
use tempfile::NamedTempFile;

type Key = [u8; 32];

fn identity(req: &Request, settings: &Settings, kind: Kind, context: FetchContext) -> Key {
    let mut hash = Sha256::new();
    hash.update([
        kind as u8,
        context as u8,
        req.proxy.mode as u8,
        req.insecure as u8,
    ]);
    hash.update((req.max as u64).to_le_bytes());
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    field(settings.root.as_os_str().as_encoded_bytes());
    for text in [
        settings.security_profile.as_str(),
        req.original.as_str(),
        req.url.as_str(),
        &req.proxy.endpoint,
        &req.proxy.bypass,
        &req.agent,
        crate::VERSION,
    ] {
        field(text.as_bytes());
    }
    for (name, value) in &req.headers {
        field(name.as_bytes());
        field(value.as_bytes());
    }
    hash.finalize().into()
}

fn directory(path: &Path, create: bool) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    for p in [parent, path] {
        if create
            && let Err(err) = fs::create_dir(p)
            && err.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(err);
        }
        if !fs::symlink_metadata(p)?.is_dir() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

// Body and metadata are one atomic record. The checksum covers the cache key
// and lengths as well as the payload. Invalid or incomplete files are misses.
fn checksum(key: &Key, result: &Fetched) -> Key {
    let mut hash = Sha256::new();
    hash.update(key);
    hash.update((result.userinfo.len() as u64).to_le_bytes());
    hash.update(result.userinfo.as_bytes());
    hash.update(&result.bytes);
    hash.finalize().into()
}

// One writer per process. Periodic inventory corrects the estimate for
// replacements, failed commits or entries removed by another instance.
struct Inventory {
    root: std::path::PathBuf,
    next: Instant,
    remaining: u64,
}
static INVENTORY: Mutex<Option<Inventory>> = Mutex::new(None);
fn inventory(path: &Path, dir: &Path, request: &Request, bytes: u64) -> io::Result<Inventory> {
    let limit = (fs2::total_space(dir)? / 8).min(256 << 20);
    if bytes > limit {
        return Err(io::ErrorKind::StorageFull.into());
    }
    let mut items = Vec::new();
    let mut total = 0_u64;
    let mut replaced = 0;
    for file in fs::read_dir(dir)? {
        let file = file?;
        let name = file.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.len() != 64
            || !name.bytes().all(|v| v.is_ascii_hexdigit())
            || !file.file_type()?.is_file()
        {
            continue;
        }
        let meta = file.metadata()?;
        let changed = meta.modified()?;
        if file.path() == path {
            replaced = meta.len();
            continue;
        }
        if meta.len() > limit
            || (!request.stale && changed.elapsed().is_ok_and(|age| age > request.max_age))
        {
            fs::remove_file(file.path())?;
            continue;
        }
        total = total.saturating_add(meta.len());
        items.push((changed, meta.len(), file.path()));
    }
    if total > limit - bytes {
        items.sort_unstable_by_key(|v| v.0);
        let target = (limit - limit / 4).saturating_sub(bytes);
        for (_, size, candidate) in items {
            if total <= target {
                break;
            }
            fs::remove_file(candidate)?;
            total = total.saturating_sub(size);
        }
    }
    Ok(Inventory {
        root: dir.to_owned(),
        next: Instant::now() + Duration::from_secs(300),
        remaining: limit
            .saturating_sub(total)
            .saturating_sub(replaced.max(bytes)),
    })
}
fn store(path: &Path, key: &Key, value: &Fetched, request: &Request) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut state = INVENTORY.lock().unwrap_or_else(|e| e.into_inner());
    directory(dir, true)?;
    let size = 40 + value.userinfo.len() as u64 + value.bytes.len() as u64;
    match state.as_mut() {
        Some(info) if info.root == dir && Instant::now() < info.next && size <= info.remaining => {
            info.remaining -= size
        }
        _ => *state = Some(inventory(path, dir, request, size)?),
    }
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&checksum(key, value))?;
    tmp.write_all(&(value.userinfo.len() as u64).to_le_bytes())?;
    tmp.write_all(value.userinfo.as_bytes())?;
    tmp.write_all(&value.bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

// The parsed default may outlive a disk entry removed or replaced by
// another process. Check the original record before skipping the read.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ConfigStamp {
    path: PathBuf,
    modified: SystemTime,
    len: u64,
    ttl: Duration,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

#[cfg(unix)]
fn file_identity(info: &fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    // A sync tool may overwrite a cache entry in place and restore mtime.
    (info.dev(), info.ino(), info.ctime(), info.ctime_nsec())
}

impl ConfigStamp {
    pub fn within_ttl(&self) -> bool {
        self.modified.elapsed().is_ok_and(|age| age < self.ttl)
    }

    pub fn fresh(&self) -> bool {
        if !self.within_ttl() {
            return false;
        }
        let Ok(info) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        #[cfg(unix)]
        if file_identity(&info) != self.identity {
            return false;
        }
        info.is_file() && info.len() == self.len && info.modified().ok() == Some(self.modified)
    }
}

fn load(
    path: &Path,
    key: &Key,
    max: usize,
    ttl: Option<Duration>,
    reserve: impl FnOnce(usize) -> Result<()>,
) -> Option<(Fetched, fs::Metadata)> {
    directory(path.parent()?, false).ok()?;
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let info = file.metadata().ok()?;
    if let Some(ttl) = ttl
        && info.modified().ok()?.elapsed().ok()? > ttl
    {
        return None;
    }
    let mut expected = [0; 32];
    file.read_exact(&mut expected).ok()?;
    let mut length = [0; 8];
    file.read_exact(&mut length).ok()?;
    let header_size = usize::try_from(u64::from_le_bytes(length)).ok()?;
    let body_size = usize::try_from(info.len())
        .ok()?
        .checked_sub(40)?
        .checked_sub(header_size)?;
    if header_size > 102400 || body_size == 0 || body_size > max {
        return None;
    }
    reserve(body_size.saturating_add(header_size)).ok()?;
    let mut header = vec![0; header_size];
    file.read_exact(&mut header).ok()?;
    let mut result = Fetched {
        userinfo: String::from_utf8(header).ok()?,
        bytes: Vec::new(),
        config_stamp: None,
    };
    result.bytes.try_reserve_exact(body_size).ok()?;
    result.bytes.resize(body_size, 0);
    file.read_exact(&mut result.bytes).ok()?;
    (expected == checksum(key, &result)).then_some((result, info))
}

// A trusted config cache hit needs no resolver, transfer worker or shared
// flight. Public reads must still validate DNS and routing before any hit.
pub(super) fn trusted_config(req: &Request, s: &Settings) -> Option<Fetched> {
    if req.ttl.is_zero() {
        return None;
    }
    let id = identity(req, s, Kind::Config, FetchContext::TrustedConfig);
    let path = req
        .cache_dir
        .join(format!("{:x}", sha2::digest::Output::<Sha256>::from(id)));
    let mut lease = None;
    let (mut value, info) = load(&path, &id, req.max, Some(req.ttl), |n| {
        lease = sce_runtime::working(n).map_err(|_| "fetch memory exhausted")?;
        Ok(())
    })?;
    value.config_stamp = Some(Box::new(ConfigStamp {
        path,
        modified: info.modified().ok()?,
        len: info.len(),
        ttl: req.ttl,
        #[cfg(unix)]
        identity: file_identity(&info),
    }));
    sce_runtime::keep(lease);
    Some(value)
}

// Disk entries survive reloads. In-flight work has its own generation,
// expiry and failure policy, and must never outlive all its consumers.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct WorkKey {
    id: Key,
    generation: u64,
    ttl: Duration,
    stale: bool,
}

#[derive(Default)]
struct Registry {
    active: usize,
    bypassed: u64,
    reused: u64,
    work: HashMap<WorkKey, Arc<Flight>>,
    current: HashMap<Key, Instant>,
    previous: HashMap<Key, Instant>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Default::default);

fn capacity(s: &Settings) -> usize {
    s.max_pending_connections.clamp(1024, 16384)
}

pub(crate) fn admission_snapshot(s: &Settings) -> serde_json::Value {
    let enabled =
        s.cache_subscription > 0 && matches!(s.resource_control.as_str(), "adaptive" | "force_max");
    let state = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    serde_json::json!({
        "enabled": enabled, "capacity": if enabled { capacity(s) } else { 0 },
        "entries": state.current.len() + state.previous.len(),
        "first_seen_bypassed_total": state.bypassed, "reuse_admitted_total": state.reused
    })
}

impl Registry {
    fn admit(&mut self, id: Key, ttl: Duration, capacity: usize) -> bool {
        let now = Instant::now();
        let expiry = now + ttl.clamp(Duration::from_secs(60), Duration::from_secs(3600));
        for map in [&mut self.current, &mut self.previous] {
            if let Some(until) = map.get_mut(&id) {
                if *until > now {
                    *until = expiry;
                    self.reused += 1;
                    return true;
                }
                map.remove(&id);
            }
        }
        if self.current.len() >= capacity / 2 {
            std::mem::swap(&mut self.current, &mut self.previous);
            self.current.clear();
        }
        self.current.insert(id, expiry);
        self.bypassed += 1;
        false
    }
}

pub(super) struct Flight {
    charge: Mutex<Option<sce_runtime::Fetch>>,
    deadline: Instant,
    consumers: AtomicUsize,
    persist: AtomicBool,
    result: Mutex<Option<Result<Fetched>>>,
    changed: Condvar,
    ready: tokio::sync::Notify,
}

impl Flight {
    pub fn reserve(&self, bytes: usize) -> Result<()> {
        self.charge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .ok_or("finished transfer")?
            .resize(bytes)
    }
    pub fn active(&self) -> bool {
        self.consumers.load(Ordering::Acquire) != 0
            && Instant::now() < self.deadline
            && !sce_runtime::cancelled()
    }

    pub fn remaining(&self) -> Result<Duration> {
        if !self.active() {
            return Err("cancelled");
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or("deadline")
    }

    pub fn pause(&self, delay: Duration) -> Result<()> {
        let guard = self.result.lock().unwrap_or_else(|e| e.into_inner());
        drop(
            self.changed
                .wait_timeout_while(guard, delay, |_| self.active())
                .unwrap_or_else(|e| e.into_inner()),
        );
        self.remaining().map(|_| ())
    }

    fn release_consumer(&self) -> bool {
        let last = self.consumers.fetch_sub(1, Ordering::AcqRel) == 1;
        if last {
            self.changed.notify_all();
        }
        last
    }

    fn wait_result(&self, deadline: Instant) -> Result<Fetched> {
        // Drop the result lock before returning to the compute queue.
        let mut loan = sce_runtime::download_wait(false);
        let mut result = self.result.lock().unwrap_or_else(|e| e.into_inner());
        while result.is_none() && !sce_runtime::cancelled() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let interval = Duration::from_millis(if loan.is_none() { 4 } else { 20 });
            let (next, timeout) = self
                .changed
                .wait_timeout(result, remaining.min(interval))
                .unwrap_or_else(|e| e.into_inner());
            result = next;
            if timeout.timed_out() && loan.is_none() {
                loan = sce_runtime::download_wait(true);
            }
        }
        let last = self.release_consumer();
        if Instant::now() >= deadline || sce_runtime::cancelled() {
            return Err("deadline");
        }
        if let Some(Ok(data)) = result.as_ref() {
            let bytes = data
                .bytes
                .capacity()
                .saturating_add(data.userinfo.capacity());
            if last {
                let mut charge = self
                    .charge
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .ok_or("missing charge")?;
                charge.resize(bytes)?;
                sce_runtime::keep(charge.finish());
            } else {
                sce_runtime::keep(
                    sce_runtime::working(bytes).map_err(|_| "fetch memory exhausted")?,
                );
            }
        }
        if last { result.take() } else { result.clone() }.unwrap_or(Err("deadline"))
    }

    fn run(&self, req: Request, path: &Path, key: &Key) -> Result<Fetched> {
        self.remaining()?;
        if req.original != req.url {
            transfer::inspect(&req, &req.original)?;
        }
        let ips = transfer::inspect(&req, &req.url)?;
        self.remaining()?;
        let cached = !req.ttl.is_zero();
        if cached
            && self.persist.load(Ordering::Acquire)
            && let Some((value, _)) = load(path, key, req.max, Some(req.ttl), |n| self.reserve(n))
        {
            return Ok(value);
        }
        self.complete(&req, path, key, &ips, None, true)
    }

    fn complete(
        &self,
        req: &Request,
        path: &Path,
        key: &Key,
        ips: &[std::net::IpAddr],
        first: Option<transfer::First>,
        allow_disk: bool,
    ) -> Result<Fetched> {
        let cached = !req.ttl.is_zero();
        let result = transfer::fetch(req, self, ips, first);
        self.remaining()?;
        match &result {
            Ok(value) if allow_disk && cached && self.persist.load(Ordering::Acquire) => {
                // A filesystem failure must not discard a successful download.
                let _ = store(path, key, value, req);
            }
            Err(err) if allow_disk && cached && req.stale && err.allows_stale() => {
                if let Some((stale, _)) = load(path, key, req.max, None, |n| self.reserve(n)) {
                    return Ok(stale);
                }
            }
            _ => (),
        }
        result.map_err(transfer::Failure::message)
    }
}

type Download = Box<dyn FnOnce() + Send>;

thread_local! {
    static DOWNLOADER: Cell<Option<SyncSender<Download>>> = const { Cell::new(None) };
}

// Each blocking owner can reuse one idle thread, never its curl handle or
// request data. A zero-capacity handoff cannot queue behind a stalled DNS
// lookup. Outstanding work still owns its independent outbound permit.
fn dispatch(job: Download) -> io::Result<()> {
    let job = if let Some(tx) = DOWNLOADER.take() {
        match tx.try_send(job) {
            Ok(()) => {
                DOWNLOADER.set(Some(tx));
                return Ok(());
            }
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => job,
        }
    } else {
        job
    };
    let (tx, rx) = sync_channel::<Download>(0);
    thread::Builder::new()
        .name("sce-fetch".into())
        .spawn(move || {
            job();
            while let Ok(next) = rx.recv_timeout(Duration::from_secs(1)) {
                next();
            }
        })?;
    DOWNLOADER.set(Some(tx));
    Ok(())
}

// A queued ruleset owns one consumer until its turn in the ordered output.
// Early errors and rule limits drop outstanding consumers without waiting.
pub(crate) struct Pending {
    flight: Option<Arc<Flight>>,
    deadline: Instant,
    timer: Option<crate::telemetry::Timer>,
}

impl Pending {
    pub fn resume(&mut self, deadline: Instant) {
        // Only the consumer deadline can move. The transfer's own deadline
        // and the deadlines of other subscribers remain unchanged.
        self.deadline = deadline;
    }

    /// A subscriber can park its future instead of a conversion thread.
    /// The normal consumer path still accounts for the received allocation.
    pub async fn ready(&mut self) {
        let flight = self.flight.as_ref().expect("pending transfer");
        let notified = flight.ready.notified();
        if flight
            .result
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            notified.await;
        }
        // Waiting for the next compute slot is accounted as queue time.
        self.timer = None;
    }

    pub fn wait(mut self) -> Result<Fetched> {
        let flight = self.flight.take().expect("pending transfer");
        let result = flight.wait_result(self.deadline);
        if matches!(result, Err("fetch failed")) {
            crate::telemetry::upstream_error();
        }
        result
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(flight) = &self.flight {
            flight.release_consumer();
        }
    }
}

pub(super) fn fetch(
    req: Request,
    s: &Settings,
    kind: Kind,
    context: FetchContext,
    deadline: Instant,
    controller: Option<&sce_runtime::Controller>,
) -> Result<Pending> {
    let timer = crate::telemetry::FETCH.start();
    let pending = |flight| Pending {
        flight: Some(flight),
        deadline,
        timer,
    };
    let id = identity(&req, s, kind, context);
    let path = req
        .cache_dir
        .join(format!("{:x}", sha2::digest::Output::<Sha256>::from(id)));
    let key = WorkKey {
        id,
        generation: s.generation,
        ttl: req.ttl,
        stale: req.stale,
    };
    let cached = !req.ttl.is_zero();
    // Only caller-supplied subscriptions require a second hit. Configured
    // inserts and direct generator downloads must survive a process restart.
    let gated = cached
        && kind == Kind::Subscription
        && context == FetchContext::PublicRequest
        && req.adaptive
        && !path.is_file();
    let mut registry = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let persist = !gated || registry.admit(id, req.ttl, capacity(s));
    if cached
        && let Some(flight) = registry.work.get(&key).cloned()
        && flight.active()
        && flight
            .consumers
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n == 0 { None } else { n.checked_add(1) }
            })
            .is_ok()
    {
        if persist {
            flight.persist.store(true, Ordering::Release);
        }
        drop(registry);
        return Ok(pending(flight));
    }
    let charge = controller.map_or_else(sce_runtime::fetch, sce_runtime::Controller::fetch)?;
    if !charge.controlled()
        && s.resource_control != "force_max"
        && registry.active >= s.max_concurrent_threads
    {
        return Err("fetch capacity");
    }
    let flight = Arc::new(Flight {
        charge: Mutex::new(Some(charge)),
        deadline: if cached {
            Instant::now() + Duration::from_millis(s.request_deadline_ms)
        } else {
            deadline
        },
        consumers: AtomicUsize::new(1),
        persist: AtomicBool::new(persist),
        result: Mutex::new(None),
        changed: Condvar::new(),
        ready: tokio::sync::Notify::new(),
    });
    if cached {
        registry.work.insert(key, flight.clone());
    }
    registry.active += 1;
    drop(registry);
    // Blocking getaddrinfo can outlive a request. A timed-out consumer leaves
    // immediately, but its job keeps the slot until the real operation exits.
    let finish = move |worker: &Arc<Flight>, result| {
        let mut registry = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        registry.active -= 1;
        if registry
            .work
            .get(&key)
            .is_some_and(|active| Arc::ptr_eq(active, worker))
        {
            registry.work.remove(&key);
        }
        drop(registry);
        *worker.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        worker.changed.notify_all();
        worker.ready.notify_waiters();
    };
    let worker = flight.clone();
    #[cfg(target_os = "linux")]
    if kind == Kind::Subscription
        && (!cached || gated)
        && req.can_multiplex()
        && let Some(lane) = transfer::lane()
    {
        let resolve = req.url.domain().is_some();
        let start = move || {
            let launch = || {
                let ips = transfer::inspect(&req, &req.url)?;
                let owner = worker.clone();
                transfer::start(&lane, req, &worker, move |req, first| {
                    let worker = owner.clone();
                    let immediate = !owner.persist.load(Ordering::Acquire) || req.ttl.is_zero();
                    let success = first
                        .as_ref()
                        .is_ok_and(|(easy, _)| easy.response_code().ok() == Some(200));
                    let complete = move || {
                        // The completed handle is consumed, never reused after an unwind.
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            worker.complete(
                                &req,
                                &path,
                                &id,
                                &ips,
                                Some(first),
                                !(success && immediate),
                            )
                        }))
                        .unwrap_or(Err("fetch aborted"));
                        finish(&worker, result);
                    };
                    if success && immediate {
                        complete()
                    } else if dispatch(Box::new(complete)).is_err() {
                        finish(&owner, Err("fetch capacity"));
                    }
                })
                .map_err(|error| error.message())
            };
            // The shared lane is used only to submit a new, owned handle.
            if let Err(error) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(launch))
                .unwrap_or(Err("fetch aborted"))
            {
                finish(&worker, Err(error));
            }
        };
        if resolve {
            if dispatch(Box::new(start)).is_err() {
                finish(&flight, Err("fetch capacity"));
            }
        } else {
            start();
        }
        return Ok(pending(flight));
    }
    let started = dispatch(Box::new(move || {
        let result = std::panic::catch_unwind(|| worker.run(req, &path, &id))
            .unwrap_or(Err("fetch aborted"));
        finish(&worker, result);
    }));
    if started.is_err() {
        finish(&flight, Err("fetch capacity"));
        flight.release_consumer();
        return Err("fetch capacity");
    }
    Ok(pending(flight))
}
