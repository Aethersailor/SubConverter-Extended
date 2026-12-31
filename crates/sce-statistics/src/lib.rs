//! Request statistics and binary persistence compatible with statistics v2.
mod dashboard;
mod model;
mod store;
mod wire;

use std::{
    io,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http::HeaderMap;
use sce_config::Settings;
use serde_json::Value;

use dashboard::GeoHeaders;
use model::Core;
use store::Store;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

pub struct Statistics {
    state: Arc<State>,
    geo: GeoHeaders,
    cache: Mutex<Option<(Instant, Value)>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct State {
    core: Mutex<Core>,
    wake: Condvar,
}

impl Statistics {
    /// Call only during normal service startup, outside update validation mode.
    pub fn start(settings: &Settings) -> Option<Self> {
        if !settings.statistics_enabled {
            return None;
        }
        let dir = settings
            .root
            .join(match settings.statistics_data_dir.as_str() {
                "" => "stats",
                name => name,
            });
        let interval = Duration::from_secs(settings.statistics_flush_interval.max(1) as u64);
        let (store, saved) = match Store::open(&dir) {
            Ok((store, image)) => (Some(store), image),
            Err(_) => (None, Default::default()),
        };
        let state = Arc::new(State {
            core: Mutex::new(Core::start(saved, now())),
            wake: Condvar::new(),
        });
        let shared = state.clone();
        let worker = thread::Builder::new()
            .name("statistics-v2".into())
            .spawn(move || shared.persist(dir, store, interval))
            .map_err(|e| eprintln!("Cannot start statistics writer: {e}"))
            .ok();
        Some(Self {
            state,
            geo: GeoHeaders::new(settings),
            cache: Mutex::new(None),
            worker: Mutex::new(worker),
        })
    }

    /// The HTTP handler calls this once per successful tracked GET response.
    pub fn record(&self, headers: &HeaderMap, rule_conversions: u64) {
        let (country, region) = self.geo.lookup(headers);
        let ids = [country, region.unwrap_or_default()];
        let ids = if region.is_some() {
            &ids[..]
        } else {
            &ids[..1]
        };
        lock(&self.state.core).record(now(), ids, rule_conversions);
    }

    pub fn dashboard(&self) -> Value {
        let mut cache = lock(&self.cache);
        if let Some((time, value)) = &*cache
            && time.elapsed() < Duration::from_secs(1)
        {
            return value.clone();
        }
        let snapshot = lock(&self.state.core).dashboard(now());
        let value = snapshot.data();
        *cache = Some((Instant::now(), value.clone()));
        value
    }

    pub fn shutdown(&self) {
        let mut worker = lock(&self.worker);
        if let Some(handle) = worker.take() {
            lock(&self.state.core).stopping = true;
            self.state.wake.notify_one();
            if handle.join().is_err() {
                eprintln!("Statistics persistence thread failed");
            }
        }
    }
}

impl Drop for Statistics {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl State {
    fn checkpoint(&self, store: &mut Store) -> io::Result<()> {
        let image = lock(&self.core).snapshot(now(), true);
        store.checkpoint(&image)
    }

    fn flush(&self, store: &mut Store, full: bool, heartbeat: bool) -> io::Result<bool> {
        if full || store.empty() {
            self.checkpoint(store)?;
            return Ok(true);
        }
        let patch = {
            let mut core = lock(&self.core);
            if !heartbeat && !core.stopping && !core.dirty() {
                return Ok(false);
            }
            core.snapshot(now(), false)
        };
        // A full image contains the failed patch and any subsequent changes.
        // Keep the directory lock while retrying, so another writer cannot
        // interleave a checkpoint with the in-memory history.
        if store.append(&patch).is_err() || store.compact_due() {
            self.checkpoint(store)?;
        }
        Ok(true)
    }

    fn persist(&self, dir: PathBuf, mut store: Option<Store>, interval: Duration) {
        let minute = Duration::from_secs(60);
        let heartbeat = interval.max(minute);
        let mut beat = Instant::now() + heartbeat;
        let mut wait = Duration::ZERO;
        let mut retry = Duration::from_secs(1);
        let mut next_log = Instant::now();
        let mut full = store.is_none();
        loop {
            let stopping = {
                let (core, _) = self
                    .wake
                    .wait_timeout_while(lock(&self.core), wait, |core| !core.stopping)
                    .unwrap_or_else(|err| err.into_inner());
                core.stopping
            };
            let result = (|| {
                // Until the initial directory lock is available, the core holds
                // only this process's requests. Import saved history once.
                if store.is_none() {
                    let (opened, image) = Store::open(&dir)?;
                    if !opened.empty() {
                        lock(&self.core).recover(image, now());
                    }
                    store = Some(opened);
                }
                self.flush(store.as_mut().unwrap(), full, Instant::now() >= beat)
            })();
            match result {
                Ok(wrote) => {
                    if wrote {
                        beat = Instant::now() + heartbeat;
                    }
                    wait = interval.min(beat.saturating_duration_since(Instant::now()));
                    retry = Duration::from_secs(1);
                    full = false;
                }
                Err(err) => {
                    if stopping || Instant::now() >= next_log {
                        eprintln!("Statistics persistence failed: {err}");
                        next_log = Instant::now() + minute;
                    }
                    wait = retry;
                    retry = (retry * 2).min(minute);
                    full = true;
                }
            }
            if stopping {
                break;
            }
        }
    }
}
