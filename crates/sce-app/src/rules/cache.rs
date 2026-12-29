//! A trusted startup snapshot is independent of the HTTP cache. Never satisfy
//! a restricted public request from a trusted download.
use super::Source;
use sce_config::{FetchContext, Settings};
use std::{
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct Entry {
    result: OnceLock<Result<Vec<u8>, &'static str>>,
    lock: Mutex<()>,
    ready: Condvar,
}

impl Entry {
    fn set(&self, result: Result<Vec<u8>, &'static str>) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.result.set(result);
        self.ready.notify_all();
    }
    pub(super) fn wait(&self, deadline: Instant) -> Result<&[u8], &'static str> {
        if self.result.get().is_none() {
            sce_runtime::wait_for_io(|| {
                let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
                while self.result.get().is_none() && !sce_runtime::cancelled() {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    guard = self
                        .ready
                        .wait_timeout(guard, remaining.min(Duration::from_millis(100)))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            });
        }
        self.result
            .get()
            .ok_or("deadline")?
            .as_deref()
            .map_err(|e| *e)
    }
}

type Entries = Arc<[Arc<Entry>]>;
static GLOBAL: Mutex<Option<Entries>> = Mutex::new(None);

fn update(s: &Settings, cfw: bool) -> bool {
    let section = if s.document.has_section("rulesets") {
        "rulesets"
    } else {
        "ruleset"
    };
    s.update_ruleset_on_request
        || cfw
            && s.document
                .get(section, "update_ruleset_on_request")
                .is_none()
}

pub fn preload(s: &Settings, cfw: bool) {
    if s.rulesets.is_empty()
        || update(s, cfw)
        || std::env::var("SUBCONVERTER_UPDATE_VALIDATION").as_deref() == Ok("1")
    {
        return;
    }
    let entries: Entries = s
        .rulesets
        .iter()
        .map(|_| Arc::new(Entry::default()))
        .collect();
    *GLOBAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(entries.clone());
    let pending: Vec<_> = s
        .rulesets
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| {
            let (_, item) = rule.split_once(',')?;
            (!item.trim().starts_with("[]")).then_some(index)
        })
        .collect();
    if pending.is_empty() {
        return;
    }
    let asynchronous = s
        .document
        .boolean("advanced", "async_fetch_ruleset", false)
        .unwrap_or(false);
    let workers = if s.resource_control == "force_max" {
        pending.len()
    } else {
        pending.len().min(s.max_concurrent_threads)
    };
    // Startup transfers have the legacy 15 s HTTP timeout, independent of
    // the deadline of a later request waiting for an entry. This snapshot
    // is private to the preload workers, including the shared HTTP cache.
    let mut startup = s.clone();
    startup.request_deadline_ms = 15_000;
    let s = Arc::new(startup);
    let queue = Arc::new(Mutex::new(pending.into_iter()));
    let load = move || loop {
        let index = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
        let Some(index) = index else { return };
        let (_, item) = s.rulesets[index].split_once(',').expect("selected ruleset");
        let source = Source::new(item.trim(), FetchContext::TrustedConfig);
        let deadline = Instant::now() + Duration::from_millis(s.request_deadline_ms);
        // Initial downloads can briefly share the last slot with a request.
        // Do not turn a transient admission failure into an empty snapshot.
        let mut result = source.read(&s, deadline);
        while matches!(result, Err("fetch capacity")) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            result = source.read(&s, deadline);
        }
        let result = match result {
            Err("deadline" | "cancelled" | "fetch capacity") if source.remote() => {
                Err("fetch failed")
            }
            other => other,
        };
        entries[index].set(result);
    };
    if asynchronous {
        let mut started = false;
        for _ in 0..workers {
            if std::thread::Builder::new()
                .name("ruleset-preload".into())
                .spawn(load.clone())
                .is_err()
            {
                break;
            }
            started = true;
        }
        if started {
            return;
        }
    }
    load();
}

// Called when a CFW reload is published. In-flight requests can finish using
// their Arc, but a subsequent A -> B -> A change must not revive old content.
pub fn on_reload(old: &Settings, s: &Settings) {
    if update(s, true)
        || s.rulesets != old.rulesets
        || s.proxy_ruleset != old.proxy_ruleset
        || s.proxy_bypass != old.proxy_bypass
        || s.root != old.root
        || s.base_path != old.base_path
        || s.security_profile != old.security_profile
        || s.allow_insecure_tls != old.allow_insecure_tls
        || s.cache_ruleset != old.cache_ruleset
        || s.serve_cache_on_fetch_fail != old.serve_cache_on_fetch_fail
        || s.max_allowed_download_size != old.max_allowed_download_size
        || s.document.get("custom_openclash_rules", "fallback_enabled")
            != old
                .document
                .get("custom_openclash_rules", "fallback_enabled")
    {
        *GLOBAL.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}
pub fn preloaded(s: &Settings, conf: &[String], context: FetchContext) -> Option<Entries> {
    if conf.is_empty()
        || s.is_public_fetch_restricted(context)
        || s.update_ruleset_on_request
        || conf != s.rulesets
    {
        return None;
    }
    GLOBAL.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
