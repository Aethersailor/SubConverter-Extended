//! Single-flight requests and the short-lived response cache are distinct.
//! Only a digest of the request identity is retained in the tables.
use crate::server::Reply;
use hyper::HeaderMap;
use sce_config::Settings;
use sce_core::Query;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;

type Key = [u8; 32];

fn key(settings: &Settings, q: &Query, h: &HeaderMap) -> Option<Key> {
    if !settings.enable_request_coalescing
        || q.yes("upload")
        || h.contains_key("x-age-public-key")
        || h.contains_key("subconverter-request")
    {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(settings.generation.to_le_bytes());
    let mut add = |bytes: &[u8]| {
        hash.update(bytes.len().to_le_bytes());
        hash.update(bytes);
    };
    add(settings.managed_config_prefix.as_bytes());
    for (k, v) in &q.0 {
        add(k.as_bytes());
        add(v.as_bytes())
    }
    add(b"");
    for name in std::iter::once("user-agent").chain(
        q.get("provider_headers")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        let name = hyper::header::HeaderName::from_bytes(name.as_bytes()).ok()?;
        add(name.as_str().as_bytes());
        // Missing and explicitly empty headers are not interchangeable.
        if let Some(value) = h.get(&name) {
            add(b"1");
            add(value.as_bytes())
        } else {
            add(b"0")
        }
    }
    Some(hash.finalize().into())
}

type Channel = watch::Sender<Option<Reply>>;
struct Entry {
    reply: Reply,
    expires: Instant,
    size: usize,
}
#[derive(Default)]
struct State {
    inflight: HashMap<Key, Arc<Channel>>,
    cached: HashMap<Key, Entry>,
    used: usize,
}
pub struct Responses {
    state: Arc<Mutex<State>>,
    bytes: usize,
}
impl Default for Responses {
    fn default() -> Self {
        let bytes = std::env::var("SUBCONVERTER_RESPONSE_CACHE_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8 * 1024 * 1024);
        Self {
            bytes,
            state: Arc::default(),
        }
    }
}
impl Responses {
    pub async fn subscribe<F>(
        &self,
        settings: &Settings,
        q: &Query,
        h: &HeaderMap,
        controller: &sce_runtime::Controller,
        job: F,
    ) -> Reply
    where
        F: Future<Output = Reply> + Send + 'static,
    {
        let Some(key) = key(settings, q, h) else {
            return job.await;
        };
        let ttl = if q.explain() {
            0
        } else {
            settings.response_cache_ttl.min(5)
        };
        let (mut receiver, owner) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.cached.get(&key)
                && entry.expires > Instant::now()
            {
                return entry.reply.clone();
            }
            if let Some(sender) = state.inflight.get(&key)
                && sender.receiver_count() != 0
            {
                (sender.subscribe(), None)
            } else {
                let (sender, receiver) = watch::channel(None);
                let sender = Arc::new(sender);
                state.inflight.insert(key, sender.clone());
                (receiver, Some(sender))
            }
        };
        if let Some(sender) = owner {
            let cache = self.state.clone();
            let max = self.bytes;
            let controller = controller.clone();
            tokio::spawn(async move {
                let response = tokio::select! {
                    _=sender.closed()=>None,
                    result=job=>Some(result),
                };
                let mut state = cache.lock().unwrap_or_else(|e| e.into_inner());
                if state
                    .inflight
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &sender))
                {
                    state.inflight.remove(&key);
                    if ttl > 0
                        && !controller.cache_growth_frozen()
                        && let Some(reply) = &response
                        && reply.code == 200
                        && !crate::server::header(&reply.headers, "cache-control")
                            .to_ascii_lowercase()
                            .contains("no-store")
                    {
                        let size = reply.body.len()
                            + reply
                                .headers
                                .iter()
                                .map(|(k, v)| k.as_str().len() + v.len())
                                .sum::<usize>();
                        if size <= max {
                            if let Some(old) = state.cached.remove(&key) {
                                state.used -= old.size;
                            }
                            while state.cached.len() >= 2048 || state.used > max - size {
                                let Some(old) = state
                                    .cached
                                    .iter()
                                    .min_by_key(|(_, e)| e.expires)
                                    .map(|(k, _)| *k)
                                else {
                                    break;
                                };
                                if let Some(entry) = state.cached.remove(&old) {
                                    state.used -= entry.size
                                }
                            }
                            state.used += size;
                            state.cached.insert(
                                key,
                                Entry {
                                    reply: reply.clone(),
                                    expires: Instant::now() + Duration::from_secs(ttl),
                                    size,
                                },
                            );
                        }
                    }
                }
                sender.send_replace(response);
            });
        }
        if receiver.changed().await.is_err() {
            return Reply::text(503, "Conversion interrupted.\n");
        }
        let result = receiver.borrow_and_update().clone();
        result.unwrap_or_else(|| Reply::text(503, "Conversion cancelled.\n"))
    }
}
