//! Single-flight requests and the short-lived response cache are distinct.
//! Only a digest of the request identity is retained in the tables.
use crate::server::Reply;
use hyper::HeaderMap;
use sce_config::Settings;
use sce_core::Query;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;

type Key = [u8; 32];

pub fn eligible(settings: &Settings, q: &Query, h: &HeaderMap) -> bool {
    settings.enable_request_coalescing
        && !q.yes("upload")
        && !matches!(
            q.get("upload").trim().to_ascii_lowercase().as_str(),
            "on" | "yes" | "true" | "1"
        )
        && !h.contains_key("x-age-public-key")
        && !h.contains_key("subconverter-request")
}

pub struct Subscription {
    key: Key,
    ttl: u64,
    statistics: bool,
    dedicated: bool,
}

pub fn prepare(settings: &Settings, q: &Query, h: &HeaderMap) -> Option<Subscription> {
    if !eligible(settings, q, h) {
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
    Some(Subscription {
        key: hash.finalize().into(),
        ttl: if q.explain() {
            0
        } else {
            settings.response_cache_ttl.min(5)
        },
        statistics: settings.statistics_enabled,
        dedicated: settings.resource_control == "force_max",
    })
}

type Channel = watch::Sender<Option<Reply>>;

// In a burst of unique subscriptions the original HTTP task can usually
// drive the whole conversion. If it leaves first, keep polling the *same*
// job until remaining subscribers receive the result or all leave.
struct Owner<F: Future<Output = ()> + Send + 'static>(Option<std::pin::Pin<Box<F>>>);
impl<F: Future<Output = ()> + Send + 'static> Drop for Owner<F> {
    fn drop(&mut self) {
        if let Some(task) = self.0.take()
            && !std::thread::panicking()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(task);
        }
    }
}
struct Entry {
    reply: Reply,
    expires: Instant,
    size: usize,
}
#[derive(Default)]
struct State {
    inflight: HashMap<Key, Arc<Channel>>,
    cached: HashMap<Key, Entry>,
    expiry: BTreeSet<(Instant, Key)>,
    used: usize,
    owners: u64,
    attached: u64,
    waiting: u64,
    cancelled: u64,
    abandoned: u64,
    rejected: u64,
}

// A timeout or a closed client can drop the waiting future at any await.
struct Follower<'a> {
    state: &'a Mutex<State>,
    delivered: bool,
}

impl Drop for Follower<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.waiting -= 1;
        state.cancelled += u64::from(!self.delivered);
    }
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
    pub fn dashboard(&self, data: &mut serde_json::Value) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        data["response_microcache"] = serde_json::json!({
            "entries":state.cached.len(),"bytes":state.used,"max_bytes":self.bytes
        });
        data["subscription_singleflight"] = serde_json::json!({
            "active_owners":state.inflight.len(),"waiting_followers":state.waiting,
            "owners_created_total":state.owners,"followers_attached_total":state.attached,
            "followers_cancelled_total":state.cancelled,"owners_cancelled_no_consumers_total":state.abandoned,
            "owner_flow_rejected_total":state.rejected
        });
    }

    pub async fn subscribe<F>(&self, context: Subscription, job: F) -> Reply
    where
        F: Future<Output = Reply> + Send + 'static,
    {
        let Subscription {
            key,
            ttl,
            statistics,
            dedicated,
        } = context;
        let (mut receiver, owner) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.cached.get(&key)
                && entry.expires > Instant::now()
            {
                crate::telemetry::work_admitted(true);
                return entry.reply.clone();
            }
            if let Some(sender) = state.inflight.get(&key)
                && sender.receiver_count() != 0
            {
                let receiver = sender.subscribe();
                if statistics {
                    state.attached += 1;
                    state.waiting += 1;
                }
                (receiver, None)
            } else {
                let (sender, receiver) = watch::channel(None);
                let sender = Arc::new(sender);
                state.inflight.insert(key, sender.clone());
                state.owners += 1;
                (receiver, Some(sender))
            }
        };
        let mut follower = (statistics && owner.is_none()).then(|| {
            crate::telemetry::work_admitted(true);
            Follower {
                state: &self.state,
                delivered: false,
            }
        });
        if let Some(sender) = owner {
            let cache = self.state.clone();
            let max = self.bytes;
            let run = async move {
                let response = tokio::select! {
                    _=sender.closed()=>None,
                    result=job=>Some(result),
                };
                let mut state = cache.lock().unwrap_or_else(|e| e.into_inner());
                state.abandoned += u64::from(response.is_none());
                state.rejected += u64::from(response.as_ref().is_some_and(|r| r.outcome.capacity));
                if state
                    .inflight
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, &sender))
                {
                    state.inflight.remove(&key);
                    if ttl > 0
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
                                state.expiry.remove(&(old.expires, key));
                            }
                            while state.cached.len() >= 2048 || state.used > max - size {
                                let Some((_, old)) = state.expiry.pop_first() else {
                                    break;
                                };
                                if let Some(entry) = state.cached.remove(&old) {
                                    state.used -= entry.size
                                }
                            }
                            state.used += size;
                            let expires = Instant::now() + Duration::from_secs(ttl);
                            state.expiry.insert((expires, key));
                            state.cached.insert(
                                key,
                                Entry {
                                    reply: reply.clone(),
                                    expires,
                                    size,
                                },
                            );
                        }
                    }
                }
                drop(state);
                sender.send_replace(response);
            };
            if dedicated {
                let mut owner = Owner(Some(Box::pin(run)));
                owner.0.as_mut().expect("pending conversion").await;
                owner.0 = None;
            } else {
                tokio::spawn(run);
            }
        }
        if receiver.changed().await.is_err() {
            return Reply::text(503, "Conversion interrupted.\n");
        }
        let mut result = receiver.borrow_and_update().clone();
        if statistics && let Some(reply) = &mut result {
            if let Some(follower) = &mut follower {
                follower.delivered = true;
            } else {
                reply.outcome.owner = true;
            }
        }
        result.unwrap_or_else(|| Reply::text(503, "Conversion cancelled.\n"))
    }
}
