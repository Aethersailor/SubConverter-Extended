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

// Unique GETs do not need a channel. Allocate one only on the first
// follower, or for the ordinary modes' detached background task.
struct Flight {
    id: u64,
    detached: bool,
    sender: Option<Arc<Channel>>,
}

impl Flight {
    fn subscribe(&mut self) -> watch::Receiver<Option<Reply>> {
        if let Some(sender) = &self.sender {
            return sender.subscribe();
        }
        let (sender, receiver) = watch::channel(None);
        self.sender = Some(Arc::new(sender));
        receiver
    }

    fn listening(&self) -> bool {
        self.sender
            .as_ref()
            .is_some_and(|tx| tx.receiver_count() != 0)
    }
}

#[derive(Clone)]
struct Ticket {
    state: Arc<Mutex<State>>,
    key: Key,
    id: u64,
    ttl: u64,
    max: usize,
}

impl Ticket {
    // Test for the final disconnect while holding the same lock used to
    // join. A departing owner must not remove a replacement for its key.
    fn detach(&self) -> Option<Arc<Channel>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let flight = state
            .inflight
            .get_mut(&self.key)
            .filter(|f| f.id == self.id)?;
        if flight.listening() {
            flight.detached = true;
            return flight.sender.clone();
        }
        state.inflight.remove(&self.key);
        state.abandoned += 1;
        None
    }

    async fn drive(
        self,
        mut task: std::pin::Pin<Box<impl Future<Output = Reply>>>,
        sender: Arc<Channel>,
    ) {
        loop {
            tokio::select! {
                reply = &mut task => {
                    self.complete(reply, false);
                    return;
                }
                _ = sender.closed() => {
                    if self.detach().is_none() { return; }
                }
            }
        }
    }

    fn complete(&self, reply: Reply, keep: bool) -> Option<Reply> {
        // Do not copy headers under the global registry lock.
        let candidate = if self.ttl > 0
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
            (size <= self.max).then(|| (reply.clone(), size))
        } else {
            None
        };

        // Usually exactly one entry is displaced. Release its response
        // permit after unlocking the registry, outside the join path.
        let mut evicted = None;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.rejected += u64::from(reply.outcome.capacity);
        let key = self.key;
        let std::collections::hash_map::Entry::Occupied(active) = state.inflight.entry(key) else {
            return keep.then_some(reply);
        };
        if active.get().id != self.id {
            return keep.then_some(reply);
        }
        let sender = active.remove().sender;
        if let Some((copy, size)) = candidate {
            if let Some(old) = state.cached.remove(&key) {
                state.used -= old.size;
                state.expiry.remove(&(old.expires, key));
                evicted = Some(old);
            }
            while state.cached.len() >= 2048 || state.used > self.max - size {
                let Some((_, old)) = state.expiry.pop_first() else {
                    break;
                };
                if let Some(entry) = state.cached.remove(&old) {
                    state.used -= entry.size;
                    evicted = Some(entry);
                }
            }
            state.used += size;
            let expires = Instant::now() + Duration::from_secs(self.ttl);
            state.expiry.insert((expires, key));
            state.cached.insert(
                key,
                Entry {
                    reply: copy,
                    expires,
                    size,
                },
            );
        }
        drop(state);
        drop(evicted);
        if let Some(sender) = sender {
            if !keep {
                sender.send_replace(Some(reply));
                return None;
            }
            sender.send_replace(Some(reply.clone()));
        }
        Some(reply)
    }
}

struct Owner<F: Future<Output = Reply> + Send + 'static> {
    ticket: Ticket,
    task: Option<std::pin::Pin<Box<F>>>,
}

impl<F: Future<Output = Reply> + Send + 'static> Drop for Owner<F> {
    fn drop(&mut self) {
        if let Some(task) = self.task.take()
            && let Some(sender) = self.ticket.detach()
            && !std::thread::panicking()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(self.ticket.clone().drive(task, sender));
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
    inflight: HashMap<Key, Flight>,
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
        let (owner, receiver) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.cached.get(&key)
                && entry.expires > Instant::now()
            {
                crate::telemetry::work_admitted(true);
                return entry.reply.clone();
            }
            if let Some(flight) = state.inflight.get_mut(&key)
                && (!flight.detached || flight.listening())
            {
                let receiver = flight.subscribe();
                if statistics {
                    state.attached += 1;
                    state.waiting += 1;
                }
                (None, Some(receiver))
            } else {
                state.owners += 1;
                let id = state.owners;
                let mut flight = Flight {
                    id,
                    detached: !dedicated,
                    sender: None,
                };
                let receiver = (!dedicated).then(|| flight.subscribe());
                let sender = flight.sender.clone();
                if state.inflight.insert(key, flight).is_some() {
                    // The previous detached task has lost its last consumer.
                    // Its cleanup will see the new id and leave it alone.
                    state.abandoned += 1;
                }
                (Some((id, sender)), receiver)
            }
        };
        let mut follower = (statistics && owner.is_none()).then(|| {
            crate::telemetry::work_admitted(true);
            Follower {
                state: &self.state,
                delivered: false,
            }
        });
        if let Some((id, sender)) = owner {
            let ticket = Ticket {
                state: self.state.clone(),
                key,
                id,
                ttl,
                max: self.bytes,
            };
            if let Some(sender) = sender {
                tokio::spawn(ticket.drive(Box::pin(job), sender));
            } else {
                let mut owner = Owner {
                    ticket,
                    task: Some(Box::pin(job)),
                };
                let reply = owner.task.as_mut().expect("pending conversion").await;
                owner.task = None;
                let mut reply = owner.ticket.complete(reply, true).expect("owner's reply");
                if statistics {
                    reply.outcome.owner = true;
                }
                return reply;
            }
        }
        let mut receiver = receiver.expect("response subscriber");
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
