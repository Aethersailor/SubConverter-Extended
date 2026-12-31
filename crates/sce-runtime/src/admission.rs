use crate::{
    Controller,
    controller::{Limits, Mode, State},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::sync::Notify;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Busy,
    Deadline,
    Cancelled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Busy => "resource limit reached",
            Self::Deadline => "deadline exceeded",
            Self::Cancelled => "request cancelled",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone)]
pub struct Cancellation {
    signal: Arc<Signal>,
    deadline: Instant,
}
struct Signal {
    cancelled: AtomicBool,
    event: Notify,
}

#[must_use]
pub struct CancelOnDrop(Cancellation);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel()
    }
}

impl Cancellation {
    pub fn new(deadline: Instant) -> Self {
        Self {
            signal: Arc::new(Signal {
                cancelled: AtomicBool::new(false),
                event: Notify::new(),
            }),
            deadline,
        }
    }
    pub fn cancel_on_drop(&self) -> CancelOnDrop {
        CancelOnDrop(self.clone())
    }
    pub fn cancel(&self) {
        self.signal.cancelled.store(true, Ordering::Release);
        self.signal.event.notify_waiters();
    }
    pub fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            Err(Error::Deadline)
        } else if self.signal.cancelled.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Usage {
    #[serde(skip)]
    pub queue: BTreeMap<u64, Arc<Waiter>>,
    pub accepted: u64,
    pub active: u64,
    waiting_io: u64,
    resuming: u64,
    pub fetches: u64,
    pub total_bytes: u64,
    pub released_bytes: u64,
    pub peak_bytes: u64,
    connections: u64,
    active_bytes: u64,
    queued_bytes: u64,
    fetch_bytes: u64,
    retained_bytes: u64,
    cache_bytes: u64,
    working_bytes: u64,
    connection_bytes: u64,
    rejected: u64,
    abandoned: u64,
    #[serde(skip)]
    requests: Counts,
    #[serde(skip)]
    owners: Counts,
    fetch_peak: u64,
    retained_rejected: u64,
}

#[derive(Default)]
struct Counts {
    accepted: u64,
    rejected: u64,
    cancelled: u64,
    deadline: u64,
    active: u64,
    bytes: u64,
}

// Cron jobs share the worker pool but are not HTTP requests. Only conversion
// jobs occupy an owner slot; a cache hit or follower never joins this queue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Background,
    Request,
    Conversion,
}

pub(crate) struct Waiter {
    ticket: u64,
    notify: Notify,
    queued: Instant,
    deadline: Instant,
    kind: JobKind,
    bytes: u64,
}

impl Usage {
    pub fn wake_next(&self) {
        if let Some((_, next)) = self.queue.first_key_value() {
            next.notify.notify_one();
        }
    }

    fn bytes(&mut self, slot: &Slot) -> &mut u64 {
        match slot {
            Slot::Connection => &mut self.connection_bytes,
            Slot::Queued(_) => &mut self.queued_bytes,
            Slot::Active(_) => &mut self.active_bytes,
            Slot::Fetch => &mut self.fetch_bytes,
            Slot::Response => &mut self.retained_bytes,
            Slot::Cache => &mut self.cache_bytes,
            Slot::Working => &mut self.working_bytes,
        }
    }

    fn count(&mut self, kind: JobKind, update: impl Fn(&mut Counts)) {
        if kind != JobKind::Background {
            update(&mut self.requests);
        }
        if kind == JobKind::Conversion {
            update(&mut self.owners);
        }
    }

    fn start(&mut self, kind: JobKind, bytes: u64) {
        self.active += 1;
        self.count(kind, |n| {
            n.active += 1;
            n.bytes += bytes;
        });
    }

    fn waiting(&self, filter: impl Fn(JobKind) -> bool) -> (u64, u64, u64) {
        let mut waiting = self.queue.values().filter(|w| filter(w.kind)).peekable();
        let oldest = waiting
            .peek()
            .map_or(0, |w| w.queued.elapsed().as_millis() as u64);
        waiting.fold((0, 0, oldest), |(n, b, age), w| (n + 1, b + w.bytes, age))
    }

    pub fn dashboard(&self, l: Limits, data: &mut Value) {
        let owner = &self.owners;
        let (count, bytes, oldest) = self.waiting(|kind| kind == JobKind::Conversion);
        data["owner_admission"] = json!({
            "source":"sce-runtime", "waiting_entries":count,"waiting_bytes":bytes,
            "active":owner.active,"active_bytes":owner.bytes,"accepted_total":owner.accepted,
            "rejected_total":owner.rejected,"cancelled_total":owner.cancelled,
            "deadline_total":owner.deadline,"shutdown_total":0,
            "max_active_entries":l.active.min(l.workers),"max_active_bytes":l.admission_bytes,
            "max_wait_entries":l.queued,"max_wait_bytes":l.admission_bytes,"oldest_wait_ms":oldest
        });
        data["conversion_scheduler"] = json!({
            "source":"sce-runtime","queued_entries":count,"queued_bytes":bytes,"active":owner.active,
            "accepted":owner.accepted,"rejected":owner.rejected,"cancelled":owner.cancelled,
            "oldest_queued_age_ms":oldest
        });
        data["conversion_flows"] = json!({
            "source":"sce-runtime","active":owner.active,"created_total":owner.accepted,
            "completed_total":owner.accepted - owner.active - count - owner.deadline - owner.cancelled,
            "rejected_total":owner.rejected,"stopping":false
        });
        data["cpu_permits"] = json!({
            "limit":l.cpu,"active":self.active-self.waiting_io,
            "waiting":self.resuming+self.queue.len() as u64
        });
        let (count, bytes, oldest) = self.waiting(|kind| kind != JobKind::Background);
        data["request_admission"] = json!({
            "source":"sce-runtime","active_entries":self.requests.active,"active_bytes":self.requests.bytes,
            "accepted":self.requests.accepted,"rejected":self.requests.rejected,"max_entries":l.active,
            "max_bytes":l.admission_bytes,"waiting_entries":count,"waiting_bytes":bytes,
            "cancelled":self.requests.cancelled,"deadline":self.requests.deadline,"shutdown":0,
            "max_wait_entries":l.queued,"max_wait_bytes":l.admission_bytes,
            "oldest_wait_ms":oldest
        });
        data["retained_response_bytes"] = json!({
            "used":self.retained_bytes,"limit":if l.retained_bytes == u64::MAX {0} else {l.retained_bytes},
            "rejected":self.retained_rejected
        });
        data["outbound_fetch"] = json!({
            "source":"curl-easy","available":true,"wakeup_available":false,
            "pending":0,"active":self.fetches,"running":self.fetches,"buffered_bytes":self.fetch_bytes,
            "handle_window":l.outbound,"active_connection_limit":l.outbound,"open_connection_limit":l.outbound,
            "connection_cache_limit":0,"per_host_connection_limit":0,"runtime_limit_generation":0,
            "runtime_limit_updates":0
        });
        data["fetch_memory_budget"] = json!({
            "enabled":false,"limit":0,"used":self.fetch_bytes,"peak":self.fetch_peak,
            "waiters":0,"wait_total":0,"resumed_total":0,"capacity_generation":0
        });
    }
}

enum Slot {
    Connection,
    Queued(Arc<Waiter>),
    Active(JobKind),
    Fetch,
    Response,
    Cache,
    Working,
}

impl State {
    fn can_start(&self) -> bool {
        let running = self.usage.active - self.usage.waiting_io;
        if self.limits.unrestricted {
            // Dispatch in waves instead of making every arrival create a
            // blocking thread. Slow downloads make room for the next job.
            // Limit already started downloads as well as runnable work. The
            // rest stay in FIFO order without consuming transfer deadlines.
            return running < self.dispatch_width && self.usage.active < self.dispatch_width * 16;
        }
        self.usage.active < self.limits.workers.min(self.limits.active)
            && running + self.usage.resuming < self.limits.cpu
    }

    fn reject<T>(&mut self) -> Result<T, Error> {
        self.usage.rejected = self.usage.rejected.saturating_add(1);
        Err(Error::Busy)
    }

    fn release(&mut self, bytes: u64) {
        self.usage.released_bytes = self.usage.released_bytes.wrapping_add(bytes);
    }

    fn resize(&mut self, slot: &Slot, old: u64, new: u64) -> Result<(), Error> {
        if old > new {
            self.release(old - new);
        }
        let u = &mut self.usage;
        let l = self.limits;
        if new > old && !l.unrestricted {
            let delta = new - old;
            if delta > l.shared_bytes.saturating_sub(u.total_bytes) {
                return self.reject();
            }
            match slot {
                Slot::Queued(_) | Slot::Active(_)
                    if delta
                        > l.admission_bytes
                            .saturating_sub(u.active_bytes)
                            .saturating_sub(u.queued_bytes) =>
                {
                    return self.reject();
                }
                Slot::Response if delta > l.retained_bytes.saturating_sub(u.retained_bytes) => {
                    u.retained_rejected += 1;
                    return self.reject();
                }
                _ => (),
            }
        }
        u.total_bytes = u.total_bytes - old + new;
        u.peak_bytes = u.peak_bytes.max(u.total_bytes);
        let charged = u.bytes(slot);
        *charged = *charged - old + new;
        if matches!(slot, Slot::Fetch) {
            u.fetch_peak = u.fetch_peak.max(u.fetch_bytes);
        }
        Ok(())
    }
}

/// Unique ownership keeps the charge live across blocking tasks, socket
/// writes and cancellation. Dropping a permit never waits for another job.
#[must_use]
pub struct Permit {
    rt: Controller,
    slot: Slot,
    bytes: u64,
}

impl Permit {
    pub fn resize(&mut self, bytes: usize) -> Result<(), Error> {
        self.rt
            .state()
            .resize(&self.slot, self.bytes, bytes as u64)?;
        self.bytes = bytes as u64;
        Ok(())
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut s = self.rt.state();
        s.release(self.bytes);
        let u = &mut s.usage;
        u.total_bytes -= self.bytes;
        *u.bytes(&self.slot) -= self.bytes;
        match &self.slot {
            Slot::Connection => u.connections -= 1,
            Slot::Fetch => u.fetches -= 1,
            Slot::Active(kind) => {
                u.active -= 1;
                u.count(*kind, |n| {
                    n.active -= 1;
                    n.bytes -= self.bytes;
                });
                self.rt.0.resume.notify_one();
                u.wake_next();
            }
            Slot::Queued(waiter) => {
                // A wave of client disconnects must not scan the entire FIFO
                // once per cancelled request.
                u.queue.remove(&waiter.ticket);
                u.abandoned = u.abandoned.saturating_add(1);
                if Instant::now() >= waiter.deadline {
                    u.count(waiter.kind, |n| n.deadline += 1);
                } else {
                    u.count(waiter.kind, |n| n.cancelled += 1);
                }
                u.wake_next();
            }
            _ => (),
        }
    }
}

impl Controller {
    fn acquire(&self, slot: Slot, bytes: u64) -> Result<Permit, Error> {
        let mut s = self.state();
        if !s.limits.unrestricted
            && ((matches!(slot, Slot::Connection)
                && s.usage.connections >= s.limits.accepted_connections)
                || (matches!(slot, Slot::Fetch) && s.usage.fetches >= s.limits.outbound))
        {
            return s.reject();
        }
        s.resize(&slot, 0, bytes)?;
        match slot {
            Slot::Connection => s.usage.connections += 1,
            Slot::Fetch => s.usage.fetches += 1,
            _ => (),
        }
        Ok(Permit {
            rt: self.clone(),
            slot,
            bytes,
        })
    }

    pub fn connection(&self) -> Result<Permit, Error> {
        self.acquire(Slot::Connection, 0)
    }
    pub fn retain(&self, bytes: usize) -> Result<Permit, Error> {
        self.acquire(Slot::Response, bytes as u64)
    }
    pub fn cache(&self, bytes: usize) -> Result<Permit, Error> {
        self.acquire(Slot::Cache, bytes as u64)
    }

    fn enqueue(&self, bytes: u64, deadline: Instant, kind: JobKind) -> Result<Permit, Error> {
        let mut s = self.state();
        if !s.limits.unrestricted
            && (s.usage.queue.len() as u64 >= s.limits.queued
                || s.usage.active + s.usage.queue.len() as u64 >= s.limits.active)
        {
            s.usage.count(kind, |n| n.rejected += 1);
            return s.reject();
        }
        let slot = if (s.limits.unrestricted && kind != JobKind::Conversion)
            || (s.can_start() && s.usage.queue.is_empty())
        {
            Slot::Active(kind)
        } else {
            Slot::Queued(Arc::new(Waiter {
                ticket: s.usage.accepted,
                notify: Notify::new(),
                queued: Instant::now(),
                deadline,
                kind,
                bytes,
            }))
        };
        if let Err(e) = s.resize(&slot, 0, bytes) {
            s.usage.count(kind, |n| n.rejected += 1);
            return Err(e);
        }
        s.usage.count(kind, |n| n.accepted += 1);
        if let Slot::Queued(waiter) = &slot {
            s.usage.queue.insert(waiter.ticket, waiter.clone());
        } else {
            s.usage.start(kind, bytes);
        }
        s.usage.accepted = s.usage.accepted.saturating_add(1);
        Ok(Permit {
            rt: self.clone(),
            slot,
            bytes,
        })
    }

    /// FIFO admission occurs before submitting to the blocking executor.
    /// A dropped future returns its queue entry and its bytes automatically.
    pub async fn admit(&self, bytes: usize, cancel: &Cancellation) -> Result<Job, Error> {
        self.admit_job(bytes, cancel, JobKind::Background).await
    }

    pub async fn admit_request(
        &self,
        bytes: usize,
        cancel: &Cancellation,
        owner: bool,
    ) -> Result<Job, Error> {
        let kind = if owner {
            JobKind::Conversion
        } else {
            JobKind::Request
        };
        self.admit_job(bytes, cancel, kind).await
    }

    async fn admit_job(
        &self,
        bytes: usize,
        cancel: &Cancellation,
        kind: JobKind,
    ) -> Result<Job, Error> {
        cancel.check()?;
        let bytes = bytes.max(1) as u64;
        let mut permit = self.enqueue(bytes, cancel.deadline, kind)?;
        if let Slot::Queued(waiter) = &permit.slot {
            loop {
                let cancelled = cancel.signal.event.notified();
                cancel.check()?;
                {
                    let mut s = self.state();
                    if s.can_start()
                        && s.usage
                            .queue
                            .first_key_value()
                            .is_some_and(|(&ticket, _)| ticket == waiter.ticket)
                    {
                        let u = &mut s.usage;
                        u.queue.pop_first();
                        u.queued_bytes -= bytes;
                        u.active_bytes += bytes;
                        u.start(kind, bytes);
                        if s.can_start() {
                            s.usage.wake_next()
                        }
                        break;
                    }
                }
                tokio::select! {
                    _ = waiter.notify.notified() => (),
                    _ = cancelled => return Err(Error::Cancelled),
                    _ = tokio::time::sleep_until(cancel.deadline.into()) => return Err(Error::Deadline),
                }
            }
            permit.slot = Slot::Active(kind);
        }
        Ok(Job {
            permit,
            cancel: cancel.clone(),
        })
    }
}

#[must_use]
pub struct Job {
    permit: Permit,
    cancel: Cancellation,
}

struct Context {
    rt: Controller,
    cancel: Cancellation,
    retained: Vec<Permit>,
    waiting: bool,
}
thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
}

struct Reset(Option<Context>);
impl Drop for Reset {
    fn drop(&mut self) {
        CURRENT.replace(self.0.take());
    }
}

impl Job {
    /// Release the dispatch slot while an asynchronous download is in flight.
    /// The job remains charged and is returned to the same request on wakeup.
    pub fn suspend_download(&self) -> impl Drop + use<> {
        let rt = &self.permit.rt;
        debug_assert!(rt.0.mode == Mode::ForceMax);
        {
            let mut state = rt.state();
            state.usage.waiting_io += 1;
            state.usage.wake_next();
        }
        Waiting {
            rt: Some(rt.clone()),
        }
    }

    pub async fn resume_download(&self) -> tokio::sync::OwnedSemaphorePermit {
        // Hundreds of sockets can complete in one poll. Queue the CPU
        // continuations here instead of starting hundreds of OS threads.
        self.permit
            .rt
            .0
            .completions
            .as_ref()
            .expect("dedicated runtime")
            .clone()
            .acquire_owned()
            .await
            .expect("live conversion pool")
    }

    /// Switch from the queue deadline to the conversion deadline without
    /// replacing the caller's disconnect signal.
    pub fn begin_execution(&mut self, deadline: Instant) -> Result<(), Error> {
        self.cancel.check()?;
        self.cancel.deadline = deadline;
        self.cancel.check()
    }

    /// Keep the slot in the blocking worker until the actual computation
    /// finishes, even if its caller drops the JoinHandle or times out.
    pub fn run<T>(self, f: impl FnOnce() -> T) -> T {
        let ctx = Context {
            rt: self.permit.rt.clone(),
            cancel: self.cancel.clone(),
            retained: Vec::new(),
            waiting: false,
        };
        let _reset = Reset(CURRENT.replace(Some(ctx)));
        f()
    }
}

pub fn cancelled() -> bool {
    CURRENT.with_borrow(|ctx| ctx.as_ref().is_some_and(|ctx| ctx.cancel.check().is_err()))
}
pub fn cancellation() -> Option<Cancellation> {
    CURRENT.with_borrow(|ctx| ctx.as_ref().map(|ctx| ctx.cancel.clone()))
}

// A waiting owner keeps its bounded worker, memory and cancellation state.
// Only the compute slot can be lent to another request. Prefer returning
// owners over new arrivals, including after a pressure guard lowers the cap.
struct Waiting {
    rt: Option<Controller>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let Some(rt) = &self.rt else { return };
        let mut state = rt.state();
        state.usage.resuming += 1;
        while !state.limits.unrestricted
            && state.usage.active - state.usage.waiting_io >= state.limits.cpu
        {
            state = rt.0.resume.wait(state).unwrap_or_else(|e| e.into_inner());
        }
        state.usage.resuming -= 1;
        state.usage.waiting_io -= 1;
        CURRENT.with_borrow_mut(|ctx| {
            if let Some(ctx) = ctx {
                ctx.waiting = false;
            }
        });
    }
}

/// Run a blocking I/O wait outside the compute limit. The closure must
/// release its transfer locks before returning to the compute queue.
pub fn wait_for_io<T>(wait: impl FnOnce() -> T) -> T {
    let _waiting = Waiting { rt: lend_slot() };
    wait()
}

/// Lend the compute slot immediately on small systems. Dedicated servers
/// skip the scheduler round trip unless a transfer actually stalls.
pub fn download_wait(slow: bool) -> Option<impl Drop> {
    let dedicated = CURRENT.with_borrow(|ctx| {
        ctx.as_ref()
            .is_some_and(|ctx| ctx.rt.0.mode == Mode::ForceMax)
    });
    (slow || !dedicated).then(|| Waiting { rt: lend_slot() })
}

fn lend_slot() -> Option<Controller> {
    let rt = CURRENT.with_borrow_mut(|ctx| {
        let ctx = ctx.as_mut().filter(|ctx| !ctx.waiting)?;
        ctx.waiting = true;
        Some(ctx.rt.clone())
    });
    if let Some(rt) = &rt {
        let mut state = rt.state();
        state.usage.waiting_io += 1;
        rt.0.resume.notify_one();
        state.usage.wake_next();
    }
    rt
}

/// Keep converted input allocations accounted after ownership passes into a
/// plain Vec/String. The worker drops these leases even on unwind or timeout.
pub fn keep(permit: Option<Permit>) {
    if let Some(permit) = permit {
        CURRENT.with_borrow_mut(|ctx| {
            if let Some(ctx) = ctx {
                ctx.retained.push(permit)
            }
        })
    }
}

pub fn working(bytes: usize) -> Result<Option<Permit>, Error> {
    CURRENT.with_borrow(|ctx| {
        ctx.as_ref()
            .map(|ctx| {
                ctx.cancel.check()?;
                ctx.rt.acquire(Slot::Working, bytes as u64)
            })
            .transpose()
    })
}

/// Bootstrap imports and standalone CLI calls may have no request context.
#[must_use]
pub struct Fetch(Option<Permit>);

impl Controller {
    /// Shared downloads can outlive the request that started them. Carry
    /// only its controller, never its worker permit or cancellation token.
    pub fn current() -> Option<Self> {
        CURRENT.with_borrow(|ctx| ctx.as_ref().map(|ctx| ctx.rt.clone()))
    }

    pub fn fetch(&self) -> Result<Fetch, &'static str> {
        self.acquire(Slot::Fetch, 0)
            .map(|permit| Fetch(Some(permit)))
            .map_err(|_| "outbound capacity exhausted")
    }
}

pub fn fetch() -> Result<Fetch, &'static str> {
    if cancelled() {
        return Err("request cancelled");
    }
    CURRENT.with_borrow(|ctx| ctx.as_ref().map_or(Ok(Fetch(None)), |ctx| ctx.rt.fetch()))
}

impl Fetch {
    /// True when this transfer has a live outbound slot and byte ledger.
    pub fn controlled(&self) -> bool {
        self.0.is_some()
    }

    pub fn resize(&mut self, bytes: usize) -> Result<(), &'static str> {
        if cancelled() {
            return Err("request cancelled");
        }
        if let Some(permit) = &mut self.0 {
            permit.resize(bytes).map_err(|_| "fetch memory exhausted")?;
        }
        Ok(())
    }

    /// Transfer ownership of a completed download to the caller without
    /// holding an outbound connection permit during parsing or rendering.
    pub fn finish(self) -> Option<Permit> {
        let mut permit = self.0?;
        {
            let mut s = permit.rt.state();
            s.usage.fetches -= 1;
            s.usage.fetch_bytes -= permit.bytes;
            s.usage.working_bytes += permit.bytes;
        }
        permit.slot = Slot::Working;
        Some(permit)
    }
}
