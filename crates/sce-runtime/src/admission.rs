use crate::{
    Controller,
    budget::METADATA,
    controller::{Mode, State},
};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::VecDeque,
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
pub struct Cancellation(Arc<Signal>);
struct Signal {
    cancelled: AtomicBool,
    event: Notify,
    deadline: Instant,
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
        Self(Arc::new(Signal {
            cancelled: AtomicBool::new(false),
            event: Notify::new(),
            deadline,
        }))
    }
    pub fn cancel_on_drop(&self) -> CancelOnDrop {
        CancelOnDrop(self.clone())
    }
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        self.0.event.notify_waiters();
    }
    pub fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.0.deadline {
            Err(Error::Deadline)
        } else if self.0.cancelled.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Usage {
    #[serde(skip)]
    pub queue: VecDeque<Arc<Notify>>,
    pub accepted: u64,
    pub active: u64,
    waiting_io: u64,
    resuming: u64,
    pub fetches: u64,
    pub total_bytes: u64,
    pub released_bytes: u64,
    peak_bytes: u64,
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
}

impl Usage {
    pub fn wake_next(&self) {
        if let Some(next) = self.queue.front() {
            next.notify_one();
        }
    }

    fn bytes(&mut self, slot: &Slot) -> &mut u64 {
        match slot {
            Slot::Connection => &mut self.connection_bytes,
            Slot::Queued(_) => &mut self.queued_bytes,
            Slot::Active => &mut self.active_bytes,
            Slot::Fetch => &mut self.fetch_bytes,
            Slot::Response => &mut self.retained_bytes,
            Slot::Cache => &mut self.cache_bytes,
            Slot::Working => &mut self.working_bytes,
        }
    }
}

enum Slot {
    Connection,
    Queued(Arc<Notify>),
    Active,
    Fetch,
    Response,
    Cache,
    Working,
}

impl State {
    fn can_start(&self) -> bool {
        self.usage.active < self.limits.workers.min(self.limits.active)
            && self.usage.active - self.usage.waiting_io + self.usage.resuming < self.limits.cpu
    }

    fn reject<T>(&mut self) -> Result<T, Error> {
        self.usage.rejected = self.usage.rejected.saturating_add(1);
        Err(Error::Busy)
    }

    fn release(&mut self, bytes: u64) {
        // An estimate may shrink without returning pages to the kernel.
        // Only a new physical sample can restore that allocation credit.
        self.usage.released_bytes = self.usage.released_bytes.wrapping_add(bytes);
        if self.limits.shared_bytes != u64::MAX {
            self.limits.shared_bytes = self.limits.shared_bytes.saturating_sub(bytes);
        }
    }

    fn resize(&mut self, slot: &Slot, old: u64, new: u64) -> Result<(), Error> {
        if old > new {
            self.release(old - new);
        }
        let u = &mut self.usage;
        let l = self.limits;
        if new > old {
            let delta = new - old;
            if delta > l.shared_bytes.saturating_sub(u.total_bytes) {
                return self.reject();
            }
            match slot {
                Slot::Queued(_) | Slot::Active
                    if delta
                        > l.admission_bytes
                            .saturating_sub(u.active_bytes)
                            .saturating_sub(u.queued_bytes) =>
                {
                    return self.reject();
                }
                Slot::Response if delta > l.retained_bytes.saturating_sub(u.retained_bytes) => {
                    return self.reject();
                }
                Slot::Cache if self.guarded => return self.reject(),
                _ => (),
            }
        }
        u.total_bytes = u.total_bytes - old + new;
        u.peak_bytes = u.peak_bytes.max(u.total_bytes);
        let charged = u.bytes(slot);
        *charged = *charged - old + new;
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
            Slot::Active => {
                u.active -= 1;
                self.rt.0.resume.notify_one();
                u.wake_next();
            }
            Slot::Queued(waiter) => {
                u.queue.retain(|entry| !Arc::ptr_eq(entry, waiter));
                u.abandoned = u.abandoned.saturating_add(1);
                u.wake_next();
            }
            _ => (),
        }
    }
}

impl Controller {
    fn acquire(&self, slot: Slot, bytes: u64) -> Result<Permit, Error> {
        let mut s = self.state();
        if (matches!(slot, Slot::Connection)
            && s.usage.connections >= s.limits.accepted_connections)
            || (matches!(slot, Slot::Fetch) && s.usage.fetches >= s.limits.outbound)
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
        self.acquire(
            Slot::Connection,
            if self.0.mode == Mode::ForceMax {
                4096
            } else {
                0
            },
        )
    }
    pub fn retain(&self, bytes: usize) -> Result<Permit, Error> {
        self.acquire(Slot::Response, bytes as u64)
    }
    pub fn cache(&self, bytes: usize) -> Result<Permit, Error> {
        self.acquire(Slot::Cache, bytes as u64)
    }

    fn enqueue(&self, bytes: u64) -> Result<Permit, Error> {
        let mut s = self.state();
        if s.usage.queue.len() as u64 >= s.limits.queued
            || (self.0.mode != Mode::ForceMax
                && s.usage.active + s.usage.queue.len() as u64 >= s.limits.active)
        {
            return s.reject();
        }
        let slot = if s.can_start() && s.usage.queue.is_empty() {
            Slot::Active
        } else {
            Slot::Queued(Arc::new(Notify::new()))
        };
        s.resize(&slot, 0, bytes)?;
        if let Slot::Queued(waiter) = &slot {
            s.usage.queue.push_back(waiter.clone());
        } else {
            s.usage.active += 1;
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
        cancel.check()?;
        let minimum = if self.0.mode == Mode::ForceMax {
            METADATA
        } else {
            1
        };
        let bytes = minimum.max(bytes as u64);
        let mut permit = self.enqueue(bytes)?;
        if let Slot::Queued(waiter) = &permit.slot {
            loop {
                let cancelled = cancel.0.event.notified();
                cancel.check()?;
                {
                    let mut s = self.state();
                    if s.can_start()
                        && s.usage
                            .queue
                            .front()
                            .is_some_and(|x| Arc::ptr_eq(x, waiter))
                    {
                        let u = &mut s.usage;
                        u.queue.pop_front();
                        u.queued_bytes -= bytes;
                        u.active_bytes += bytes;
                        u.active += 1;
                        if s.can_start() {
                            s.usage.wake_next()
                        }
                        break;
                    }
                }
                tokio::select! {
                    _ = waiter.notified() => (),
                    _ = cancelled => return Err(Error::Cancelled),
                    _ = tokio::time::sleep_until(cancel.0.deadline.into()) => return Err(Error::Deadline),
                }
            }
            permit.slot = Slot::Active;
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
    rt: Controller,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut state = self.rt.state();
        state.usage.resuming += 1;
        while state.usage.active - state.usage.waiting_io >= state.limits.cpu {
            state = self
                .rt
                .0
                .resume
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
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
    let rt = CURRENT.with_borrow_mut(|ctx| {
        let ctx = ctx.as_mut().filter(|ctx| !ctx.waiting)?;
        ctx.waiting = true;
        Some(ctx.rt.clone())
    });
    let _waiting = rt.map(|rt| {
        let mut state = rt.state();
        state.usage.waiting_io += 1;
        rt.0.resume.notify_one();
        state.usage.wake_next();
        drop(state);
        Waiting { rt }
    });
    wait()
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

pub fn fetch() -> Result<Fetch, &'static str> {
    if cancelled() {
        return Err("request cancelled");
    }
    CURRENT.with_borrow(|ctx| {
        ctx.as_ref()
            .map(|ctx| ctx.rt.acquire(Slot::Fetch, 0))
            .transpose()
            .map(Fetch)
            .map_err(|_| "outbound capacity exhausted")
    })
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
