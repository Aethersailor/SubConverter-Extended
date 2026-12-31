//! Only preferences supply executable code. No request or imported node field
//! is ever concatenated into JS source. Each run owns its engine and task queue.
#![forbid(unsafe_code)]

mod cron;
mod files;
mod host;
mod http;
mod node;

use rquickjs::{Array, Coerced, Context, Ctx, Function, Runtime, Value, context::EvalOptions};
use sce_config::Settings;
use sce_core::Node;
use sce_runtime::Cancellation;
use std::{
    borrow::Cow,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub use cron::Schedule;

type Route = (String, String, String);
#[derive(Clone, Copy)]
pub struct Host {
    /// The same trusted loader and proxy policy used by the application.
    pub load: fn(&Settings, &str, Instant) -> Result<String, &'static str>,
    pub route: fn(&Settings, &str, Option<&str>) -> Result<Route, &'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Deadline,
    Cancelled,
    Script,
}

const MIB: usize = 1024 * 1024;
const HEAP: usize = 8 * MIB;
const THREAD_STACK: usize = 2 * MIB;
const JS_STACK: usize = 512 * 1024;
const MAX_RUN: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Limits {
    deadline: Instant,
    cancel: Option<Cancellation>,
    max_transfer: usize,
}

impl Limits {
    fn new(s: &Settings, deadline: Instant) -> Self {
        Self {
            deadline,
            cancel: sce_runtime::cancellation(),
            max_transfer: match s.max_allowed_download_size {
                0 => HEAP,
                n => n.min(HEAP),
            },
        }
    }

    fn check(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline {
            Err(Error::Deadline)
        } else if let Some(cancel) = &self.cancel {
            cancel.check().map_err(|e| match e {
                sce_runtime::Error::Deadline => Error::Deadline,
                _ => Error::Cancelled,
            })
        } else {
            Ok(())
        }
    }
}

pub fn enabled(s: &Settings) -> bool {
    s.document
        .boolean("common", "enable_filter", false)
        .unwrap_or(false)
        && s.document
            .get("common", "filter_script")
            .is_some_and(|v| !v.is_empty())
}

fn configured<'a>(
    s: &'a Settings,
    section: &str,
    key: &str,
    limits: &Limits,
) -> Result<Cow<'a, str>, Error> {
    limits.check()?;
    let value = s.document.get(section, key).ok_or(Error::Script)?;
    if let Some(path) = value.strip_prefix("path:") {
        files::read(&s.root, path, false, HEAP)
            .map(Cow::Owned)
            .ok_or(Error::Script)
    } else {
        Ok(Cow::Borrowed(value))
    }
}

pub fn filter(
    s: &Settings,
    nodes: &mut Vec<Node>,
    deadline: Instant,
    host: Host,
    mihomo: bool,
) -> Result<(), Error> {
    // Preserve v1's opt-in for compat/adaptive, including when the setting
    // is absent. Waking dormant filters on upgrade can silently remove nodes.
    let active = s.resource_control == "force_max"
        || s.document
            .boolean("advanced", "script_clean_context", false)
            .unwrap_or(false);
    if !enabled(s) || !active {
        return Ok(());
    }
    let limits = Limits::new(s, deadline.min(Instant::now() + MAX_RUN));
    let source = configured(s, "common", "filter_script", &limits)?;
    let removed = execute(s, Some(host), limits, &source, |ctx, limits| {
        let filter: Function = ctx.eval("filter")?;
        let mut removed = Vec::<bool>::with_capacity(nodes.len());
        node::visit(ctx, nodes, mihomo, limits, |_, value| {
            let Coerced(drop) = filter.call((value,))?;
            removed.push(drop);
            Ok(())
        })?;
        Ok(removed)
    })?;
    // dev uses remove_if: truthy removes the node. Commit only if the entire
    // pass succeeded, so cancellation cannot leave a partially filtered list.
    let mut matches = removed.into_iter();
    nodes.retain(|_| !matches.next().unwrap_or_default());
    Ok(())
}

/// Compute an entire permutation in a fresh engine without installing host APIs.
/// Neither a failed comparison nor a script modifying its arguments touches the input.
pub fn sort(
    s: &Settings,
    nodes: &mut [Node],
    deadline: Instant,
    mihomo: bool,
) -> Result<(), Error> {
    if nodes.len() < 2 {
        return Ok(());
    }
    let limits = Limits::new(s, deadline.min(Instant::now() + MAX_RUN));
    let source = configured(s, "node_pref", "sort_script", &limits)?;
    let mut destinations = execute(s, None, limits, &source, |ctx, limits| {
        let compare: Function = ctx.eval("compare")?;
        let sort: Function = ctx.eval(concat!("(", include_str!("sort.js"), ")"))?;
        let values = Array::new(ctx.clone())?;
        node::visit(ctx, nodes, mihomo, limits, |i, value| values.set(i, value))?;
        let order: Array = sort.call((values, compare))?;
        // Trust neither the length nor the contents of a JS-supplied array.
        let invalid = || rquickjs::Error::new_from_js("array", "permutation");
        let len = nodes.len();
        if order.as_object().get::<_, Value>("length")?.as_int() != Some(len as i32) {
            return Err(invalid());
        }
        let mut destinations = vec![usize::MAX; len];
        for to in 0..len {
            let from = order.get::<Value>(to)?.as_int().ok_or_else(invalid)? as usize;
            if from >= len || destinations[from] != usize::MAX {
                return Err(invalid());
            }
            destinations[from] = to;
        }
        Ok(destinations)
    })?;
    for i in 0..nodes.len() {
        while destinations[i] != i {
            let to = destinations[i];
            nodes.swap(i, to);
            destinations.swap(i, to);
        }
    }
    Ok(())
}

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Release);
    }
}

fn execute<T: Send>(
    s: &Settings,
    host: Option<Host>,
    limits: Limits,
    source: &str,
    callback: impl FnOnce(&Ctx<'_>, &Limits) -> rquickjs::Result<T> + Send,
) -> Result<T, Error> {
    limits.check()?;
    if source.len() > HEAP {
        return Err(Error::Capacity);
    }
    let _slot = if s.resource_control == "force_max" {
        None
    } else {
        let slots = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(s.max_concurrent_threads.max(1));
        ACTIVE
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < slots).then_some(n + 1)
            })
            .map_err(|_| Error::Capacity)?;
        Some(Slot)
    };
    let _lease = sce_runtime::working(THREAD_STACK + 3 * HEAP).map_err(|_| Error::Capacity)?;
    // Service synchronous fetches on the caller. It owns the request-local
    // transfer ledger and the immutable settings snapshot. Zero queue capacity
    // prevents a script from enqueuing background work after cancellation.
    let (tx, rx) = mpsc::sync_channel(0);
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("sce-quickjs".into())
            .stack_size(THREAD_STACK)
            .spawn_scoped(scope, || {
                run(source, callback, &limits, &s.root, host.map(|_| tx))
            })
            .map_err(|_| Error::Capacity)?;
        if let Some(host) = host {
            for (req, reply) in rx {
                let _ = reply.send(http::perform(s, host, &limits, req));
            }
        }
        let result = worker.join().map_err(|_| Error::Script)?;
        limits.check()?;
        result
    })
}

fn run<T>(
    source: &str,
    callback: impl FnOnce(&Ctx<'_>, &Limits) -> rquickjs::Result<T>,
    limits: &Limits,
    root: &std::path::Path,
    tx: Option<http::Sender>,
) -> Result<T, Error> {
    limits.check()?;
    let rt = Runtime::new().map_err(|_| Error::Capacity)?;
    rt.set_memory_limit(HEAP);
    rt.set_max_stack_size(JS_STACK);
    let guard = limits.clone();
    rt.set_interrupt_handler(Some(Box::new(move || guard.check().is_err())));
    let context = Context::full(&rt).map_err(|_| Error::Capacity)?;
    context.with(|ctx| {
        let script_error = |err: rquickjs::Error| {
            if matches!(err, rquickjs::Error::Allocation)
                || (err.is_exception()
                    && ctx
                        .catch()
                        .as_exception()
                        .and_then(|e| e.message())
                        .is_some_and(|m| m == "out of memory"))
            {
                Error::Capacity
            } else {
                Error::Script
            }
        };
        let timers = tx
            .map(|tx| host::install(&ctx, root, limits, tx))
            .transpose()
            .map_err(script_error)?;
        let result = (|| {
            let mut options = EvalOptions::default();
            options.strict = false;
            ctx.eval_with_options::<(), _>(source, options)?;
            callback(&ctx, limits)
        })()
        .map_err(script_error);
        // The old runtime drains queued work during cleanup even after a
        // filter exception. A failed timer cannot undo a successful filter.
        if let Some(timers) = timers
            && !matches!(result, Err(Error::Capacity))
        {
            while limits.check().is_ok() {
                if ctx.execute_pending_job() {
                    continue;
                }
                match timers.call::<_, bool>(()).map_err(script_error) {
                    Ok(false) => break,
                    Ok(true) | Err(Error::Script) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        limits.check()?;
        result
    })
}
