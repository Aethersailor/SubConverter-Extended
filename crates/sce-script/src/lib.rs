//! Only preferences supply executable code. No request or imported node field
//! is ever concatenated into JS source. Each run owns its engine and task queue.
#![forbid(unsafe_code)]

mod cron;
mod files;
mod host;
mod http;
mod node;

use rquickjs::{Coerced, Context, Function, Runtime, context::EvalOptions};
use sce_config::Settings;
use sce_core::Node;
use sce_runtime::Cancellation;
use std::{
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
    max_io: usize,
}

impl Limits {
    fn new(s: &Settings, deadline: Instant) -> Self {
        Self {
            deadline,
            cancel: sce_runtime::cancellation(),
            max_io: match s.max_allowed_download_size {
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

pub fn filter(
    s: &Settings,
    nodes: &mut Vec<Node>,
    deadline: Instant,
    host: Host,
    mihomo: bool,
) -> Result<(), Error> {
    // Only force_max lends the converter a context. Legacy compat/adaptive
    // configurations must opt in to creating a clean one.
    if !enabled(s)
        || (s.resource_control != "force_max"
            && !s
                .document
                .boolean("advanced", "script_clean_context", false)
                .unwrap_or(false))
    {
        return Ok(());
    }
    let limits = Limits::new(s, deadline.min(Instant::now() + MAX_RUN));
    limits.check()?;
    let configured = s
        .document
        .get("common", "filter_script")
        .ok_or(Error::Script)?;
    let loaded;
    let source = if let Some(path) = configured.strip_prefix("path:") {
        loaded = files::read(&s.root, path, false, limits.max_io).ok_or(Error::Script)?;
        loaded.as_str()
    } else {
        configured
    };
    let removed = execute(s, host, limits, source, Some((nodes, mihomo)))?;
    // dev uses remove_if: truthy removes the node. Commit only if the entire
    // pass succeeded, so cancellation cannot leave a partially filtered list.
    let mut matches = removed.into_iter();
    nodes.retain(|_| !matches.next().unwrap_or_default());
    Ok(())
}

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Release);
    }
}

fn execute(
    s: &Settings,
    host: Host,
    limits: Limits,
    source: &str,
    input: Option<(&[Node], bool)>,
) -> Result<Vec<bool>, Error> {
    limits.check()?;
    if source.len() > limits.max_io {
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
    let _lease = sce_runtime::working(HEAP + THREAD_STACK + limits.max_io * 2)
        .map_err(|_| Error::Capacity)?;
    // Service synchronous fetches on the caller. It owns the request-local
    // transfer ledger and the immutable settings snapshot. Zero queue capacity
    // prevents a script from enqueuing background work after cancellation.
    let (tx, rx) = mpsc::sync_channel(0);
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("sce-quickjs".into())
            .stack_size(THREAD_STACK)
            .spawn_scoped(scope, || run(source, input, &limits, &s.root, tx))
            .map_err(|_| Error::Capacity)?;
        for (req, reply) in rx {
            let _ = reply.send(http::perform(s, host, &limits, req));
        }
        let result = worker.join().map_err(|_| Error::Script)?;
        limits.check()?;
        result
    })
}

fn run(
    source: &str,
    input: Option<(&[Node], bool)>,
    limits: &Limits,
    root: &std::path::Path,
    tx: http::Sender,
) -> Result<Vec<bool>, Error> {
    limits.check()?;
    let rt = Runtime::new().map_err(|_| Error::Capacity)?;
    rt.set_memory_limit(HEAP);
    rt.set_max_stack_size(JS_STACK);
    let guard = limits.clone();
    rt.set_interrupt_handler(Some(Box::new(move || guard.check().is_err())));
    let context = Context::full(&rt).map_err(|_| Error::Capacity)?;
    let mut removed = Vec::new();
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
        let timers = host::install(&ctx, root, limits, tx).map_err(script_error)?;
        let result = (|| -> rquickjs::Result<()> {
            let mut options = EvalOptions::default();
            options.strict = false;
            ctx.eval_with_options::<(), _>(source, options)?;
            if let Some((nodes, mihomo)) = input {
                let function: Function = ctx.eval("filter")?;
                let mut previous = None;
                let mut id = 0;
                for n in nodes {
                    if limits.check().is_err() {
                        return Ok(());
                    }
                    if previous != Some(n.group) {
                        previous = Some(n.group);
                        id = 0;
                    }
                    let value = node::project(&ctx, n, id, mihomo)?;
                    let Coerced(drop) = function.call((value,))?;
                    removed.push(drop);
                    id += 1;
                }
            }
            Ok(())
        })()
        .map_err(script_error);
        // The old runtime drains queued work during cleanup even after a
        // filter exception. A failed timer cannot undo a successful filter.
        if result != Err(Error::Capacity) {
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
    })?;
    Ok(removed)
}
