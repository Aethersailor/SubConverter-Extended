//! Process-local request metrics. Persistent subscription counters live in sce-statistics.
use serde_json::{Value, json};
use std::{
    cell::Cell,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

static ENABLED: AtomicBool = AtomicBool::new(false);

pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// Same power-of-two microsecond buckets as the original Dashboard.
#[derive(Default, Clone, Copy)]
struct Histogram {
    elapsed: Duration,
    buckets: [u64; 32],
}

pub struct Stage(Mutex<Histogram>);
pub struct Timer(&'static Stage, Instant);

impl Timer {
    // Keep one sample across both queue waits, excluding the transfer even
    // when the request times out or disconnects while the timer is paused.
    pub fn pause(&mut self) -> impl Drop + '_ {
        struct Pause<'a>(&'a mut Instant, Instant);
        impl Drop for Pause<'_> {
            fn drop(&mut self) {
                *self.0 += self.1.elapsed();
            }
        }
        Pause(&mut self.1, Instant::now())
    }
}

impl Stage {
    const fn new() -> Self {
        Self(Mutex::new(Histogram {
            elapsed: Duration::ZERO,
            buckets: [0; 32],
        }))
    }

    pub fn start(&'static self) -> Option<Timer> {
        ENABLED
            .load(Ordering::Relaxed)
            .then(|| Timer(self, Instant::now()))
    }

    fn record(&self, elapsed: Duration) {
        let us = elapsed.as_nanos().div_ceil(1000).max(1);
        let bucket = us.next_power_of_two().ilog2().min(31) as usize;
        let mut h = lock(&self.0);
        h.elapsed += elapsed;
        h.buckets[bucket] += 1;
    }

    fn snapshot(&self) -> Value {
        let h = *lock(&self.0);
        let samples = h.buckets.iter().sum::<u64>();
        let percentile = |p: u64| {
            let rank = (samples * p).div_ceil(100).max(1);
            let mut n = 0;
            for (index, count) in h.buckets.iter().enumerate() {
                n += count;
                if n >= rank {
                    return 1u64 << index;
                }
            }
            0
        };
        json!({"samples":samples,"total_microseconds":h.elapsed.as_micros() as u64,
            "p50_microseconds":percentile(50),"p95_microseconds":percentile(95),
            "p99_microseconds":percentile(99)})
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.0.record(self.1.elapsed());
    }
}

static ADMISSION: Stage = Stage::new();
pub static QUEUE: Stage = Stage::new();
pub static FETCH: Stage = Stage::new();
pub static PARSE: Stage = Stage::new();
pub static TEMPLATE: Stage = Stage::new();
pub static RULES: Stage = Stage::new();
pub static SERIALIZE: Stage = Stage::new();
static SEND: Stage = Stage::new();

thread_local! {
    static UPSTREAM: Cell<bool> = const { Cell::new(false) };
}

pub fn upstream_error() {
    UPSTREAM.set(true);
}

#[derive(Default, Clone, Copy)]
pub struct Outcome {
    pub owner: bool,
    pub admitted: bool,
    pub capacity: bool,
    pub upstream: bool,
}

#[derive(Default, Clone, Copy)]
struct Lifecycle {
    completed: u64,
    rejected: u64,
    cancelled: u64,
    deadline: u64,
    failed: u64,
    successful: u64,
    successful_owners: u64,
    admitted: u64,
    shared: u64,
    after_admission: u64,
    user: u64,
    server: u64,
    upstream: u64,
}

static LIFECYCLE: LazyLock<Mutex<Lifecycle>> = LazyLock::new(Default::default);

pub fn work_admitted(shared: bool) {
    if ENABLED.load(Ordering::Relaxed) {
        let mut life = lock(&LIFECYCLE);
        life.admitted += 1;
        life.shared += u64::from(shared);
    }
}

impl Lifecycle {
    fn snapshot(self) -> Value {
        json!({
            "terminal":{"completed":self.completed,"rejected":self.rejected,"cancelled":self.cancelled,
                "deadline_exceeded":self.deadline,"failed":self.failed},
            "failure_attribution":{"none":self.successful,"server":self.server,"user":self.user,
                "client":self.cancelled+self.deadline,"upstream":self.upstream,"capacity":self.rejected},
            "successful_owners":self.successful_owners,"successful_responses":self.successful,
            "work_admitted":self.admitted,"server_capacity_failure_after_admission":self.after_admission,
            "stages":{"admission":ADMISSION.snapshot(),"queue":QUEUE.snapshot(),"fetch":FETCH.snapshot(),
                "parse":PARSE.snapshot(),"template":TEMPLATE.snapshot(),"rules":RULES.snapshot(),
                "serialize":SERIALIZE.snapshot(),"send":SEND.snapshot()}
        })
    }
}

// Hyper may flush the headers and several chunks before it polls the last
// frame. Keep the file permit on the socket through that final flush, even
// when dashboard counters are disabled.
pub struct FileTransfer {
    last_frame: AtomicBool,
    _permit: sce_runtime::Permit,
}

impl FileTransfer {
    pub fn new(permit: sce_runtime::Permit) -> Arc<Self> {
        Arc::new(Self {
            last_frame: AtomicBool::new(false),
            _permit: permit,
        })
    }

    pub fn last_frame(&self) {
        self.last_frame.store(true, Ordering::Release);
    }
}

pub struct Request {
    pending: Option<Arc<Mutex<Option<Report>>>>,
    admission: Option<Duration>,
}

struct Report {
    sending: Instant,
    admission: Option<Duration>,
    code: u16,
    outcome: Outcome,
    file: Option<Arc<FileTransfer>>,
    sent: bool,
}

impl Drop for Report {
    fn drop(&mut self) {
        if !ENABLED.load(Ordering::Relaxed) {
            return;
        }
        SEND.record(self.sending.elapsed());
        if let Some(elapsed) = self.admission {
            ADMISSION.record(elapsed);
        }
        let mut s = lock(&LIFECYCLE);
        if !self.sent {
            s.cancelled += 1;
        } else if self.code == 504 {
            s.deadline += 1;
        } else if self.outcome.capacity {
            s.rejected += 1;
            s.after_admission += u64::from(self.outcome.admitted);
        } else {
            if self.code >= 500 {
                s.failed += 1;
            } else {
                s.completed += 1;
            }
            if self.code < 400 {
                s.successful += 1;
                s.successful_owners += u64::from(self.outcome.owner);
            } else if self.outcome.upstream {
                s.upstream += 1;
            } else if self.code >= 500 {
                s.server += 1;
            } else {
                s.user += 1;
            }
        }
    }
}

impl Request {
    pub fn admit(&mut self, start: Instant) {
        if ENABLED.load(Ordering::Relaxed) {
            self.admission = Some(start.elapsed());
        }
    }

    pub fn send(mut self, code: u16, outcome: Outcome, file: Option<Arc<FileTransfer>>) {
        if let Some(pending) = self.pending.take()
            && (file.is_some() || ENABLED.load(Ordering::Relaxed))
        {
            *lock(&pending) = Some(Report {
                sending: Instant::now(),
                admission: self.admission,
                code,
                outcome,
                file,
                sent: false,
            });
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if self.pending.is_some() && ENABLED.load(Ordering::Relaxed) {
            if let Some(elapsed) = self.admission {
                ADMISSION.record(elapsed);
            }
            lock(&LIFECYCLE).cancelled += 1;
        }
    }
}

pub struct Socket {
    stream: TcpStream,
    pending: Option<Arc<Mutex<Option<Report>>>>,
}

impl Socket {
    pub fn new(stream: TcpStream, static_files: bool) -> (Self, impl Fn() -> Request) {
        let pending = (static_files || ENABLED.load(Ordering::Relaxed)).then(Arc::default);
        let socket = Self {
            stream,
            pending: pending.clone(),
        };
        (socket, move || Request {
            pending: pending.clone(),
            admission: None,
        })
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.stream).poll_flush(cx);
        if flushed.is_ready()
            && let Some(pending) = &self.pending
            && let Some(mut report) = lock(pending).take_if(|report| {
                matches!(flushed, Poll::Ready(Err(_)))
                    || report
                        .file
                        .as_ref()
                        .is_none_or(|file| file.last_frame.load(Ordering::Acquire))
            })
        {
            report.sent = matches!(flushed, Poll::Ready(Ok(())));
        }
        flushed
    }
}

// Register only threads actually executing HTTP work. Tokio can retire an
// idle blocking worker at any time, so never keep a thread or its data alive.
#[derive(Default, Clone, Copy)]
struct Worker {
    active: bool,
    executed: u64,
    cancelled: u64,
    busy: Duration,
}

static WORKERS: Mutex<Vec<Weak<Mutex<Worker>>>> = Mutex::new(Vec::new());
thread_local! {
    static WORKER: Arc<Mutex<Worker>> = {
        let current = Arc::default();
        let mut all = lock(&WORKERS);
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&current));
        current
    };
}

struct Running(Instant);

impl Drop for Running {
    fn drop(&mut self) {
        WORKER.with(|w| {
            let mut worker = lock(w);
            worker.active = false;
            worker.executed += 1;
            worker.cancelled += u64::from(sce_runtime::cancelled());
            worker.busy += self.0.elapsed();
        });
    }
}

pub fn run(f: impl FnOnce() -> crate::server::Reply) -> crate::server::Reply {
    if !ENABLED.load(Ordering::Relaxed) {
        return f();
    }
    UPSTREAM.set(false);
    let _running = Running(Instant::now());
    WORKER.with(|w| lock(w).active = true);
    let mut reply = f();
    reply.outcome.upstream = UPSTREAM.get();
    reply
}

pub fn dashboard(data: &mut Value) {
    let lifecycle = *lock(&LIFECYCLE);
    data["request_lifecycle"] = lifecycle.snapshot();
    let workers: Vec<_> = lock(&WORKERS)
        .iter()
        .filter_map(Weak::upgrade)
        .map(|w| *lock(&w))
        .collect();
    let active = workers.iter().filter(|w| w.active).count();
    let metrics: Vec<_> = workers.iter().map(|w| json!({
        "executed":w.executed,"cancelled":w.cancelled,"busy_nanoseconds":w.busy.as_nanos() as u64,
        "affinity_hits":0
    })).collect();
    let admission = &data["request_admission"];
    data["compute_executor"] = json!({
        "source":"tokio_spawn_blocking","initialized":!workers.is_empty(),"ready":!workers.is_empty(),
        "stopping":false,"workers":workers.len(),"ready_workers":workers.len(),"active_workers":active,
        "idle_workers":workers.len()-active,"queued_entries":admission["waiting_entries"],
        "queued_bytes":admission["waiting_bytes"],"max_queue_entries":admission["max_wait_entries"],
        "max_queue_bytes":admission["max_wait_bytes"],"control_queued_entries":0,"max_control_entries":0,
        "accepted_total":admission["accepted"],"rejected_total":admission["rejected"],
        "cancelled_total":admission["cancelled"],"deadline_total":admission["deadline"],
        "shutdown_total":0,"oldest_queue_age_ms":admission["oldest_wait_ms"],"worker_metrics":metrics
    });
    // Followers and microcache hits enter HTTP service without submitting a
    // second worker job. Only the request counter includes those admissions.
    if let Some(jobs) = data["request_admission"]["accepted"].as_u64() {
        data["request_admission"]["accepted"] = (jobs + lifecycle.shared).into();
    }
    // These C++ facilities have no corresponding lane or coordinator in Rust.
    data["blocking_io_executor"] = json!({
        "available":false,"initialized":false,"ready":false,"stopping":false,"workers":0,
        "active_workers":0,"queued_entries":0,"queued_bytes":0,"max_queue_entries":0,"max_queue_bytes":0
    });
    data["quickjs_lane"] = json!({
        "available":false,"ready":false,"stopping":false,"workers":0,"max_queue_entries":0,
        "max_queue_bytes":0,"heap_bytes_per_worker":0,"stack_bytes_per_worker":0,
        "active":0,"queued_entries":0,"queued_bytes":0,"accepted_total":0,"rejected_total":0
    });
    data["beast_connections"] = json!({
        "available":false,"running":false,"handler_threads":0,"wait_on_connection_capacity":false,
        "accept_paused":false,"active_sessions":0,"accepted_limit":0,"business_sessions":0,
        "reserved_sessions":0,"capacity_503_total":0,"accept_pauses_total":0,"accept_resumes_total":0
    });
    data["httplib_execution"] = json!({
        "available":false,"ready":false,"base_threads":0,"max_threads":0,"max_queued_requests":0,
        "normal_active_handlers":0,"normal_wait_handlers":0,"control_handlers":0
    });
    data["legacy_request_flow"] = json!({
        "available":false,"queued_entries":0,"queued_bytes":0,"active":0,"accepted":0,
        "rejected":0,"cancelled":0,"oldest_queued_age_ms":0
    });
    data["runtime_coordinator"] = json!({
        "available":false,"force_max":false,"prepared":false,"ready":false,"stopping":false,
        "joined":false,"generation":0,"rollback_total":0,"last_failed_stage":"",
        "shutdown_stage":"unavailable","shutdown_deadline_ms":0,"shutdown_elapsed_ms":0,
        "shutdown_deadline_exceeded":false,"reason":"unavailable"
    });
}
