use crate::{Budget, Envelope, Events, FORMULA_REVISION, admission::Usage, budget::MIB, probe};
use sce_config::{Format, Settings, Source};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard, mpsc},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Compat,
    Adaptive,
    ForceMax,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Compat => "compat",
            Self::Adaptive => "adaptive",
            Self::ForceMax => "force_max",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct Limits {
    pub cpu: u64,
    pub workers: u64,
    pub accepted_connections: u64,
    pub active: u64,
    pub queued: u64,
    pub outbound: u64,
    pub admission_bytes: u64,
    pub retained_bytes: u64,
    pub shared_bytes: u64,
}

impl Limits {
    fn full(mode: Mode, s: &Settings, e: &Envelope, budget: Option<Budget>) -> Self {
        if let Some(b) = budget {
            return Self {
                cpu: b.compute_workers,
                // Reserve room for the waiting owner, transfer and resolver.
                workers: (b.outbound_active / 3).max(b.compute_workers),
                accepted_connections: b.accepted_connections,
                active: b.active_owners.min(b.active_flows),
                queued: b
                    .owner_queue_entries
                    .min(b.flow_queue_entries)
                    .min(b.transport_queue_entries)
                    .min(b.blocking_io_queue_entries),
                outbound: b.outbound_active,
                admission_bytes: b.shared_memory_bytes,
                retained_bytes: b.shared_memory_bytes,
                shared_bytes: b.shared_memory_bytes,
            };
        }
        let compat = mode == Mode::Compat;
        let mut cpu = (e.effective_cpu_millis / 1000).max(1);
        if compat {
            cpu = cpu.min(s.max_concurrent_threads.max(1) as u64)
        }
        let connections = s.max_pending_connections.max(1) as u64;
        let pending = if compat { 2048 } else { connections.min(2048) };
        let mut outbound = cpu * 16;
        if e.nofile_soft != 0 {
            outbound = outbound.min((e.nofile_soft / 4).max(1))
        }
        let mut workers = outbound;
        if compat {
            workers = workers.min(s.max_concurrent_threads as u64);
        }
        if e.pids_max != 0 {
            workers = workers.min(e.pids_max.saturating_sub(e.pids_current) / 3);
        }
        Self {
            cpu,
            workers: workers.max(cpu),
            active: pending,
            accepted_connections: connections,
            queued: pending,
            outbound,
            admission_bytes: 64 * MIB,
            retained_bytes: if compat { u64::MAX } else { 64 * MIB },
            shared_bytes: u64::MAX,
        }
    }

    fn guard(self, observed: Option<Budget>) -> Self {
        let halve = |v: u64| (v / 2).max(1);
        let mut reduced = Self {
            cpu: halve(self.cpu),
            workers: halve(self.workers),
            active: halve(self.active),
            outbound: halve(self.outbound),
            admission_bytes: halve(self.admission_bytes),
            retained_bytes: halve(self.retained_bytes),
            ..self
        };
        if let Some(b) = observed {
            reduced.cpu = reduced.cpu.min(b.compute_workers);
            reduced.workers = reduced
                .workers
                .min((b.outbound_active / 3).max(b.compute_workers));
            reduced.active = reduced.active.min(b.active_owners);
            reduced.outbound = reduced.outbound.min(b.outbound_active);
            reduced.admission_bytes = reduced.admission_bytes.min(b.shared_memory_bytes);
            reduced.retained_bytes = reduced.retained_bytes.min(b.shared_memory_bytes);
            reduced.accepted_connections = reduced.accepted_connections.min(b.accepted_connections);
        }
        reduced
    }
}

pub(crate) struct State {
    pub limits: Limits,
    pub usage: Usage,
    pub guarded: bool,
    current: Envelope,
    reason: &'static str,
    phase: &'static str,
    events: Option<Events>,
    samples: u64,
    sampled_at: Instant,
    previous_accepted: u64,
    stable: u32,
    idle: u32,
    activations: u64,
    recoveries: u64,
    monitoring: bool,
}

pub(crate) struct Inner {
    pub mode: Mode,
    pub resume: Condvar,
    source: &'static str,
    initial: Envelope,
    budget: Option<Budget>,
    full: Limits,
    fingerprint: String,
    pin_matched: bool,
    derived: bool,
    download: usize,
    state: Mutex<State>,
}

#[derive(Clone)]
pub struct Controller(pub(crate) Arc<Inner>);

/// Dropping this guard wakes and joins the sampler, including during shutdown.
pub struct Monitor(Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>);

impl Drop for Monitor {
    fn drop(&mut self) {
        if let Some((stop, handle)) = self.0.take() {
            let _ = stop.send(());
            let _ = handle.join();
        }
    }
}

fn download(s: &mut Settings, budget: Option<Budget>) -> Result<bool, String> {
    let Some(b) = budget else { return Ok(false) };
    if s.max_allowed_download_size > b.download_limit() {
        return Err("maximum download size exceeds force_max capacity".into());
    }
    let derived = s.max_allowed_download_size == 0;
    if derived {
        s.max_allowed_download_size = b.download_limit()
    }
    Ok(derived)
}

impl Controller {
    pub fn new(s: &mut Settings) -> Result<Self, String> {
        Self::with_envelope(s, probe())
    }

    fn with_envelope(s: &mut Settings, e: Envelope) -> Result<Self, String> {
        let mode = match s.resource_control.as_str() {
            "compat" => Mode::Compat,
            "adaptive" => Mode::Adaptive,
            "force_max" => Mode::ForceMax,
            _ => return Err("invalid advanced.resource_control".into()),
        };
        let budget = if mode == Mode::ForceMax {
            if !e.complete {
                return Err("force_max resource envelope is incomplete; restart under a fully observable CPU, memory, PID, and file-limit scope".into());
            }
            Some(
                Budget::calculate(&e)
                    .map_err(|msg| format!("force_max budget is invalid: {msg}"))?,
            )
        } else {
            None
        };
        let derived = download(s, budget)?;
        let full = Limits::full(mode, s, &e, budget);
        let mut limits = full;
        let (phase, reason) = match mode {
            Mode::Compat => ("compat", "compat"),
            Mode::Adaptive => {
                limits.cpu = (limits.cpu / 2).max(1);
                ("observe_only", "shadow_controller")
            }
            Mode::ForceMax => ("max_ready_static", "hardware_limits"),
        };
        let fingerprint = e.fingerprint();
        let pin = &s.force_max_curve_fingerprint;
        let source = match s.resource_control_source {
            Source::Default => "builtin-default",
            Source::Environment => "environment",
            Source::File(Format::Ini) => "file:ini",
            Source::File(Format::Yaml) => "file:yaml",
            Source::File(Format::Toml) => "file:toml",
            Source::ReloadRetained => "reload-retained",
        };
        Ok(Self(Arc::new(Inner {
            mode,
            resume: Condvar::new(),
            source,
            initial: e,
            budget,
            full,
            pin_matched: pin.is_empty() || (e.complete && *pin == fingerprint),
            fingerprint,
            derived,
            download: s.max_allowed_download_size,
            state: Mutex::new(State {
                limits,
                usage: Usage::default(),
                guarded: false,
                current: e,
                phase,
                reason,
                events: e.events,
                samples: 0,
                sampled_at: Instant::now(),
                previous_accepted: 0,
                stable: 0,
                idle: 0,
                activations: 0,
                recoveries: 0,
                monitoring: false,
            }),
        })))
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reload keeps the startup budget, including after temporary pressure.
    pub fn validate_download(&self, s: &mut Settings) -> Result<(), String> {
        download(s, self.0.budget).map(|_| ())
    }

    pub fn worker_threads(&self) -> usize {
        self.0
            .budget
            .map_or_else(|| self.0.full.cpu.min(8), |b| b.io_runners) as usize
    }

    pub fn blocking_threads(&self) -> usize {
        self.0.full.workers.min(self.0.full.active) as usize
    }

    pub fn cache_growth_frozen(&self) -> bool {
        self.state().guarded
    }

    pub fn monitor(&self) -> io::Result<Monitor> {
        if self.0.mode == Mode::Compat {
            return Ok(Monitor(None));
        }
        let mut s = self.state();
        if s.monitoring {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "controller already running",
            ));
        }
        let (tx, rx) = mpsc::channel();
        let rt = self.clone();
        let interval = Duration::from_millis(if self.0.mode == Mode::ForceMax {
            100
        } else {
            1000
        });
        let task = thread::Builder::new()
            .name("sce-resource".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                    // Limit new charges to headroom measured after existing
                    // reservations. Do not count growth during this probe twice.
                    let before = {
                        let s = rt.state();
                        (s.usage.total_bytes, s.usage.released_bytes)
                    };
                    rt.sample(probe(), before);
                }
                rt.state().monitoring = false;
            })?;
        s.monitoring = true;
        Ok(Monitor(Some((tx, task))))
    }

    fn sample(&self, e: Envelope, before: (u64, u64)) {
        let mut s = self.state();
        let full = self.0.full;
        let used = e.memory_current_bytes;
        let boundary = e.memory_boundary();
        let pressure = boundary > 0 && used >= boundary - boundary / 10;
        let event = if let (Some(previous), Some(now)) = (s.events, e.events) {
            now.increase(previous, self.0.mode == Mode::ForceMax)
        } else {
            None
        };
        let valid =
            used != 0 && boundary != 0 && (!e.memory_events_supported || e.events.is_some());
        if let Some(b) = self.0.budget {
            let danger = event
                .or_else(|| pressure.then_some("memory_near_hard_boundary"))
                .or_else(|| e.shrink(&self.0.initial, &b, s.usage.fetches));
            s.guard(danger, valid && e.complete);
            s.limits = if s.guarded {
                full.guard(Budget::calculate(&e).ok())
            } else {
                full
            };
            let available = e.headroom().saturating_sub(b.reserved_memory_bytes);
            let released = s.usage.released_bytes.wrapping_sub(before.1);
            let existing = before.0.saturating_sub(released);
            s.limits.shared_bytes = full.shared_bytes.min(existing.saturating_add(available));
        } else {
            let active = s.usage.active > 0
                || !s.usage.queue.is_empty()
                || s.usage.accepted != s.previous_accepted;
            let reason = if !valid {
                Some("telemetry_unavailable")
            } else if event.is_some() {
                Some("memory_event")
            } else if pressure {
                Some("memory_pressure")
            } else {
                None
            };
            s.adapt(full.cpu, active, reason);
        }
        if e.events.is_some() {
            s.events = e.events;
        }
        s.current = e;
        s.previous_accepted = s.usage.accepted;
        s.sampled_at = Instant::now();
        s.samples += 1;
        self.0.resume.notify_all();
        s.usage.wake_next();
    }

    pub fn snapshot(&self) -> Value {
        let i = &self.0;
        let s = self.state();
        json!({
            "mode": i.mode.name(), "effective_mode": i.mode.name(), "source": i.source,
            "hardware_fingerprint": i.fingerprint, "hardware_pin_matched": i.pin_matched,
            "hardware_detected": i.initial.complete, "startup_budget_applied": i.budget.is_some(),
            "formula_revision": FORMULA_REVISION, "calculated_force_max_budget":i.budget,
            "sample_count":s.samples,"sample_age_ms":s.sampled_at.elapsed().as_millis() as u64,
            "controller_state":s.phase,"controller_reason":s.reason,
            "pressure_guarded":s.guarded, "pressure_guard_activations":s.activations,
            "pressure_guard_recoveries":s.recoveries,
            "pressure_guard_repeated_activations":s.activations.saturating_sub(1),
            "freeze_cache_growth":s.guarded, "pressure_fallback":s.guarded || s.phase=="pressure_guarded",
            "max_cpu_permits": i.full.cpu, "suggested_cpu_permits":s.limits.cpu,
            "suggested_active_flows":s.limits.active, "suggested_outbound_connections":s.limits.outbound,
            "envelope":s.current, "limits":s.limits, "usage":s.usage, "queued_entries":s.usage.queue.len(),
        })
    }

    pub fn log_line(&self) -> String {
        let i = &self.0;
        let e = &i.initial;
        let s = self.state();
        let b = Budget::calculate(e).ok();
        let limit = s.limits;
        format!(
            concat!(
                "RESOURCE_CONTROL_EFFECTIVE mode={} effective_mode={} source={} state={} reason={}",
                " cpu_millis={} affinity={} cpuset={} quota_millis={} memory_max={} cpu_permits={}",
                " hardware_detected={} hardware_pin_matched={} startup_budget_applied={} hardware={}",
                " admission_entries={} admission_bytes={} inbound_connections={} accepted_connections={}",
                " retained_bytes={} download_limit_bytes={} download_limit_source={} formula_revision={} calculated_budget_valid={}"
            ),
            i.mode.name(),
            i.mode.name(),
            i.source,
            s.phase,
            s.reason,
            e.effective_cpu_millis,
            e.affinity_cpus,
            e.cpuset_cpus,
            e.cpu_quota_millis,
            e.memory_max_bytes,
            limit.cpu,
            e.complete,
            i.pin_matched,
            i.budget.is_some(),
            i.fingerprint,
            limit.active,
            limit.admission_bytes,
            b.map_or(0, |v| v.inbound_connections),
            b.map_or(0, |v| v.accepted_connections),
            if i.mode == Mode::Compat {
                0
            } else {
                limit.retained_bytes
            },
            i.download,
            if i.derived {
                "hardware_budget"
            } else {
                "configured"
            },
            FORMULA_REVISION,
            b.is_some()
        )
    }
}

impl State {
    fn adapt(&mut self, maximum: u64, active: bool, danger: Option<&'static str>) {
        let cpu = &mut self.limits.cpu;
        if let Some(reason) = danger {
            *cpu = cpu.saturating_sub((*cpu / 4).max(1)).max(1);
            self.idle = 0;
            self.stable = 0;
            self.phase = "pressure_guarded";
            self.reason = reason;
        } else if active && *cpu < maximum {
            self.idle = 0;
            self.stable += 1;
            if self.stable >= 2 {
                *cpu += 1;
                self.stable = 0
            }
            self.phase = "recovering";
            self.reason = "stable_throughput";
        } else {
            self.stable = 0;
            if active {
                self.idle = 0
            } else {
                self.idle = self.idle.saturating_add(1)
            }
            if self.idle >= 30 && *cpu > 1 {
                *cpu -= 1;
                self.idle = 0
            }
            (self.phase, self.reason) = if *cpu < maximum {
                ("idle_reduced", "adaptive_idle")
            } else if active {
                ("max_ready", "hardware_limit_active")
            } else {
                ("max_ready", "hardware_limit_idle")
            };
        }
    }

    fn guard(&mut self, danger: Option<&'static str>, valid: bool) {
        if let Some(reason) = danger {
            if self.phase != "pressure_guarded" {
                self.activations += 1
            }
            self.stable = 0;
            self.guarded = true;
            self.phase = "pressure_guarded";
            self.reason = reason;
        } else if self.guarded && valid && self.stable < 2 {
            self.stable += 1;
            self.phase = "recovery_confirm";
            self.reason = "hard_pressure_clear_confirm";
        } else {
            self.reason = if !valid {
                "telemetry_unavailable_full"
            } else if self.guarded {
                "hard_pressure_recovered"
            } else {
                "hardware_limit"
            };
            if self.guarded {
                self.recoveries += 1
            }
            self.guarded = false;
            self.phase = "max_ready";
            self.stable = 0;
        }
    }
}

impl Events {
    fn increase(self, old: Self, include_sockets: bool) -> Option<&'static str> {
        if self.oom_kill > old.oom_kill {
            Some("memory_oom_kill_event")
        } else if self.oom > old.oom {
            Some("memory_oom_event")
        } else if self.max > old.max {
            Some("memory_max_event")
        } else if self.high > old.high {
            Some("memory_high_event")
        } else if include_sockets && self.sock_throttled > old.sock_throttled {
            Some("memory_sock_throttled_event")
        } else {
            None
        }
    }
}

impl Envelope {
    fn shrink(&self, initial: &Self, b: &Budget, fetches: u64) -> Option<&'static str> {
        let boundary = self.memory_boundary();
        if boundary != 0 && boundary < initial.memory_boundary() {
            return Some("memory_limit_shrink");
        }
        if self.nofile_soft != 0 {
            if self.nofile_soft < initial.nofile_soft {
                return Some("nofile_limit_shrink");
            }
            if self.open_fds >= self.nofile_soft.saturating_sub(b.reserved_fds) {
                return Some("nofile_headroom_exhausted");
            }
        }
        if self.pids_max != 0 && self.pids_current != 0 {
            if initial.pids_max != 0 && self.pids_max < initial.pids_max {
                return Some("pids_limit_shrink");
            }
            let active = fetches.min(self.self_threads.saturating_sub(initial.self_threads));
            let reserve = b.reserved_pids + b.resolver_thread_budget.saturating_sub(active);
            if self.pids_max.saturating_sub(self.pids_current) < reserve {
                return Some("pids_headroom_exhausted");
            }
        }
        (self.effective_cpu_millis < initial.effective_cpu_millis).then_some("cpu_limit_shrink")
    }
}
