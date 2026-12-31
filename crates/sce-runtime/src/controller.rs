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

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct Limits {
    pub unrestricted: bool,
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
    fn full(mode: Mode, s: &Settings, e: &Envelope) -> Self {
        if mode == Mode::ForceMax {
            // Zero means unset in diagnostics. Admission bypasses every
            // quota instead of turning sentinel values into allocations.
            return Self {
                unrestricted: true,
                ..Self::default()
            };
        }
        let compat = mode == Mode::Compat;
        let hardware = (e.effective_cpu_millis / 1000).max(1);
        let threads = s.max_concurrent_threads.max(1) as u64;
        // Small musl systems spend more CPU competing for the allocator than
        // they save by running parallel conversions. I/O can still overlap.
        let cpu = if compat { 1 } else { hardware.min(threads) };
        let connections = s.max_pending_connections.max(1) as u64;
        let pending = if compat { 2048 } else { connections.min(2048) };
        let mut outbound = if compat {
            hardware.min(threads)
        } else {
            hardware
        } * 16;
        if e.nofile_soft != 0 {
            outbound = outbound.min((e.nofile_soft / 4).max(1))
        }
        // Adaptive CPU permits still scale with load. The configured HTTP
        // worker count bounds both ordinary modes, including jobs in I/O.
        let mut workers = outbound.min(threads);
        if e.pids_max != 0 {
            workers = workers.min(e.pids_max.saturating_sub(e.pids_current) / 3);
        }
        let workers = workers.max(cpu);
        Self {
            unrestricted: false,
            cpu,
            workers,
            active: pending,
            // Match v1's compat socket limit. Idle keep-alive connections
            // share this capacity, independently of the request queue below.
            accepted_connections: if compat {
                connections.max(10_240)
            } else {
                connections
            },
            queued: connections.min(pending),
            outbound,
            admission_bytes: 64 * MIB,
            retained_bytes: if compat { u64::MAX } else { 64 * MIB },
            shared_bytes: u64::MAX,
        }
    }
}

pub(crate) struct State {
    pub dispatch_width: u64,
    pub limits: Limits,
    pub usage: Usage,
    current: Envelope,
    reason: &'static str,
    phase: &'static str,
    events: Option<Events>,
    samples: u64,
    sampled_at: Instant,
    previous_accepted: u64,
    stable: u32,
    idle: u32,
    monitoring: bool,
}

pub(crate) struct Inner {
    pub mode: Mode,
    pub completions: Option<Arc<tokio::sync::Semaphore>>,
    pub resume: Condvar,
    source: &'static str,
    initial: Envelope,
    budget: Result<Budget, &'static str>,
    configured_cpu_cap: usize,
    full: Limits,
    fingerprint: String,
    pin_matched: bool,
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
        // Preserve the old hardware estimate for dashboard consumers only.
        // Missing cgroup information must not prevent a dedicated server starting.
        let budget = Budget::calculate(&e);
        let full = Limits::full(mode, s, &e);
        let mut limits = full;
        let (phase, reason) = match mode {
            Mode::Compat => ("compat", "compat"),
            Mode::Adaptive => {
                limits.cpu = (limits.cpu / 2).max(1);
                ("observe_only", "shadow_controller")
            }
            Mode::ForceMax => ("unrestricted", "dedicated_server"),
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
            completions: (mode == Mode::ForceMax).then(|| {
                Arc::new(tokio::sync::Semaphore::new(
                    e.effective_cpu_millis.div_ceil(1000).max(1) as usize,
                ))
            }),
            resume: Condvar::new(),
            source,
            initial: e,
            budget,
            configured_cpu_cap: s.max_concurrent_threads,
            full,
            pin_matched: pin.is_empty() || (e.complete && *pin == fingerprint),
            fingerprint,
            download: s.max_allowed_download_size,
            state: Mutex::new(State {
                dispatch_width: e.effective_cpu_millis.div_ceil(1000).max(1) * 4,
                limits,
                usage: Usage::default(),
                current: e,
                phase,
                reason,
                events: e.events,
                samples: 0,
                sampled_at: Instant::now(),
                previous_accepted: 0,
                stable: 0,
                idle: 0,
                monitoring: false,
            }),
        })))
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn worker_threads(&self) -> usize {
        self.0.full.cpu.min(8) as usize
    }

    pub fn accepted_connections(&self) -> Option<usize> {
        let limits = self.0.full;
        (!limits.unrestricted).then_some(limits.accepted_connections as usize)
    }

    pub fn blocking_threads(&self) -> usize {
        self.0.full.workers.min(self.0.full.active) as usize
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
        let interval = Duration::from_secs(1);
        let task = thread::Builder::new()
            .name("sce-resource".into())
            .spawn(move || {
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                let mut busy = false;
                while let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(interval) {
                    let active = rt.sample(probe());
                    #[cfg(all(target_os = "linux", target_env = "gnu"))]
                    {
                        // Do this once after a full quiet sample, off the
                        // request path and without the controller mutex.
                        if busy && !active {
                            crate::probe::release_idle_pages();
                        }
                        busy = active;
                    }
                    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
                    let _ = active;
                }
                rt.state().monitoring = false;
            })?;
        s.monitoring = true;
        Ok(Monitor(Some((tx, task))))
    }

    fn sample(&self, e: Envelope) -> bool {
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
        let active = s.usage.active > 0
            || !s.usage.queue.is_empty()
            || s.usage.accepted != s.previous_accepted;
        if self.0.mode == Mode::Adaptive {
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
        active || s.usage.fetches > 0
    }

    pub fn snapshot(&self) -> Value {
        let i = &self.0;
        let s = self.state();
        let e = s.current;
        let peak = s.usage.peak_bytes;
        let used = s.usage.total_bytes;
        let mut value = json!({
            "mode": i.mode.name(), "effective_mode": i.mode.name(), "source": i.source,
            "hardware_fingerprint": i.fingerprint, "hardware_pin_matched": i.pin_matched,
            "hardware_detected": i.initial.complete, "startup_budget_applied": false,
            "formula_revision": FORMULA_REVISION, "configured_cpu_cap":i.configured_cpu_cap,
            "sample_count":s.samples,"sample_age_ms":s.sampled_at.elapsed().as_millis() as u64,
            "dispatch_width":if s.limits.unrestricted {s.dispatch_width} else {s.limits.cpu},
            "controller_state":s.phase,"controller_reason":s.reason,
            "pressure_guarded":false, "pressure_guard_activations":0,
            "pressure_guard_recoveries":0,
            "pressure_guard_repeated_activations":0,
            "freeze_cache_growth":false, "pressure_fallback":s.phase=="pressure_guarded",
            "cache_growth_frozen":false,"cache_guard_generation":0,
            "max_cpu_permits": i.full.cpu, "suggested_cpu_permits":s.limits.cpu,
            "suggested_active_flows":s.limits.active, "suggested_outbound_connections":s.limits.outbound,
            "envelope":s.current, "limits":s.limits, "usage":s.usage, "queued_entries":s.usage.queue.len(),
        });
        drop(s);
        value["calculated_force_max_budget"] = Budget::dashboard(i.budget, used, peak);
        e.add_legacy_fields(&mut value);
        value
    }

    pub fn dashboard(&self, data: &mut Value) {
        data["resource_control"] = self.snapshot();
        let s = self.state();
        s.usage.dashboard(s.limits, data);
        data["outbound_fetch"]["recoverable_retry_limit"] =
            if self.0.mode == Mode::Compat { 1 } else { 3 }.into();
    }

    pub fn log_line(&self) -> String {
        let i = &self.0;
        let e = &i.initial;
        let s = self.state();
        let b = i.budget.ok();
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
            false,
            i.fingerprint,
            limit.active,
            limit.admission_bytes,
            if limit.unrestricted {
                0
            } else {
                b.map_or(0, |v| v.inbound_connections)
            },
            limit.accepted_connections,
            if i.mode == Mode::Compat {
                0
            } else {
                limit.retained_bytes
            },
            i.download,
            if i.download == 0 {
                "unlimited"
            } else {
                "configured"
            },
            FORMULA_REVISION,
            b.is_some()
        )
    }
}

impl Envelope {
    fn add_legacy_fields(&self, value: &mut Value) {
        let e = self;
        let events = e.events.unwrap_or_default();
        let fields = json!({
            "hardware_complete":e.complete,"curve_valid":false,"permits_applied":false,
            "affinity_cpus":e.affinity_cpus,"cpuset_cpus":e.cpuset_cpus,
            "cpu_quota_millis":e.cpu_quota_millis,"effective_cpu_millis":e.effective_cpu_millis,
            "memory_current_bytes":e.memory_current_bytes,"memory_peak_bytes":e.memory_peak_bytes,
            "memory_high_bytes":e.memory_high_bytes,"memory_max_bytes":e.memory_max_bytes,
            "swap_current_bytes":e.swap_current_bytes,"host_total_memory_bytes":e.host_total_memory_bytes,
            "host_available_memory_bytes":e.host_available_memory_bytes,"nofile_soft":e.nofile_soft,
            "open_fds":e.open_fds,"pids_current":e.pids_current,"pids_max":e.pids_max,
            "memory_events_high":events.high,"memory_events_max":events.max,
            "memory_events_oom":events.oom,"memory_events_oom_kill":events.oom_kill,
            "memory_events_sock_throttled":events.sock_throttled,
            "cpu_psi_some_milli_percent":e.cpu_psi_some_milli_percent.unwrap_or_default(),
            "cpu_psi_full_milli_percent":e.cpu_psi_full_milli_percent.unwrap_or_default(),
            "memory_psi_some_milli_percent":e.memory_psi_some_milli_percent.unwrap_or_default(),
            "memory_psi_full_milli_percent":e.memory_psi_full_milli_percent.unwrap_or_default(),
            "io_psi_some_milli_percent":e.io_psi_some_milli_percent.unwrap_or_default(),
            "telemetry_capabilities":{
                "cpu_pressure":e.cpu_psi_some_milli_percent.is_some(),
                "memory_pressure":e.memory_psi_some_milli_percent.is_some(),
                "io_pressure":e.io_psi_some_milli_percent.is_some(),
                "memory_events":e.memory_events_supported,"memory_events_sample_valid":e.events.is_some(),
                "open_fds":e.open_fds > 0,"cgroup_scope_known":e.cgroup_scope_known
            },
            "resource_envelope":{
                "schedulable_cpu_millis":e.effective_cpu_millis,"memory_boundary_bytes":e.memory_boundary(),
                "nofile_soft":e.nofile_soft,"open_fds":e.open_fds,"pids_current":e.pids_current,"pids_max":e.pids_max,
                "http_handler_threads_per_compute":0,"http_handler_control_reserve":0,
                "http_handler_stack_bytes":0,"http_handlers_own_inbound":false,"complete":e.complete
            }
        });
        if let (Some(output), Value::Object(fields)) = (value.as_object_mut(), fields) {
            output.extend(fields);
        }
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
