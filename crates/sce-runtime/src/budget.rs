//! All capacities are u64, including on 32-bit OpenWrt. Per-object limits
//! additionally have to fit the target's address space and curl's long.
use serde::Serialize;

pub(crate) const MIB: u64 = 1024 * 1024;
pub(crate) const METADATA: u64 = 64 * 1024;
pub const FORMULA_REVISION: &str = "force-max-v7";

#[derive(Default, Debug, Clone, Copy, Serialize)]
pub struct Envelope {
    pub affinity_cpus: u64,
    pub cpuset_cpus: u64,
    pub cpu_quota_millis: u64,
    pub effective_cpu_millis: u64,
    pub memory_current_bytes: u64,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub host_total_memory_bytes: u64,
    pub host_available_memory_bytes: u64,
    pub memory_peak_bytes: u64,
    pub swap_current_bytes: u64,
    pub nofile_soft: u64,
    pub nofile_hard: u64,
    pub open_fds: u64,
    pub pids_current: u64,
    pub pids_max: u64,
    pub self_threads: u64,
    pub native_thread_stack_bytes: u64,
    pub resolver_threads_per_transfer: u64,
    pub cgroup_scope_known: bool,
    pub complete: bool,
    pub events: Option<Events>,
    pub memory_events_supported: bool,
    pub cpu_psi_some_milli_percent: Option<u64>,
    pub cpu_psi_full_milli_percent: Option<u64>,
    pub memory_psi_some_milli_percent: Option<u64>,
    pub memory_psi_full_milli_percent: Option<u64>,
    pub io_psi_some_milli_percent: Option<u64>,
}

#[derive(Default, Debug, Clone, Copy, Serialize)]
pub struct Events {
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
    pub sock_throttled: u64,
}

impl Envelope {
    pub fn memory_boundary(&self) -> u64 {
        [self.memory_high_bytes, self.memory_max_bytes]
            .into_iter()
            .filter(|v| *v != 0)
            .min()
            .unwrap_or(self.host_total_memory_bytes)
    }

    pub fn headroom(&self) -> u64 {
        let used = self.memory_current_bytes;
        if used == 0 {
            return 0;
        }
        let remaining = match self.memory_boundary() {
            0 => u64::MAX - used,
            b => b.saturating_sub(used),
        };
        remaining.min(self.host_available_memory_bytes)
    }

    pub fn fingerprint(&self) -> String {
        let material = format!(
            "{}:{}:{}:{}:{}:{}:{}",
            self.affinity_cpus,
            self.cpuset_cpus,
            self.cpu_quota_millis,
            if self.memory_max_bytes != 0 {
                self.memory_max_bytes
            } else {
                self.host_total_memory_bytes
            },
            self.memory_high_bytes,
            self.pids_max,
            self.nofile_soft
        );
        let value = material.bytes().fold(1469598103934665603u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(1099511628211)
        });
        format!("{value:016x}")
    }
}

/// Distinct admission ceilings draw on one shared balance. No allocation is
/// made for potential future connections, waiters or downloads.
#[derive(Default, Debug, Clone, Copy, Serialize)]
pub struct Budget {
    pub formula_revision: &'static str,
    pub compute_workers: u64,
    pub blocking_workers: u64,
    pub io_runners: u64,
    pub active_flows: u64,
    pub active_owners: u64,
    pub inbound_connections: u64,
    pub control_connections: u64,
    pub accepted_connections: u64,
    pub outbound_active: u64,
    pub outbound_open: u64,
    pub outbound_idle_cache: u64,
    pub transport_queue_entries: u64,
    pub owner_queue_entries: u64,
    pub flow_queue_entries: u64,
    pub blocking_io_queue_entries: u64,
    pub quickjs_queue_entries: u64,
    pub quickjs_stack_bytes_per_worker: u64,
    pub shared_memory_bytes: u64,
    pub memory_capacity_bytes: u64,
    pub startup_memory_bytes: u64,
    pub memory_headroom_bytes: u64,
    pub reserved_memory_bytes: u64,
    pub reserved_fds: u64,
    pub reserved_pids: u64,
    pub resolver_thread_budget: u64,
    pub thread_budget_total: u64,
}

impl Budget {
    /// Keep the historical v7 projection separate from the running limits.
    /// All byte ceilings in that projection refer to the same shared balance.
    pub(crate) fn dashboard(
        result: Result<Self, &'static str>,
        used: u64,
        peak: u64,
    ) -> serde_json::Value {
        let b = result.unwrap_or_default();
        let mut value = serde_json::json!(b);
        let shared = b.shared_memory_bytes;
        for field in [
            "transport_queue_bytes",
            "owner_queue_bytes",
            "flow_queue_bytes",
            "blocking_io_queue_bytes",
            "retained_response_bytes",
            "fetch_bytes",
            "cache_bytes",
            "working_memory_bytes",
            "transport_active_bytes",
            "owner_active_bytes",
            "quickjs_queue_bytes",
            "quickjs_heap_bytes_per_worker",
        ] {
            value[field] = shared.into();
        }
        value["formula_revision"] = FORMULA_REVISION.into();
        value["valid"] = result.is_ok().into();
        value["validation_error"] = result.err().unwrap_or_default().into();
        value["applied"] = false.into();
        value["compute_permits"] = b.compute_workers.into();
        value["handler_permits"] = b.compute_workers.into();
        value["quickjs_workers"] = b.compute_workers.into();
        value["outbound_per_host"] = b.outbound_active.into();
        value["memory_budget_total"] = b.memory_headroom_bytes.into();
        value["shared_memory_used"] = used.into();
        value["shared_memory_peak"] = peak.into();
        value["shared_memory_active_limit"] = 0.into();
        value["handler_stack_bytes"] = 0.into();
        value["fixed_threads"] = if result.is_ok() { 7 } else { 0 }.into();
        value
    }

    pub fn calculate(e: &Envelope) -> Result<Self, &'static str> {
        if !e.cgroup_scope_known {
            return Err("unknown_cgroup_scope");
        }
        if !e.complete || e.affinity_cpus == 0 || e.effective_cpu_millis == 0 {
            return Err("incomplete_resource_envelope");
        }
        let cpu = e.effective_cpu_millis.div_ceil(1000);
        if e.resolver_threads_per_transfer != 0 && e.native_thread_stack_bytes == 0 {
            return Err("resolver_stack_unknown");
        }
        let overflow = "integer_overflow";
        let fd_limit = if e.nofile_soft == 0 {
            cpu.checked_mul(64).ok_or(overflow)?.max(1024)
        } else {
            e.nofile_soft
        };
        let reserved_fds = (fd_limit / 2).min(64 + cpu * 4);
        let fds = fd_limit
            .saturating_sub(e.open_fds)
            .saturating_sub(reserved_fds);
        if fds < 2 {
            return Err("nofile_exhausted");
        }
        if e.memory_current_bytes == 0 {
            return Err("memory_current_unavailable");
        }
        let headroom = e.headroom();
        if headroom == 0 {
            return Err("memory_headroom_exhausted");
        }
        if headroom < 8 * MIB {
            return Err("memory_headroom_too_small");
        }
        let reserve = (headroom / 8).min(cpu.checked_mul(8 * MIB).ok_or(overflow)?);
        let shared = headroom - reserve;
        let pids = if e.pids_max == 0 {
            u64::MAX
        } else {
            e.pids_max.saturating_sub(e.pids_current)
        };
        let transfer_bytes = e
            .resolver_threads_per_transfer
            .checked_mul(e.native_thread_stack_bytes)
            .and_then(|n| n.checked_add(MIB))
            .ok_or(overflow)?;
        let desired = (headroom / transfer_bytes).max(1);
        let open = (desired * 2).min(fds / 2);
        let inbound_fds = fds - open;
        if inbound_fds <= 1 {
            return Err("insufficient_accepted_connection_fds");
        }
        if open < 2 || inbound_fds < 5 {
            return Err("insufficient_connection_fds");
        }

        // The v7 pools have 3 compute, 2 IO, 7 fixed, max(4, compute)
        // transient threads and at least one transfer. Search monotonically
        // to avoid a linear walk on a large or malformed envelope.
        let threads = |n: u64| 3 * n + 2 * n.div_ceil(4) + 7 + n.max(4);
        let (mut lo, mut hi) = (0, cpu);
        while lo < hi {
            let n = lo + (hi - lo).div_ceil(2);
            let fits = threads(n)
                .checked_add(e.resolver_threads_per_transfer)
                .is_some_and(|t| t <= pids)
                && (n / 2).max(1) <= inbound_fds - 4;
            if fits { lo = n } else { hi = n - 1 }
        }
        if lo == 0 {
            return Err("pids_exhausted");
        }
        let control = (lo / 2).max(1);
        let inbound = (headroom / METADATA).min(inbound_fds - control);
        let mut active = (open / 2).min(desired);
        let flow_limit = ((inbound - 2) / 2).min(shared / (MIB / 2));
        // A conversion waiting on I/O holds an owner and a download thread.
        // Account for their stacks separately from the resolver: dividing
        // the transfer count by three charges the resolver stack three times.
        let rust_stack = std::env::var("RUST_MIN_STACK")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2 * MIB)
            .max(2 * MIB);
        let per_worker = transfer_bytes.saturating_add(rust_stack.saturating_mul(2));
        let worker_pids = 2u64.saturating_add(e.resolver_threads_per_transfer);
        let blocking_workers = active
            .min(flow_limit)
            .min(shared / per_worker)
            .min((pids - threads(lo)) / worker_pids)
            .max(1);
        // The original compute pools already cover one pair per CPU.
        // Deduct extra pairs before sharing the remaining PIDs with DNS.
        let native_threads = threads(lo) + 2 * blocking_workers.saturating_sub(lo);
        if let Some(slots) = (pids - native_threads).checked_div(e.resolver_threads_per_transfer) {
            active = active.min(slots);
        }
        let resolver = active * e.resolver_threads_per_transfer;
        let flows = active.min(flow_limit);
        let owners = flows.min(shared / MIB);
        let js_stack = MIB.min(reserve / lo);
        if js_stack == 0 {
            return Err("invalid_quickjs_budget");
        }
        Ok(Self {
            formula_revision: FORMULA_REVISION,
            compute_workers: lo,
            blocking_workers,
            io_runners: lo.div_ceil(4),
            active_flows: flows,
            active_owners: owners,
            inbound_connections: inbound,
            control_connections: control,
            accepted_connections: inbound + control,
            outbound_active: active,
            outbound_open: open,
            outbound_idle_cache: open - active,
            transport_queue_entries: fds.min(shared / 4096),
            owner_queue_entries: shared / METADATA,
            flow_queue_entries: shared / (16 * 1024),
            blocking_io_queue_entries: shared / METADATA,
            quickjs_queue_entries: shared / (256 * 1024),
            quickjs_stack_bytes_per_worker: js_stack,
            shared_memory_bytes: shared,
            memory_capacity_bytes: e.memory_current_bytes + headroom,
            startup_memory_bytes: e.memory_current_bytes,
            memory_headroom_bytes: headroom,
            reserved_memory_bytes: reserve,
            reserved_fds,
            reserved_pids: lo.max(4),
            resolver_thread_budget: resolver,
            thread_budget_total: native_threads + resolver,
        })
    }

    pub fn download_limit(&self) -> usize {
        (self.shared_memory_bytes / 4).min(std::ffi::c_long::MAX as u64) as usize
    }
}
