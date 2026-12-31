use super::{Envelope, constrain};
use crate::Events;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[cfg(target_env = "gnu")]
pub(crate) fn release_idle_pages() {
    // SAFETY: glibc's malloc_trim is thread-safe, takes no pointers and
    // releases only unused pages. Never tune global allocator limits here.
    unsafe {
        libc::malloc_trim(0);
    }
}

fn stack_size() -> u64 {
    let mut attr = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
    let mut bytes = 0;
    // SAFETY: pthread_attr_init writes one object. Query and destroy it
    // only after successful initialization, with no concurrent access.
    unsafe {
        if libc::pthread_attr_init(attr.as_mut_ptr()) != 0 {
            return 0;
        }
        let result = libc::pthread_attr_getstacksize(attr.as_ptr(), &mut bytes);
        libc::pthread_attr_destroy(attr.as_mut_ptr());
        if result == 0 { bytes as u64 } else { 0 }
    }
}

fn count_cpus(list: &str) -> Option<u64> {
    let mut n = 0;
    let mut previous = None;
    for item in list.trim().split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let first = first.trim().parse::<u32>().ok()?;
        let last = last.trim().parse::<u32>().ok()?;
        if last < first || previous.is_some_and(|p| first <= p) {
            return None;
        }
        n += u64::from(last - first) + 1;
        previous = Some(last);
    }
    Some(n)
}

fn load(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p).ok()
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.split_whitespace().next())
}

fn number(value: &str) -> Option<u64> {
    value.trim().parse().ok()
}

fn counter(dir: &Path, name: &str) -> Option<u64> {
    number(&load(dir.join(name))?)
}

fn finite(value: &str) -> Option<u64> {
    match value.trim() {
        "max" | "unlimited" => Some(0),
        value => number(value).filter(|n| *n != 0),
    }
}

fn quota(text: &str, period: &str) -> Option<u64> {
    let period = number(period).filter(|n| *n > 0)?;
    match text.trim() {
        "max" | "-1" => Some(0),
        _ => {
            let amount = number(text).filter(|n| *n != 0)?;
            Some(((amount.checked_mul(1000)?.checked_add(period / 2)?) / period).max(1))
        }
    }
}

/// Resolve the membership against the controller mount, including cgroup
/// namespaces whose visible root is different from the host's root.
fn mount(mounts: &str, controller: &str, member: &str) -> Option<(PathBuf, PathBuf)> {
    let member = Path::new(member);
    if !member.is_absolute()
        || member
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    mounts.lines().find_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        let mut fs = right.split_whitespace();
        match (controller, fs.next()?) {
            ("", "cgroup2") => (),
            (name, "cgroup") if fs.nth(1)?.split(',').any(|c| c == name) => (),
            _ => return None,
        }
        let mut fields = left.split_whitespace();
        let root = fields.nth(3)?.replace("\\040", " ");
        let base = PathBuf::from(fields.next()?.replace("\\040", " "));
        let relative = member
            .strip_prefix(root)
            .or_else(|_| member.strip_prefix("/"))
            .ok()?;
        let dir = base.join(relative);
        dir.is_dir().then_some((base, dir))
    })
}

fn psi(dir: Option<&Path>, kind: &str) -> (Option<u64>, Option<u64>) {
    let text = dir
        .and_then(|p| load(p.join(format!("{kind}.pressure"))))
        .or_else(|| load(format!("/proc/pressure/{kind}")))
        .unwrap_or_default();
    let avg = |key| {
        let line = text.lines().find(|s| s.starts_with(key))?;
        let v = field(line.strip_prefix(key)?.trim(), "avg10=")?
            .parse::<f64>()
            .ok()?;
        (0.0..=100.0)
            .contains(&v)
            .then_some((v * 1000.0).round() as u64)
    };
    (avg("some"), avg("full"))
}

fn events(text: &str) -> Option<Events> {
    Some(Events {
        high: number(field(text, "high ")?)?,
        max: number(field(text, "max ")?)?,
        oom: number(field(text, "oom ")?)?,
        oom_kill: number(field(text, "oom_kill ")?)?,
        sock_throttled: field(text, "sock_throttled ").and_then(number).unwrap_or(0),
    })
}

fn memory_limit(text: &str, total: u64) -> Option<u64> {
    let n = finite(text)?;
    Some(if n > total.saturating_mul(16) { 0 } else { n })
}

fn controllers(e: &mut Envelope) -> Option<()> {
    let memberships = load("/proc/self/cgroup")?;
    let mounts = load("/proc/self/mountinfo")?;
    let member = |name: &str| {
        memberships.lines().find_map(|line| {
            let mut parts = line.splitn(3, ':');
            let id = parts.next()?;
            let groups = parts.next()?;
            if (name.is_empty() && id != "0") || !groups.split(',').any(|c| c == name) {
                return None;
            }
            parts.next()
        })
    };
    let unified = member("");
    e.memory_events_supported = unified.is_some() && member("memory").is_none();
    let v2 = unified
        .and_then(|path| mount(&mounts, "", path))
        .map(|(_, dir)| dir);
    if let Some(dir) = v2.as_deref() {
        e.events = load(dir.join("memory.events")).as_deref().and_then(events);
        e.memory_peak_bytes = counter(dir, "memory.peak").unwrap_or(0);
        e.swap_current_bytes = counter(dir, "memory.swap.current").unwrap_or(0);
    }
    (e.cpu_psi_some_milli_percent, e.cpu_psi_full_milli_percent) = psi(v2.as_deref(), "cpu");
    (
        e.memory_psi_some_milli_percent,
        e.memory_psi_full_milli_percent,
    ) = psi(v2.as_deref(), "memory");
    e.io_psi_some_milli_percent = psi(v2.as_deref(), "io").0;
    for name in ["cpu", "cpuset", "memory", "pids"] {
        let legacy = member(name);
        let (base, dir) = match legacy {
            Some(path) => mount(&mounts, name, path)?,
            None => mount(&mounts, "", unified?)?,
        };
        let v1 = legacy.is_some();
        // For hierarchical limits a parent may have less headroom than
        // its child even if its absolute limit is higher.
        let mut remaining = u64::MAX;
        for scope in dir.ancestors().take_while(|p| p.starts_with(&base)) {
            let leaf = scope == dir;
            let read = |file| load(scope.join(file));
            match name {
                "cpu" => {
                    let rate = if v1 {
                        quota(&read("cpu.cfs_quota_us")?, &read("cpu.cfs_period_us")?)?
                    } else if let Some(line) = read("cpu.max") {
                        let (amount, period) = line.trim().split_once(' ')?;
                        quota(amount, period)?
                    } else if !leaf && scope == base && !scope.join("cpu.max").try_exists().ok()? {
                        continue;
                    } else {
                        return None;
                    };
                    constrain(&mut e.cpu_quota_millis, rate);
                }
                "cpuset" => {
                    e.cpuset_cpus = count_cpus(&read(if v1 {
                        "cpuset.cpus"
                    } else {
                        "cpuset.cpus.effective"
                    })?)?;
                    break;
                }
                "memory" => {
                    let (current, max, high) = if v1 {
                        (
                            "memory.usage_in_bytes",
                            "memory.limit_in_bytes",
                            "memory.soft_limit_in_bytes",
                        )
                    } else {
                        ("memory.current", "memory.max", "memory.high")
                    };
                    if !leaf && scope == base && !scope.join(max).try_exists().ok()? {
                        continue;
                    }
                    let used = counter(scope, current)?;
                    let max = memory_limit(&read(max)?, e.host_total_memory_bytes)?;
                    let high = memory_limit(&read(high)?, e.host_total_memory_bytes)?;
                    if leaf {
                        e.memory_current_bytes = used;
                        if v1 {
                            e.swap_current_bytes = counter(scope, "memory.memsw.usage_in_bytes")
                                .unwrap_or(0)
                                .saturating_sub(used);
                        }
                    }
                    constrain(&mut e.memory_max_bytes, max);
                    constrain(&mut e.memory_high_bytes, high);
                    for limit in [max, high] {
                        if limit != 0 {
                            remaining = remaining.min(limit.saturating_sub(used))
                        }
                    }
                }
                "pids" => {
                    if !leaf && scope == base && !scope.join("pids.max").try_exists().ok()? {
                        continue;
                    }
                    let used = counter(scope, "pids.current")?;
                    let limit = finite(&read("pids.max")?)?;
                    if leaf {
                        e.pids_current = used;
                    }
                    if limit != 0 {
                        constrain(&mut e.pids_max, limit);
                        remaining = remaining.min(limit.saturating_sub(used));
                    }
                }
                _ => unreachable!(),
            }
        }
        if name == "memory" && remaining != u64::MAX {
            e.memory_current_bytes = e.memory_boundary().saturating_sub(remaining);
        }
        if name == "pids" && remaining != u64::MAX {
            e.pids_current = e.pids_max.saturating_sub(remaining);
        }
    }
    Some(())
}

pub(super) fn read(e: &mut Envelope) -> Option<()> {
    let status = load("/proc/self/status")?;
    e.affinity_cpus = count_cpus(field(&status, "Cpus_allowed_list:")?)?;
    e.self_threads = number(field(&status, "Threads:")?)?;
    e.native_thread_stack_bytes = stack_size();
    let info = load("/proc/meminfo")?;
    e.host_total_memory_bytes = number(field(&info, "MemTotal:")?)?.checked_mul(1024)?;
    e.host_available_memory_bytes =
        number(field(&info, "MemAvailable:").or_else(|| field(&info, "MemFree:"))?)?
            .checked_mul(1024)?;
    e.memory_current_bytes = e
        .host_total_memory_bytes
        .saturating_sub(e.host_available_memory_bytes);
    let limits = load("/proc/self/limits")?;
    let mut files = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?
        .split_whitespace();
    e.nofile_soft = finite(files.next()?)?;
    e.nofile_hard = finite(files.next()?)?;
    e.open_fds = fs::read_dir("/proc/self/fd")
        .ok()?
        .try_fold(0u64, |count, item| item.ok().map(|_| count + 1))?;
    controllers(e)?;
    e.cgroup_scope_known = true;
    (e.memory_current_bytes != 0
        && e.pids_current != 0
        && e.native_thread_stack_bytes != 0
        && e.host_total_memory_bytes != 0
        && e.self_threads != 0)
        .then_some(())
}
