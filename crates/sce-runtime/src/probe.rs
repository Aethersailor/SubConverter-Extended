use crate::Envelope;

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) use linux::release_idle_pages;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

pub fn probe() -> Envelope {
    let mut e = Envelope {
        resolver_threads_per_transfer: 1,
        ..Envelope::default()
    };
    #[cfg(target_os = "linux")]
    {
        e.complete = linux::read(&mut e).is_some();
    }
    #[cfg(windows)]
    {
        e.complete = windows::read(&mut e).is_some();
    }
    let fallback = || std::thread::available_parallelism().map_or(1, |n| n.get() as u64) * 1000;
    e.effective_cpu_millis = [
        e.affinity_cpus * 1000,
        e.cpuset_cpus * 1000,
        e.cpu_quota_millis,
    ]
    .into_iter()
    .filter(|v| *v != 0)
    .min()
    .unwrap_or_else(fallback)
    .max(1000);
    e
}

#[cfg(any(windows, target_os = "linux"))]
fn constrain(current: &mut u64, limit: u64) {
    if limit != 0 && (*current == 0 || limit < *current) {
        *current = limit
    }
}
