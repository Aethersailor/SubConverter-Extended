//! Windows does not have RLIMIT_NOFILE or cgroup PIDs. The v7 budget
//! uses its per-CPU descriptor fallback. A rate-limited Job cannot expose
//! its parent rate, so that case must not be marked complete.
use super::{Envelope, constrain};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    mem::{size_of, size_of_val},
    ptr::null_mut,
};
use windows_sys::Win32::System::{
    JobObjects::*,
    ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
    SystemInformation::{GROUP_AFFINITY, GlobalMemoryStatusEx, MEMORYSTATUSEX},
    Threading::*,
};

fn stack_size() -> Option<u64> {
    // PE32 and PE32+ place SizeOfStackReserve 72 bytes into the optional
    // header. Read the executable file instead of dereferencing the image.
    let mut file = File::open(std::env::current_exe().ok()?).ok()?;
    let mut dos = [0; 64];
    file.read_exact(&mut dos).ok()?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let offset = u32::from_le_bytes(dos[60..64].try_into().ok()?);
    file.seek(SeekFrom::Start(u64::from(offset))).ok()?;
    let mut header = [0; 104];
    file.read_exact(&mut header).ok()?;
    if &header[..4] != b"PE\0\0" {
        return None;
    }
    match u16::from_le_bytes(header[24..26].try_into().ok()?) {
        0x20b => Some(u64::from_le_bytes(header[96..104].try_into().ok()?)),
        0x10b => Some(u32::from_le_bytes(header[96..100].try_into().ok()?) as u64),
        _ => None,
    }
}

fn affinity(e: &mut Envelope, in_job: bool) -> Option<u64> {
    // SAFETY: the pseudo-handle is valid throughout this process. All
    // lengths use the units required by the API (elements, except for
    // QueryInformationJobObject, which accepts a byte count).
    unsafe {
        let process = GetCurrentProcess();
        let mut affinity = 0;
        let mut system = 0;
        if GetProcessAffinityMask(process, &mut affinity, &mut system) == 0 || affinity == 0 {
            return None;
        }
        e.affinity_cpus = u64::from(affinity.count_ones());
        let groups = GetActiveProcessorGroupCount();
        let all = u64::from(GetActiveProcessorCount(u16::MAX));
        if groups == 0 || all == 0 {
            return None;
        }
        let mut count = groups;
        let mut ids = vec![0u16; groups as usize];
        if GetProcessGroupAffinity(process, &mut count, ids.as_mut_ptr()) == 0
            || count == 0
            || count > groups
        {
            return None;
        }
        if count > 1 && affinity == system {
            e.affinity_cpus = ids[..count as usize]
                .iter()
                .map(|&group| u64::from(GetActiveProcessorCount(group)))
                .sum();
        }
        let mut selected = vec![0u32; all as usize];
        let mut n = 0;
        if GetProcessDefaultCpuSets(
            process,
            selected.as_mut_ptr(),
            selected.len() as u32,
            &mut n,
        ) == 0
            || n as usize > selected.len()
        {
            return None;
        }
        e.cpuset_cpus = u64::from(n);
        constrain(&mut e.affinity_cpus, e.cpuset_cpus);
        if in_job {
            let mut masks = vec![GROUP_AFFINITY::default(); groups as usize];
            let bytes = size_of_val(&masks[..]) as u32;
            let mut written = 0;
            if QueryInformationJobObject(
                null_mut(),
                JobObjectGroupInformationEx,
                masks.as_mut_ptr().cast(),
                bytes,
                &mut written,
            ) == 0
                || written == 0
                || written > bytes
                || !(written as usize).is_multiple_of(size_of::<GROUP_AFFINITY>())
            {
                return None;
            }
            let count = written as usize / size_of::<GROUP_AFFINITY>();
            let allowed = masks[..count]
                .iter()
                .map(|item| u64::from(item.Mask.count_ones()))
                .sum();
            constrain(&mut e.affinity_cpus, allowed);
        }
        Some(all)
    }
}

pub(super) fn read(e: &mut Envelope) -> Option<()> {
    e.cgroup_scope_known = true;
    e.native_thread_stack_bytes = stack_size()?;
    // SAFETY: all output records are initialized, have the documented
    // layout for the selected query class, and are passed with their
    // own byte sizes. No handles or pointers escape this function.
    unsafe {
        let mut status = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut status) == 0 || status.ullTotalPhys < status.ullAvailPhys {
            return None;
        }
        e.host_total_memory_bytes = status.ullTotalPhys;
        e.host_available_memory_bytes = status.ullAvailPhys;
        e.memory_current_bytes = status.ullTotalPhys - status.ullAvailPhys;
        let mut job = 0;
        if IsProcessInJob(GetCurrentProcess(), null_mut(), &mut job) == 0 {
            return None;
        }
        let all = affinity(e, job != 0)?;
        if e.affinity_cpus == 0 || e.native_thread_stack_bytes == 0 {
            return None;
        }
        if job == 0 {
            return Some(());
        }

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        if QueryInformationJobObject(
            null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut limits).cast(),
            size_of_val(&limits) as u32,
            null_mut(),
        ) == 0
        {
            return None;
        }
        let flags = limits.BasicLimitInformation.LimitFlags;
        let mut remaining = u64::MAX;
        if flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0 {
            let mut process = PROCESS_MEMORY_COUNTERS_EX {
                cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
                ..Default::default()
            };
            if K32GetProcessMemoryInfo(GetCurrentProcess(), (&raw mut process).cast(), process.cb)
                == 0
            {
                return None;
            }
            let limit = limits.ProcessMemoryLimit as u64;
            if limit == 0 {
                return None;
            }
            remaining = limit.saturating_sub(process.PrivateUsage as u64);
            constrain(&mut e.memory_max_bytes, limit);
            e.memory_peak_bytes = process.PeakPagefileUsage as u64;
        }
        if flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
            let mut usage = JOBOBJECT_LIMIT_VIOLATION_INFORMATION::default();
            if QueryInformationJobObject(
                null_mut(),
                JobObjectLimitViolationInformation,
                (&raw mut usage).cast(),
                size_of_val(&usage) as u32,
                null_mut(),
            ) == 0
            {
                return None;
            }
            let limit = limits.JobMemoryLimit as u64;
            if limit == 0 || usage.JobMemory == 0 {
                return None;
            }
            remaining = remaining.min(limit.saturating_sub(usage.JobMemory));
            constrain(&mut e.memory_max_bytes, limit);
            e.memory_peak_bytes = e.memory_peak_bytes.max(limits.PeakJobMemoryUsed as u64);
        }
        if e.memory_max_bytes != 0 {
            e.memory_current_bytes = e.memory_max_bytes - remaining
        }

        let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
        if QueryInformationJobObject(
            null_mut(),
            JobObjectCpuRateControlInformation,
            (&raw mut cpu).cast(),
            size_of_val(&cpu) as u32,
            null_mut(),
        ) == 0
        {
            return None;
        }
        let flags = cpu.ControlFlags;
        if flags & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE != 0
            && flags & JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED == 0
        {
            let mut rate = cpu.Anonymous.CpuRate;
            if flags & JOB_OBJECT_CPU_RATE_CONTROL_MIN_MAX_RATE != 0 {
                rate >>= 16
            }
            if (1..=10000).contains(&rate) {
                e.cpu_quota_millis = (all * u64::from(rate) + 5) / 10
            }
            return None;
        }
    }
    Some(())
}
