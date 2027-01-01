use anyhow::{Result, ensure};
use std::{
    ffi::OsStr,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    process::Command,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{JobObjects::*, Threading::*},
};

pub(super) struct Probe {
    process: OwnedHandle,
    pid: u32,
    job: OwnedHandle,
    service: Option<OwnedHandle>,
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

impl Probe {
    pub(super) fn spawn(command: &Command, work: &Path) -> Result<Self> {
        // v1 discovers preferences beside argv[0] before parsing -f. Keep
        // lpApplicationName on the real image for DLL search, but point
        // argv[0] into the disposable probe directory. These fixed arguments
        // are file names or flags, never user-supplied command-line text.
        let image = wide(command.get_program());
        let work = super::native_path(work)?;
        let cwd = wide(work.as_os_str());
        let argv0 = work.join(crate::state::SERVICE);
        let mut line = Vec::new();
        for arg in std::iter::once(argv0.as_os_str()).chain(command.get_args()) {
            ensure!(
                !arg.encode_wide().any(|c| c == 0 || c == u16::from(b'"'))
                    && !arg.as_encoded_bytes().ends_with(b"\\"),
                "invalid validation argument"
            );
            if !line.is_empty() {
                line.push(u16::from(b' '));
            }
            line.push(u16::from(b'"'));
            line.extend(arg.encode_wide());
            line.push(u16::from(b'"'));
        }
        line.push(0);
        let mut block = Vec::new();
        for (key, value) in command.get_envs() {
            if let Some(value) = value {
                block.extend(key.encode_wide());
                block.push(u16::from(b'='));
                block.extend(wide(value));
            }
        }
        block.push(0);
        // All buffers live through CreateProcessW. Take ownership of each
        // returned handle immediately and resume only after binding the job.
        unsafe {
            let handle = CreateJobObjectW(ptr::null(), ptr::null());
            if handle.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let job = OwnedHandle::from_raw_handle(handle);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let mut startup: STARTUPINFOW = std::mem::zeroed();
            startup.cb = std::mem::size_of_val(&startup) as u32;
            let mut info: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessW(
                image.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                block.as_ptr().cast(),
                cwd.as_ptr(),
                &startup,
                &mut info,
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let process = OwnedHandle::from_raw_handle(info.hProcess);
            let thread = OwnedHandle::from_raw_handle(info.hThread);
            let probe = Self {
                process,
                pid: info.dwProcessId,
                job,
                service: None,
            };
            if AssignProcessToJobObject(handle, info.hProcess) == 0
                || ResumeThread(thread.as_raw_handle()) == u32::MAX
            {
                return Err(io::Error::last_os_error().into());
            }
            Ok(probe)
        }
    }

    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    // The v1 compatibility launcher starts the service as a child. Require
    // the actual reported PID to belong to this probe's private job.
    pub(super) fn owns(&mut self, pid: u32) -> bool {
        if self.pid == pid {
            return true;
        }
        unsafe {
            let process = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            );
            if process.is_null() {
                return false;
            }
            let process = OwnedHandle::from_raw_handle(process);
            let mut member = 0;
            if IsProcessInJob(
                process.as_raw_handle(),
                self.job.as_raw_handle(),
                &mut member,
            ) == 0
                || member == 0
            {
                return false;
            }
            self.service = Some(process);
            true
        }
    }

    pub(super) fn running(&self) -> Result<bool> {
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(io::Error::last_os_error().into()),
        }
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        let process = self.process.as_raw_handle();
        unsafe {
            // The outer launcher can exit before its service releases the
            // validation directory. Stop the private job and wait on the
            // verified child handle as well, before TempDir cleanup.
            let stopped = if self.service.is_some() {
                TerminateJobObject(self.job.as_raw_handle(), 1)
            } else {
                TerminateProcess(process, 1)
            };
            if stopped == 0 {
                return Err(io::Error::last_os_error().into());
            }
            ensure!(
                WaitForSingleObject(process, 20_000) == WAIT_OBJECT_0,
                "validation server shutdown timed out"
            );
            if let Some(service) = &self.service {
                ensure!(
                    WaitForSingleObject(service.as_raw_handle(), 20_000) == WAIT_OBJECT_0,
                    "validation child shutdown timed out"
                );
            }
        }
        Ok(())
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if self.running().unwrap_or(true) {
            let _ = self.stop();
        }
    }
}
