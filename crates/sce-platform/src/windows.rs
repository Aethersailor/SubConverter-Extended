use std::{fs::File, io, os::windows::io::AsRawHandle, sync::Mutex};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::{
        Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE, SetConsoleCtrlHandler, SetStdHandle,
        },
        JobObjects::*,
        Threading::GetCurrentProcess,
    },
};

/// Keep the selected handle alive while it is installed as process stderr.
pub fn redirect_stderr(file: File) -> io::Result<()> {
    static LOG: Mutex<Option<File>> = Mutex::new(None);
    let mut current = LOG.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: the new handle is valid and the old one is replaced only on success.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, file.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    *current = Some(file);
    Ok(())
}

unsafe extern "system" fn forward_interrupt(event: u32) -> i32 {
    // The service receives the same console event and performs its own drain.
    i32::from(matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT))
}

pub fn forward_console_interrupts() -> io::Result<()> {
    // SAFETY: the handler has static lifetime and accesses no process state.
    if unsafe { SetConsoleCtrlHandler(Some(forward_interrupt), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Join the job before creating any child. The handle must remain open until
/// process termination, when the OS closes it even after TerminateProcess.
pub fn bind_launcher() -> io::Result<()> {
    forward_console_interrupts()?;
    // SAFETY: the non-inheritable job is local, all buffers live through the
    // corresponding calls and the callback accesses no process state.
    unsafe {
        let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        ) == 0
            || AssignProcessToJobObject(handle, GetCurrentProcess()) == 0
        {
            let e = io::Error::last_os_error();
            CloseHandle(handle);
            return Err(e);
        }
    }
    Ok(())
}
