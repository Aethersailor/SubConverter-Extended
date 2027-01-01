use std::{
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr,
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_UNABLE_TO_REMOVE_REPLACED,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_READ_ATTRIBUTES, GetFileInformationByHandle, ReplaceFileW,
    },
    System::{
        Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE, SetConsoleCtrlHandler, SetStdHandle,
        },
        JobObjects::*,
        Threading::GetCurrentProcess,
    },
};

/// Snapshot a single-link output so a concurrent replacement or edit can
/// be detected before publishing the newly generated file.
#[derive(PartialEq, Eq)]
pub struct FileIdentity {
    volume: u32,
    index: (u32, u32),
    size: (u32, u32),
    modified: (u32, u32),
}

impl FileIdentity {
    pub fn read(path: &Path) -> io::Result<Self> {
        let file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: file holds the open handle and info is writable for the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.nNumberOfLinks != 1 {
            return Err(io::Error::other("output has multiple links"));
        }
        Ok(Self {
            volume: info.dwVolumeSerialNumber,
            index: (info.nFileIndexHigh, info.nFileIndexLow),
            size: (info.nFileSizeHigh, info.nFileSizeLow),
            modified: (
                info.ftLastWriteTime.dwHighDateTime,
                info.ftLastWriteTime.dwLowDateTime,
            ),
        })
    }

    /// ReplaceFileW retains the previous target's ACL and named streams.
    pub fn replace(self, path: &Path, temporary: &Path) -> io::Result<()> {
        let wide = |path: &Path| -> io::Result<Vec<u16>> {
            let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
            if name.contains(&0) {
                return Err(io::Error::other("invalid output path"));
            }
            name.push(0);
            Ok(name)
        };
        let target = wide(path)?;
        let source = wide(temporary)?;
        let mut retries = 19;
        loop {
            if Self::read(path)? != self {
                return Err(io::Error::other("output changed"));
            }
            // SAFETY: both names are NUL-terminated and remain alive. No
            // optional backup, exclusion list or reserved data is supplied.
            if unsafe {
                ReplaceFileW(
                    target.as_ptr(),
                    source.as_ptr(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    ptr::null(),
                )
            } != 0
            {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            // Only retry failures that leave both names intact.
            if retries == 0
                || !matches!(
                    err.raw_os_error().map(|code| code as u32),
                    Some(
                        ERROR_SHARING_VIOLATION
                            | ERROR_ACCESS_DENIED
                            | ERROR_UNABLE_TO_REMOVE_REPLACED
                    )
                )
            {
                return Err(err);
            }
            retries -= 1;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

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
