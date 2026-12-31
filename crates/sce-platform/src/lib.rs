//! Platform-specific entry point support.
#[cfg(all(target_os = "linux", target_env = "musl"))]
mod musl;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{FileIdentity, bind_launcher, forward_console_interrupts, redirect_stderr};
