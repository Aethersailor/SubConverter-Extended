//! Platform-specific entry point support.
#[cfg(all(target_os = "linux", target_env = "musl"))]
mod musl;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{bind_launcher, redirect_stderr};
