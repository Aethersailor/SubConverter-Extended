//! Bounded request admission, resource discovery and runtime pressure control.
#![deny(unsafe_code)]

mod admission;
mod budget;
mod controller;
mod probe;

pub use admission::{
    CancelOnDrop, Cancellation, Error, Fetch, Job, Permit, cancellation, cancelled, download_wait,
    fetch, keep, wait_for_io, working,
};
pub use budget::{Budget, Envelope, Events, FORMULA_REVISION};
pub use controller::{Controller, Monitor};
pub use probe::probe;
