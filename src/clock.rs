//! A clock that keeps running while the device sleeps, unlike `std::time::Instant`.

use std::time::Duration;

use nix::time::{ClockId, clock_gettime};

#[cfg(target_os = "linux")]
const SLEEP_AWARE_CLOCK: ClockId = ClockId::CLOCK_BOOTTIME;
#[cfg(target_os = "macos")]
const SLEEP_AWARE_CLOCK: ClockId = ClockId::CLOCK_MONOTONIC;

/// Time since an arbitrary fixed moment.
pub type Clock = Box<dyn Fn() -> Duration + Send>;

pub fn system_clock() -> Clock {
    // The clock always exists on both systems. If it did not, no sleep would ever be noticed.
    Box::new(|| clock_gettime(SLEEP_AWARE_CLOCK).map(Duration::from).unwrap_or_default())
}
