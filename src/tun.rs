//! Virtual network interfaces.

use std::io;
use std::os::fd::AsFd;

pub mod setup;

#[cfg(target_os = "linux")]
#[path = "tun/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "tun/macos.rs"]
mod platform;

pub use platform::SystemTun;

/// A non-blocking source and sink of IP packets. The file descriptor signals when a packet waits.
pub trait TunDevice: AsFd {
    /// Reads one IP packet and returns its length.
    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn send(&self, packet: &[u8]) -> io::Result<()>;
}
