//! Linux TUN device. The kernel removes the interface and its routes when the file is closed.

use std::ffi::{CStr, c_char};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result};
use nix::libc;

use super::{TunDevice, setup};
use crate::config::Config;

const TUN_CONTROL_FILE: &str = "/dev/net/tun";
/// The kernel replaces `%d` with the first free number.
const DEFAULT_NAME: &str = "culvert%d";

nix::ioctl_readwrite_bad!(attach_interface, libc::TUNSETIFF, libc::ifreq);

pub struct SystemTun {
    file: File,
    name: String,
}

impl SystemTun {
    pub fn create(config: &Config) -> Result<Self> {
        let device = Self::open(config.interface.name.as_deref().unwrap_or(DEFAULT_NAME))
            .context("cannot create a TUN interface (root is needed)")?;
        setup::run_all(&setup::linux_commands(&device.name, config))?;
        Ok(device)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Changes the routes of a running interface to those of a new config.
    pub fn replace_routes(name: &str, previous: &Config, next: &Config) -> Result<()> {
        setup::apply_route_changes(&setup::route_changes(
            name,
            &setup::linux_routed_networks(previous),
            &setup::linux_routed_networks(next),
            setup::linux_route_command,
        ))
    }

    fn open(requested_name: &str) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(TUN_CONTROL_FILE)
            .context(TUN_CONTROL_FILE)?;
        let mut request = interface_request(requested_name);
        // SAFETY: `request` is a valid ifreq that outlives the call.
        unsafe { attach_interface(file.as_raw_fd(), &mut request) }?;
        // SAFETY: the kernel wrote back the final name, which always ends with a zero byte.
        let name = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) }.to_str()?.to_owned();
        Ok(Self { file, name })
    }
}

fn interface_request(name: &str) -> libc::ifreq {
    let mut ifr_name = [0; libc::IFNAMSIZ];
    // The last byte stays zero to end the string.
    for (target, byte) in ifr_name[..libc::IFNAMSIZ - 1].iter_mut().zip(name.bytes()) {
        *target = byte as c_char;
    }
    let ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
    libc::ifreq { ifr_name, ifr_ifru: libc::__c_anonymous_ifr_ifru { ifru_flags } }
}

impl AsFd for SystemTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl TunDevice for SystemTun {
    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buffer)
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        (&self.file).write(packet).map(|_| ())
    }
}
