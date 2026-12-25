//! macOS `utun` device. The kernel removes the interface when the socket is closed.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use anyhow::{Context, Error, Result};
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::libc;
use nix::sys::socket::{
    AddressFamily, SockFlag, SockProtocol, SockType, SysControlAddr, connect, getsockopt, socket, sockopt,
};
use nix::sys::uio::{readv, writev};

use super::{TunDevice, setup};
use crate::config::Config;

const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
const NAME_PREFIX: &str = "utun";
/// Unit zero asks the kernel for the first free number; unit N + 1 asks for `utunN`.
const ANY_UNIT: u32 = 0;
/// Every packet on the socket starts with its address family as a big-endian number.
const FAMILY_HEADER_LENGTH: usize = 4;
const IPV6_VERSION: u8 = 6;

pub struct SystemTun {
    socket: OwnedFd,
    name: String,
}

impl SystemTun {
    pub fn create(config: &Config) -> Result<Self> {
        let unit = config.interface.name.as_deref().map_or(Ok(ANY_UNIT), unit_from_name)?;
        let device = Self::open(unit).map_err(explain_open_error)?;
        setup::run_all(&setup::macos_commands(&device.name, config))?;
        // An early return drops the device, which removes the interface and its routes.
        let networks: Vec<_> = config.allowed_networks().collect();
        setup::macos_route_checks(&device.name, &networks).iter().try_for_each(setup::RouteCheck::run)?;
        Ok(device)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Changes the routes of a running interface to those of a new config.
    pub fn replace_routes(name: &str, previous: &Config, next: &Config) -> Result<()> {
        let previous: Vec<_> = previous.allowed_networks().collect();
        let next: Vec<_> = next.allowed_networks().collect();
        let changes = setup::route_changes(name, &previous, &next, setup::macos_route_command);
        setup::apply_route_changes(&changes)?;
        let added: Vec<_> = next.into_iter().filter(|network| !previous.contains(network)).collect();
        setup::macos_route_checks(name, &added)
            .iter()
            .try_for_each(setup::RouteCheck::run)
            .inspect_err(|_| setup::undo_route_changes(&changes))
    }

    fn open(unit: u32) -> Result<Self> {
        let socket =
            socket(AddressFamily::System, SockType::Datagram, SockFlag::empty(), SockProtocol::KextControl)?;
        fcntl(&socket, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        let address = SysControlAddr::from_name(socket.as_raw_fd(), UTUN_CONTROL_NAME, unit)?;
        connect(socket.as_raw_fd(), &address)?;
        fcntl(&socket, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        let name = getsockopt(&socket, sockopt::UtunIfname)?.into_string()?;
        Ok(Self { socket, name })
    }
}

fn unit_from_name(name: &str) -> Result<u32> {
    name.strip_prefix(NAME_PREFIX)
        .and_then(|number| number.parse::<u32>().ok())
        .and_then(|number| number.checked_add(1))
        .context("on macOS the interface name must be utun followed by a number, or left out")
}

fn explain_open_error(error: Error) -> Error {
    let explanation = match error.downcast_ref() {
        Some(Errno::EPERM) => "cannot create a utun interface (root is needed)",
        Some(Errno::EBUSY) => "cannot create a utun interface (another program already uses this name)",
        _ => "cannot create a utun interface",
    };
    error.context(explanation)
}

fn family_header(packet: &[u8]) -> [u8; FAMILY_HEADER_LENGTH] {
    let is_ipv6 = packet.first().is_some_and(|byte| byte >> 4 == IPV6_VERSION);
    let family = if is_ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    family.to_be_bytes()
}

impl AsFd for SystemTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl TunDevice for SystemTun {
    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut header = [0; FAMILY_HEADER_LENGTH];
        let length = readv(&self.socket, &mut [IoSliceMut::new(&mut header), IoSliceMut::new(buffer)])?;
        Ok(length.saturating_sub(FAMILY_HEADER_LENGTH))
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        writev(&self.socket, &[IoSlice::new(&family_header(packet)), IoSlice::new(packet)])?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "macos/tests.rs"]
mod tests;
