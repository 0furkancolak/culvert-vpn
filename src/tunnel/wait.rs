use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use crate::status::server::StatusServer;

pub struct Ready {
    pub device: bool,
    pub socket: bool,
    pub status: bool,
}

pub fn wait_until_readable(
    device: &impl AsFd,
    socket: &UdpSocket,
    status: Option<&StatusServer>,
    timeout: Duration,
) -> Result<Ready> {
    let watch = |file| PollFd::new(file, PollFlags::POLLIN);
    let mut waiting = vec![watch(device.as_fd()), watch(socket.as_fd())];
    waiting.extend(status.map(|server| watch(server.as_fd())));
    let timeout = PollTimeout::try_from(timeout).context("timeout is too long")?;
    match poll(&mut waiting, timeout) {
        Ok(_) | Err(Errno::EINTR) => {}
        Err(error) => return Err(error).context("cannot wait for packets"),
    }
    let mut ready = waiting.iter().map(is_ready);
    let mut next = || ready.next().unwrap_or(false);
    Ok(Ready { device: next(), socket: next(), status: next() })
}

/// Error flags count as ready too: the read that follows reports the error itself.
fn is_ready(entry: &PollFd) -> bool {
    entry.revents().is_none_or(|events| !events.is_empty())
}
