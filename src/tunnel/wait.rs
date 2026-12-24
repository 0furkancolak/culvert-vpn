use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::time::Duration;

use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

pub struct Ready {
    pub device: bool,
    pub socket: bool,
}

pub fn wait_until_readable(device: &impl AsFd, socket: &UdpSocket, timeout: Duration) -> Result<Ready> {
    let mut waiting =
        [PollFd::new(device.as_fd(), PollFlags::POLLIN), PollFd::new(socket.as_fd(), PollFlags::POLLIN)];
    let timeout = PollTimeout::try_from(timeout).context("timeout is too long")?;
    match poll(&mut waiting, timeout) {
        Ok(_) => {
            // Error flags count as ready too: the read that follows reports the error itself.
            let [device, socket] =
                waiting.map(|entry| entry.revents().is_none_or(|events| !events.is_empty()));
            Ok(Ready { device, socket })
        }
        Err(Errno::EINTR) => Ok(Ready { device: false, socket: false }),
        Err(error) => Err(error).context("cannot wait for packets"),
    }
}
