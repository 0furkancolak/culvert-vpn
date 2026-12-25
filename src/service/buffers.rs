//! Room for datagrams that arrive while the tunnel is busy.

use std::net::UdpSocket;

use nix::sys::socket::{setsockopt, sockopt};

/// Measured with TCP at 700 Mbit/s through the tunnel: the usual buffer of about 200 KiB lost
/// thousands of packets in 4 seconds, this one lost none. A larger one was not better.
const RECEIVE_BUFFER_SIZE: usize = 1024 * 1024;

/// The tunnel also works with the usual buffer, so a refusal is not an error.
pub fn enlarge_receive_buffer(socket: &UdpSocket) {
    #[cfg(target_os = "linux")]
    if setsockopt(socket, sockopt::RcvBufForce, &RECEIVE_BUFFER_SIZE).is_ok() {
        return;
    }
    let _ = setsockopt(socket, sockopt::RcvBuf, &RECEIVE_BUFFER_SIZE);
}
