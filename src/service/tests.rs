use std::os::fd::{FromRawFd, OwnedFd};
use std::ptr::null_mut;

use super::*;

const PATIENCE: Duration = Duration::from_secs(5);

/// The side that a terminal window holds, and the side that its programs use.
fn open_terminal() -> (OwnedFd, OwnedFd) {
    let (mut window, mut program) = (-1, -1);
    // SAFETY: both numbers outlive the call, and null means that nothing else is wanted.
    let result = unsafe { libc::openpty(&mut window, &mut program, null_mut(), null_mut(), null_mut()) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: openpty succeeded, so both are open and belong to nobody else.
    unsafe { (OwnedFd::from_raw_fd(window), OwnedFd::from_raw_fd(program)) }
}

#[test]
fn closed_terminal_window_is_noticed() {
    let (window, program) = open_terminal();
    assert!(program.is_terminal() && !is_hung_up(&program));
    drop(window);
    // Programs that other tests start right now may hold a copy of `window` until they end.
    let deadline = Instant::now() + PATIENCE;
    while !is_hung_up(&program) {
        assert!(Instant::now() < deadline, "the closed window was not noticed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_ignored_signal_is_noticed() {
    assert!(!is_ignored(libc::SIGUSR2));
    // SAFETY: no other test uses this signal.
    unsafe { libc::signal(libc::SIGUSR2, libc::SIG_IGN) };
    assert!(is_ignored(libc::SIGUSR2));
}
