//! Messages for people, on stderr or in a log file.

use std::fmt::Display;
use std::io::Write;

// Only a running tunnel writes a log file, and Windows cannot run one yet.
#[cfg(unix)]
mod file;
#[cfg(unix)]
mod timestamp;

#[cfg(unix)]
pub use file::write_to;

/// Writes a line. Unlike `eprintln!`, it does not panic when nobody reads stderr any more, because
/// a lost log line must not stop the tunnel.
pub fn line(message: impl Display) {
    #[cfg(unix)]
    if file::append_line(&message) {
        return;
    }
    let _ = writeln!(std::io::stderr(), "{message}");
}
