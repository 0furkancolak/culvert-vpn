use std::fmt::Display;
use std::io::Write;

/// Writes a line to stderr. Unlike `eprintln!`, it does not panic when nobody reads stderr any
/// more, because a lost log line must not stop the tunnel.
pub fn line(message: impl Display) {
    let _ = writeln!(std::io::stderr(), "{message}");
}
