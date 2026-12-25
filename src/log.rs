//! Messages for people, on stderr or in a log file.

use std::fmt::Display;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use anyhow::{Result, anyhow};

mod file;
mod timestamp;

use file::LogFile;
use timestamp::Timestamp;

static LOG_FILE: OnceLock<Mutex<LogFile>> = OnceLock::new();

/// Sends all further lines to a file instead of stderr.
pub fn write_to(path: PathBuf) -> Result<()> {
    let file = LogFile::open(path)?;
    LOG_FILE.set(Mutex::new(file)).map_err(|_| anyhow!("the log file is already set"))
}

/// Writes a line. Unlike `eprintln!`, it does not panic when nobody reads stderr any more, because
/// a lost log line must not stop the tunnel.
pub fn line(message: impl Display) {
    match LOG_FILE.get() {
        Some(file) => {
            let line = format!("{} {message}\n", Timestamp(SystemTime::now()));
            file.lock().unwrap_or_else(PoisonError::into_inner).append(&line);
        }
        None => {
            let _ = writeln!(std::io::stderr(), "{message}");
        }
    }
}
