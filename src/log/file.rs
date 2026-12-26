use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow};

use super::timestamp::Timestamp;

const OWNER_ONLY: u32 = 0o600;
/// The file is renamed to `<name>.1` at this size, so at most twice as much is kept.
const MAX_SIZE: u64 = 5 * 1024 * 1024;

static LOG_FILE: OnceLock<Mutex<LogFile>> = OnceLock::new();

/// Sends all further lines to a file instead of stderr.
pub fn write_to(path: PathBuf) -> Result<()> {
    let file = LogFile::open(path)?;
    LOG_FILE.set(Mutex::new(file)).map_err(|_| anyhow!("the log file is already set"))
}

/// Returns false if no log file was chosen.
pub fn append_line(message: &impl Display) -> bool {
    let Some(file) = LOG_FILE.get() else { return false };
    let line = format!("{} {message}\n", Timestamp(SystemTime::now()));
    file.lock().unwrap_or_else(PoisonError::into_inner).append(&line);
    true
}

pub struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
    max_size: u64,
}

impl LogFile {
    pub fn open(path: PathBuf) -> Result<Self> {
        Self::with_max_size(path, MAX_SIZE)
    }

    fn with_max_size(path: PathBuf, max_size: u64) -> Result<Self> {
        let file = open_for_append(&path).with_context(|| format!("cannot open {}", path.display()))?;
        let size = file.metadata()?.len();
        Ok(Self { path, file, size, max_size })
    }

    /// A full disk must not stop the tunnel, so errors only lose the line.
    pub fn append(&mut self, line: &str) {
        let length = line.len() as u64;
        if self.size > 0 && self.size + length > self.max_size {
            self.start_new_file();
        }
        if self.file.write_all(line.as_bytes()).is_ok() {
            self.size += length;
        }
    }

    fn start_new_file(&mut self) {
        let mut old_path = self.path.clone().into_os_string();
        old_path.push(".1");
        if fs::rename(&self.path, old_path).is_ok()
            && let Ok(file) = open_for_append(&self.path)
        {
            self.file = file;
            self.size = 0;
        }
    }
}

fn open_for_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).mode(OWNER_ONLY).open(path)
}

#[cfg(test)]
mod tests;
