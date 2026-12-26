//! Looks up host names on separate threads, because the system's resolver may block for a long time.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::endpoint::HostName;

pub type LookupResult = io::Result<Vec<SocketAddr>>;
pub type Lookup = Arc<dyn Fn(&HostName) -> LookupResult + Send + Sync>;

const FIRST_RETRY_DELAY: Duration = Duration::from_secs(1);
const LONGEST_RETRY_DELAY: Duration = Duration::from_secs(60);
/// A peer that stays silent does not cause lookups more often than this.
const MIN_INTERVAL_AFTER_SUCCESS: Duration = Duration::from_secs(10);

pub fn system_lookup() -> Lookup {
    Arc::new(|name| (name.host.as_str(), name.port).to_socket_addrs().map(Iterator::collect))
}

/// Repeated lookups of one name. At most one of them runs at a time.
pub struct NameLookup {
    pub name: HostName,
    lookup: Lookup,
    running: Option<Receiver<LookupResult>>,
    next_start: Option<Instant>,
    last_success: Option<Instant>,
    retry_delay: Duration,
}

impl NameLookup {
    /// The first lookup is due at once.
    pub fn new(name: HostName, lookup: Lookup) -> Self {
        Self {
            name,
            lookup,
            running: None,
            next_start: Some(Instant::now()),
            last_success: None,
            retry_delay: FIRST_RETRY_DELAY,
        }
    }

    /// Asks for a new lookup, unless one is already running or planned.
    pub fn request(&mut self, now: Instant) {
        if self.running.is_none() && self.next_start.is_none() {
            let earliest = self.last_success.map_or(now, |success| success + MIN_INTERVAL_AFTER_SUCCESS);
            self.next_start = Some(earliest.max(now));
        }
    }

    /// Asks for a lookup without the usual pause, for example after the network may have changed.
    pub fn request_now(&mut self, now: Instant) {
        if self.running.is_none() {
            self.next_start = Some(now);
        }
    }

    /// Starts a lookup that is due and returns the result of one that finished. Never blocks.
    pub fn poll(&mut self, now: Instant) -> Option<LookupResult> {
        if self.running.is_none() && self.next_start.is_some_and(|start| start <= now) {
            self.next_start = None;
            if let Err(error) = self.start() {
                return Some(Err(error));
            }
        }
        let result = match self.running.as_ref()?.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err(io::Error::other("the lookup stopped unexpectedly")),
        };
        self.running = None;
        Some(result)
    }

    pub fn note_success(&mut self, now: Instant) {
        self.last_success = Some(now);
        self.retry_delay = FIRST_RETRY_DELAY;
    }

    /// Plans another lookup and returns how long it will wait.
    pub fn retry_later(&mut self, now: Instant) -> Duration {
        let delay = self.retry_delay;
        self.next_start = Some(now + delay);
        self.retry_delay = (delay * 2).min(LONGEST_RETRY_DELAY);
        delay
    }

    fn start(&mut self) -> io::Result<()> {
        let (sender, receiver) = sync_channel(1);
        let (lookup, name) = (Arc::clone(&self.lookup), self.name.clone());
        thread::Builder::new().name("lookup".into()).spawn(move || {
            // Nobody listens any more if the tunnel stopped meanwhile.
            let _ = sender.send(lookup(&name));
        })?;
        self.running = Some(receiver);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
