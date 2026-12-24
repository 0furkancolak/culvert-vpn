use std::time::Duration;

/// The tunnel looks at the clock several times a second, so a longer gap means the device slept or
/// the program was suspended.
const LONGEST_NORMAL_GAP: Duration = Duration::from_secs(5);

pub struct WakeDetector {
    last_seen: Duration,
}

impl WakeDetector {
    pub fn new(now: Duration) -> Self {
        Self { last_seen: now }
    }

    /// Returns how long the program did not run, if that was unusually long.
    pub fn observe(&mut self, now: Duration) -> Option<Duration> {
        let gap = now.saturating_sub(self.last_seen);
        self.last_seen = now;
        (gap > LONGEST_NORMAL_GAP).then_some(gap)
    }
}

#[cfg(test)]
mod tests;
