//! Time source, injectable so rate limits, TTLs and cookies can be tested
//! deterministically.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync + 'static {
    /// Monotonic time since an arbitrary fixed point.
    fn monotonic(&self) -> Duration;
    /// Wall-clock seconds since the Unix epoch.
    fn unix_secs(&self) -> u64;
}

pub type SharedClock = Arc<dyn Clock>;

/// The real clock.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub fn shared() -> SharedClock {
        Arc::new(SystemClock {
            start: Instant::now(),
        })
    }
}

impl Clock for SystemClock {
    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }

    fn unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// A clock that only moves when told to. Wall time follows monotonic time.
#[derive(Default)]
pub struct MockClock {
    mono_nanos: AtomicU64,
    /// Wall-clock seconds at monotonic time zero.
    unix_base: AtomicU64,
}

impl MockClock {
    pub fn new(unix_secs: u64) -> Arc<MockClock> {
        Arc::new(MockClock {
            mono_nanos: AtomicU64::new(0),
            unix_base: AtomicU64::new(unix_secs),
        })
    }

    pub fn advance(&self, d: Duration) {
        self.mono_nanos
            .fetch_add(d.as_nanos() as u64, Ordering::SeqCst);
    }

    /// Jump the wall clock without moving monotonic time.
    pub fn set_unix(&self, secs: u64) {
        let elapsed = self.monotonic().as_secs();
        self.unix_base
            .store(secs.wrapping_sub(elapsed), Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.mono_nanos.load(Ordering::SeqCst))
    }

    fn unix_secs(&self) -> u64 {
        self.unix_base
            .load(Ordering::SeqCst)
            .wrapping_add(self.monotonic().as_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_advances_both() {
        let c = MockClock::new(1000);
        c.advance(Duration::from_millis(600));
        assert_eq!(c.unix_secs(), 1000);
        c.advance(Duration::from_millis(600));
        assert_eq!(c.unix_secs(), 1001);
        assert_eq!(c.monotonic(), Duration::from_millis(1200));
        c.advance(Duration::from_secs(10));
        assert_eq!(c.unix_secs(), 1011);
        c.set_unix(5000);
        assert_eq!(c.unix_secs(), 5000);
        c.advance(Duration::from_secs(1));
        assert_eq!(c.unix_secs(), 5001);
    }
}
