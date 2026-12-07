//! Time source for the detection engine.
//!
//! The engine never reads the wall clock directly. It asks a [`Clock`], so a
//! host can drive it from a simulated or replayed timeline and tests can be
//! deterministic.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Supplies the current time as seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    fn now_unix_secs(&self) -> f64;
}

/// [`Clock`] backed by the operating system's wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }
}

/// Cheaply cloneable handle to a [`Clock`]. Defaults to [`SystemClock`].
#[derive(Clone)]
pub struct SharedClock(Arc<dyn Clock>);

impl SharedClock {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self(clock)
    }

    pub fn now_unix_secs(&self) -> f64 {
        self.0.now_unix_secs()
    }
}

impl Default for SharedClock {
    fn default() -> Self {
        Self(Arc::new(SystemClock))
    }
}

impl fmt::Debug for SharedClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedClock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(f64);
    impl Clock for Fixed {
        fn now_unix_secs(&self) -> f64 {
            self.0
        }
    }

    #[test]
    fn shared_clock_reads_the_injected_source() {
        let clock = SharedClock::new(Arc::new(Fixed(1234.5)));
        assert_eq!(clock.now_unix_secs(), 1234.5);
        assert!(SharedClock::default().now_unix_secs() > 1_600_000_000.0);
    }
}
