//! Shared plumbing for the fuzz targets: a byte cursor and a settable clock.

use std::sync::atomic::{AtomicU64, Ordering};

use friendorfoe::clock::Clock;

/// Reads structured choices out of raw fuzzer bytes. Runs dry gracefully:
/// once the input is exhausted every read yields zero or empty.
pub struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn byte(&mut self) -> u8 {
        match self.data.split_first() {
            Some((b, rest)) => {
                self.data = rest;
                *b
            }
            None => 0,
        }
    }

    pub fn pick<'t, T: ?Sized>(&mut self, options: &[&'t T]) -> &'t T {
        options[self.byte() as usize % options.len()]
    }

    /// A length-prefixed run of bytes (at most 255).
    pub fn bytes(&mut self) -> &'a [u8] {
        let want = self.byte() as usize;
        let take = want.min(self.data.len());
        let (head, rest) = self.data.split_at(take);
        self.data = rest;
        head
    }

    pub fn string(&mut self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }

    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.data)
    }
}

/// A clock the harness advances by hand, in milliseconds.
#[derive(Debug)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub fn starting_at(unix_secs: u64) -> Self {
        Self(AtomicU64::new(unix_secs * 1000))
    }

    pub fn advance_ms(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::Relaxed);
    }

    pub fn unix_secs(&self) -> u64 {
        self.0.load(Ordering::Relaxed) / 1000
    }
}

impl Clock for ManualClock {
    fn now_unix_secs(&self) -> f64 {
        self.0.load(Ordering::Relaxed) as f64 / 1000.0
    }
}
