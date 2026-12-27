//! Deterministic test utilities (`Clock` mocks and fixtures) for unit and integration tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Abstraction over wall-clock Unix timestamps for deterministic TTL testing.
pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
}

/// Real system wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Thread-safe controllable mock clock for deterministic expiry and replay tests.
#[derive(Debug)]
pub struct MockClock {
    current: AtomicU64,
}

impl MockClock {
    pub fn new(initial_unix: u64) -> Self {
        Self {
            current: AtomicU64::new(initial_unix),
        }
    }

    pub fn set(&self, unix: u64) {
        self.current.store(unix, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_secs: u64) -> u64 {
        self.current.fetch_add(delta_secs, Ordering::SeqCst) + delta_secs
    }
}

impl Clock for MockClock {
    fn now_unix(&self) -> u64 {
        self.current.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_clock_advances_and_sets_deterministically() {
        let clock = MockClock::new(1_765_000_000);
        assert_eq!(clock.now_unix(), 1_765_000_000);
        assert_eq!(clock.advance(180), 1_765_000_180);
        assert_eq!(clock.now_unix(), 1_765_000_180);
        clock.set(1_765_000_500);
        assert_eq!(clock.now_unix(), 1_765_000_500);
    }
}
