use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Wall clock UTC epoch ms (legacy epoch-ms compat); durations use monotonic Instant.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
    fn monotonic(&self) -> Instant;
    fn utc(&self) -> DateTime<Utc> {
        Utc.timestamp_millis_opt(self.now_ms())
            .single()
            .unwrap_or_else(Utc::now)
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now_ms(&self) -> i64 {
        (**self).now_ms()
    }
    fn monotonic(&self) -> Instant {
        (**self).monotonic()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        Utc::now().timestamp_millis()
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
}

/// Deterministic manually-advanced clock for timers, debounce, retry waits and schedulers.
#[derive(Debug)]
pub struct FixedClock {
    epoch_ms: i64,
    elapsed_ms: AtomicU64,
    base: Instant,
}

impl FixedClock {
    pub fn new(epoch_ms: i64) -> Self {
        Self {
            epoch_ms,
            elapsed_ms: AtomicU64::new(0),
            base: Instant::now(),
        }
    }
    pub fn shared(epoch_ms: i64) -> Arc<Self> {
        Arc::new(Self::new(epoch_ms))
    }
    pub fn advance(&self, d: Duration) {
        self.advance_ms(d.as_millis() as u64);
    }
    pub fn advance_ms(&self, ms: u64) {
        self.elapsed_ms.fetch_add(ms, Ordering::Relaxed);
    }
    pub fn elapsed_ms(&self) -> u64 {
        self.elapsed_ms.load(Ordering::Relaxed)
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.epoch_ms + self.elapsed_ms.load(Ordering::Relaxed) as i64
    }
    fn monotonic(&self) -> Instant {
        self.base + Duration::from_millis(self.elapsed_ms.load(Ordering::Relaxed))
    }
}

pub type SharedClock = Arc<dyn Clock>;

pub fn shared_system_clock() -> SharedClock {
    Arc::new(SystemClock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances_both_clocks() {
        let c = FixedClock::new(1_700_000_000_000);
        let t0 = c.monotonic();
        assert_eq!(c.now_ms(), 1_700_000_000_000);
        c.advance(Duration::from_millis(2500));
        assert_eq!(c.now_ms(), 1_700_000_002_500);
        assert_eq!(
            c.monotonic().duration_since(t0),
            Duration::from_millis(2500)
        );
        assert_eq!(c.utc().timestamp_millis(), 1_700_000_002_500);
    }

    #[test]
    fn system_clock_is_close_to_now() {
        let c = SystemClock;
        assert!((Utc::now().timestamp_millis() - c.now_ms()).abs() < 5000);
    }
}
