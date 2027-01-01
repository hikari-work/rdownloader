//! Global token bucket shared by chunk readers, with fair-share and per-link caps
//! (docs/rust-gpui/06-download-engine.md §7).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rd_core::{Clock, LinkId, SharedClock, SystemClock};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Cancellation returned by [`SpeedLimiter::acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("speed limiter wait cancelled")]
pub struct LimiterCancelled;

/// Point-in-time speed snapshot for UI/API and auto-slot logic.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SpeedSnapshot {
    /// Configured global limit in bytes/sec (0 = unlimited).
    pub limit_bps: u64,
    /// Effective limit including pause override (0 = unlimited).
    pub effective_limit_bps: u64,
    /// True while the watchdog is in `PAUSE`.
    pub paused: bool,
    /// Aggregate measured bytes/sec.
    pub total_bps: u64,
    /// Per-link measured bytes/sec.
    pub per_link_bps: BTreeMap<LinkId, u64>,
    /// Number of registered active links.
    pub active_links: usize,
}

struct LinkBucket {
    limit_bps: u64,
    tokens: f64,
    last_refill: Instant,
}

#[derive(Default)]
struct Meter {
    started: bool,
    window_start_ms: i64,
    total_bytes: u64,
    per_link: BTreeMap<LinkId, u64>,
    last_total_bps: u64,
    last_per_link_bps: BTreeMap<LinkId, u64>,
}

impl Meter {
    fn record(&mut self, link: LinkId, n: u64, now_ms: i64) {
        if !self.started {
            self.started = true;
            self.window_start_ms = now_ms;
        }
        self.total_bytes = self.total_bytes.saturating_add(n);
        let entry = self.per_link.entry(link).or_insert(0);
        *entry = entry.saturating_add(n);
    }

    fn sample(&mut self, now_ms: i64) -> (u64, BTreeMap<LinkId, u64>) {
        if !self.started {
            self.started = true;
            self.window_start_ms = now_ms;
        }
        let elapsed = (now_ms - self.window_start_ms).max(0);
        let ms = elapsed.max(1) as u64;
        let cur_total = self.total_bytes.saturating_mul(1000) / ms;
        let cur_links: BTreeMap<LinkId, u64> = self
            .per_link
            .iter()
            .map(|(k, v)| (*k, v.saturating_mul(1000) / ms))
            .collect();
        if elapsed >= 1000 {
            self.last_total_bps = cur_total;
            self.last_per_link_bps = cur_links.clone();
            self.window_start_ms = now_ms;
            self.total_bytes = 0;
            self.per_link.clear();
        }
        if self.total_bytes == 0 && elapsed >= 1000 {
            (self.last_total_bps, self.last_per_link_bps.clone())
        } else {
            (cur_total, cur_links)
        }
    }
}

struct LimiterState {
    limit_bps: u64,
    pause_speed: u64,
    paused: bool,
    tokens: f64,
    last_refill: Instant,
    links: BTreeMap<LinkId, LinkBucket>,
    meter: Meter,
}

impl LimiterState {
    fn effective_limit(&self) -> u64 {
        if self.paused {
            self.pause_speed
        } else {
            self.limit_bps
        }
    }

    fn reset_burst(&mut self) {
        self.tokens = 0.0;
        self.last_refill = Instant::now();
        for bucket in self.links.values_mut() {
            bucket.tokens = 0.0;
            bucket.last_refill = self.last_refill;
        }
    }

    fn link_rate(&self, link_limit_bps: u64, active_links: usize) -> u64 {
        let eff = self.effective_limit();
        let fair = if eff == 0 {
            0
        } else {
            eff / active_links.max(1) as u64
        };
        if link_limit_bps > 0 {
            if eff > 0 {
                link_limit_bps.min(eff)
            } else {
                link_limit_bps
            }
        } else {
            fair
        }
    }
}

/// Global speed limiter shared by download tasks.
#[derive(Clone)]
pub struct SpeedLimiter {
    inner: Arc<Mutex<LimiterState>>,
    clock: SharedClock,
}

impl std::fmt::Debug for SpeedLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpeedLimiter")
            .field("effective_limit_bps", &self.effective_limit())
            .finish()
    }
}

impl SpeedLimiter {
    /// Limiter with `limit_bps` (0 = unlimited).
    #[must_use]
    pub fn new(limit_bps: u64) -> Self {
        Self::with_clock(limit_bps, Arc::new(SystemClock))
    }

    /// Unlimited limiter.
    #[must_use]
    pub fn unlimited() -> Self {
        Self::new(0)
    }

    /// Limiter using an explicit clock for speed metering.
    #[must_use]
    pub fn with_clock(limit_bps: u64, clock: SharedClock) -> Self {
        let now = Instant::now();
        Self {
            inner: Arc::new(Mutex::new(LimiterState {
                limit_bps,
                pause_speed: 10_240,
                paused: false,
                tokens: 0.0,
                last_refill: now,
                links: BTreeMap::new(),
                meter: Meter::default(),
            })),
            clock,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        self.inner.lock().expect("limiter lock poisoned")
    }

    /// Update the configured global limit (0 = unlimited).
    pub fn set_limit(&self, bps: u64) {
        let mut st = self.lock();
        if st.limit_bps != bps {
            st.limit_bps = bps;
            st.reset_burst();
        }
    }

    /// Update the pause throttle (0 disables throttling while paused).
    pub fn set_pause_speed(&self, bps: u64) {
        let mut st = self.lock();
        if st.pause_speed != bps {
            st.pause_speed = bps;
            st.reset_burst();
        }
    }

    /// Pause/resume throttling; existing connections stay open.
    pub fn set_paused(&self, paused: bool) {
        let mut st = self.lock();
        if st.paused != paused {
            st.paused = paused;
            st.reset_burst();
        }
    }

    /// True while paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.lock().paused
    }

    /// Effective aggregate limit in bytes/sec (0 = unlimited).
    #[must_use]
    pub fn effective_limit(&self) -> u64 {
        self.lock().effective_limit()
    }

    /// Register a connection for a link; `limit_bps` 0 inherits the global fair share.
    pub fn register(&self, link: LinkId, limit_bps: u64) {
        let mut st = self.lock();
        let now = Instant::now();
        st.links.insert(
            link,
            LinkBucket {
                limit_bps,
                tokens: 0.0,
                last_refill: now,
            },
        );
    }

    /// Remove a connection when its task ends.
    pub fn unregister(&self, link: LinkId) {
        self.lock().links.remove(&link);
    }

    /// Change a registered link's own cap (0 inherits fair share).
    pub fn set_link_limit(&self, link: LinkId, limit_bps: u64) {
        let mut st = self.lock();
        if let Some(bucket) = st.links.get_mut(&link) {
            bucket.limit_bps = limit_bps;
            bucket.tokens = 0.0;
            bucket.last_refill = Instant::now();
        }
    }

    /// Effective per-link rate in bytes/sec (0 = unlimited); exposed for diagnostics.
    #[must_use]
    pub fn link_rate(&self, link: LinkId) -> u64 {
        let st = self.lock();
        let limit = st.links.get(&link).map(|b| b.limit_bps).unwrap_or(0);
        st.link_rate(limit, st.links.len())
    }

    /// Current speed snapshot (aggregate + per link).
    #[must_use]
    pub fn snapshot(&self) -> SpeedSnapshot {
        let mut st = self.lock();
        let now_ms = self.clock.now_ms();
        let (total_bps, per_link_bps) = st.meter.sample(now_ms);
        SpeedSnapshot {
            limit_bps: st.limit_bps,
            effective_limit_bps: st.effective_limit(),
            paused: st.paused,
            total_bps,
            per_link_bps,
            active_links: st.links.len(),
        }
    }

    /// Acquire `n` bytes on behalf of `link`, waiting while over the limit.
    ///
    /// # Errors
    ///
    /// Returns [`LimiterCancelled`] when `cancel` fires while waiting.
    pub async fn acquire(
        &self,
        link: LinkId,
        n: u64,
        cancel: &CancellationToken,
    ) -> Result<(), LimiterCancelled> {
        if n == 0 {
            return Ok(());
        }
        loop {
            if cancel.is_cancelled() {
                return Err(LimiterCancelled);
            }
            let wait = {
                let mut st = self.lock();
                let now = Instant::now();
                let eff = st.effective_limit();
                // Refill global bucket.
                if eff > 0 {
                    let cap = (eff as f64).max(n as f64);
                    let dt = now.saturating_duration_since(st.last_refill).as_secs_f64();
                    st.tokens = (st.tokens + eff as f64 * dt).min(cap);
                } else {
                    st.tokens = 0.0;
                }
                st.last_refill = now;
                // Ensure the link is registered even if the caller forgot.
                let limit_bps = st.links.get(&link).map(|b| b.limit_bps).unwrap_or(0);
                st.links.entry(link).or_insert_with(|| LinkBucket {
                    limit_bps: 0,
                    tokens: 0.0,
                    last_refill: now,
                });
                let link_rate = st.link_rate(limit_bps, st.links.len());
                if link_rate > 0 {
                    if let Some(bucket) = st.links.get_mut(&link) {
                        let cap = (link_rate as f64).max(n as f64);
                        let dt = now
                            .saturating_duration_since(bucket.last_refill)
                            .as_secs_f64();
                        bucket.tokens = (bucket.tokens + link_rate as f64 * dt).min(cap);
                        bucket.last_refill = now;
                    }
                } else if let Some(bucket) = st.links.get_mut(&link) {
                    bucket.tokens = 0.0;
                    bucket.last_refill = now;
                }
                let global_ok = eff == 0 || st.tokens >= n as f64;
                let link_ok =
                    link_rate == 0 || st.links.get(&link).is_some_and(|b| b.tokens >= n as f64);
                if global_ok && link_ok {
                    if eff > 0 {
                        st.tokens -= n as f64;
                    }
                    if link_rate > 0 {
                        if let Some(bucket) = st.links.get_mut(&link) {
                            bucket.tokens -= n as f64;
                        }
                    }
                    let now_ms = self.clock.now_ms();
                    st.meter.record(link, n, now_ms);
                    return Ok(());
                }
                let mut wait_secs = f64::INFINITY;
                if !global_ok && eff > 0 {
                    wait_secs = wait_secs.min((n as f64 - st.tokens) / eff as f64);
                }
                if !link_ok && link_rate > 0 {
                    let deficit = n as f64 - st.links.get(&link).map(|b| b.tokens).unwrap_or(0.0);
                    wait_secs = wait_secs.min(deficit / link_rate as f64);
                }
                // Wake at most every 50 ms to recompute after registrations/limit changes.
                let secs = if wait_secs.is_finite() {
                    wait_secs
                } else {
                    0.05
                };
                Duration::from_secs_f64(secs.clamp(0.001, 0.05))
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = cancel.cancelled() => return Err(LimiterCancelled),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::FixedClock;
    use std::time::Instant as StdInstant;

    #[test]
    fn unlimited_never_waits_and_meters_bytes() {
        let clock = FixedClock::shared(1_000);
        let limiter = SpeedLimiter::with_clock(0, clock.clone());
        let cancel = CancellationToken::new();
        limiter.register(LinkId(1), 0);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            limiter.acquire(LinkId(1), 5000, &cancel).await.unwrap();
        });
        let snap = limiter.snapshot();
        assert!(!snap.paused);
        assert_eq!(snap.effective_limit_bps, 0);
        assert_eq!(snap.total_bps, 5000 * 1000);
        assert_eq!(snap.per_link_bps.get(&LinkId(1)), Some(&5_000_000));
        assert_eq!(snap.active_links, 1);
    }

    #[test]
    fn per_link_cap_never_raises_global_and_fair_share_is_dividing() {
        let clock = FixedClock::shared(0);
        let limiter = SpeedLimiter::with_clock(1000, clock);
        limiter.register(LinkId(1), 100_000);
        assert_eq!(
            limiter.link_rate(LinkId(1)),
            1000,
            "link cap clamped to global"
        );
        limiter.register(LinkId(2), 0);
        assert_eq!(
            limiter.link_rate(LinkId(2)),
            500,
            "fair share across two links"
        );
        limiter.set_link_limit(LinkId(2), 200);
        assert_eq!(
            limiter.link_rate(LinkId(2)),
            200,
            "own cap below fair share"
        );
        limiter.unregister(LinkId(1));
        assert_eq!(limiter.link_rate(LinkId(2)), 200);
        limiter.set_limit(0);
        assert_eq!(
            limiter.link_rate(LinkId(2)),
            200,
            "own cap still applies when unlimited"
        );
        limiter.unregister(LinkId(2));
    }

    #[test]
    fn pause_uses_pause_speed_and_zero_disables_throttle() {
        let clock = FixedClock::shared(0);
        let limiter = SpeedLimiter::with_clock(50_000, clock);
        limiter.set_pause_speed(10_240);
        limiter.set_paused(true);
        let snap = limiter.snapshot();
        assert!(snap.paused);
        assert_eq!(snap.limit_bps, 50_000);
        assert_eq!(snap.effective_limit_bps, 10_240);
        limiter.set_pause_speed(0);
        assert_eq!(limiter.snapshot().effective_limit_bps, 0);
        limiter.set_paused(false);
        assert_eq!(limiter.effective_limit(), 50_000);
    }

    #[test]
    fn aggregate_throughput_stays_near_global_limit() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let limiter = Arc::new(SpeedLimiter::new(4000));
            let cancel = CancellationToken::new();
            for i in 0..4 {
                limiter.register(LinkId(i + 1), 0);
            }
            let start = StdInstant::now();
            let mut tasks = Vec::new();
            for i in 0..4u64 {
                let lim = limiter.clone();
                let c = cancel.clone();
                tasks.push(tokio::spawn(async move {
                    for _ in 0..2 {
                        lim.acquire(LinkId(i + 1), 250, &c).await.unwrap();
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            let elapsed = start.elapsed();
            // 2000 bytes at 4000 B/s = ~0.5 s including one-bucket burst margin.
            assert!(elapsed.as_millis() >= 250, "too fast: {elapsed:?}");
            assert!(elapsed.as_millis() <= 1200, "too slow: {elapsed:?}");
        });
    }

    #[test]
    fn pause_throttles_and_cancel_works() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let limiter = SpeedLimiter::new(1_000_000);
            let cancel = CancellationToken::new();
            limiter.register(LinkId(1), 0);
            limiter.set_pause_speed(2000);
            limiter.set_paused(true);
            let start = StdInstant::now();
            limiter.acquire(LinkId(1), 400, &cancel).await.unwrap();
            let elapsed = start.elapsed();
            assert!(
                elapsed.as_millis() >= 100,
                "pause did not throttle: {elapsed:?}"
            );

            let c2 = CancellationToken::new();
            c2.cancel();
            assert_eq!(
                limiter.acquire(LinkId(1), 5000, &c2).await,
                Err(LimiterCancelled)
            );
        });
    }
}
