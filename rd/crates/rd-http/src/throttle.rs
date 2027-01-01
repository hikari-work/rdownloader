//! Rate limiter hook and token bucket (docs/rust-gpui/12-networking-http.md §12).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::error::{Cancelled, HttpError};
use crate::response::BodyStream;

/// Byte-rate limiter applied to response body chunks.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Wait until `n` bytes may be consumed; returns `Cancelled` if `cancel` fires first.
    async fn acquire(&self, n: usize, cancel: &CancellationToken) -> Result<(), Cancelled>;
}

struct BucketState {
    tokens: f64,
    last: Instant,
}

/// Simple token bucket measured in bytes. Policy (global limits, rebalancing) lives in rd-engine.
pub struct TokenBucket {
    capacity: f64,
    rate_per_sec: f64,
    state: Mutex<BucketState>,
}

impl TokenBucket {
    /// `rate_bytes_per_sec` refills tokens; `burst_bytes` is the bucket capacity and starts full.
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let capacity = burst_bytes.max(1) as f64;
        let rate_per_sec = rate_bytes_per_sec.max(1) as f64;
        Self {
            capacity,
            rate_per_sec,
            state: Mutex::new(BucketState {
                tokens: capacity,
                last: Instant::now(),
            }),
        }
    }

    fn refill(state: &mut BucketState, rate: f64, capacity: f64) {
        let now = Instant::now();
        let elapsed = now.duration_since(state.last).as_secs_f64();
        state.last = now;
        state.tokens = (state.tokens + elapsed * rate).min(capacity);
    }

    /// Take `n` bytes immediately when available; never blocks.
    pub fn try_acquire(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let needed = (n as f64).min(self.capacity);
        let mut state = self.state.lock().expect("token bucket lock poisoned");
        Self::refill(&mut state, self.rate_per_sec, self.capacity);
        if state.tokens >= needed {
            state.tokens -= needed;
            true
        } else {
            false
        }
    }
}

#[async_trait]
impl RateLimiter for TokenBucket {
    async fn acquire(&self, n: usize, cancel: &CancellationToken) -> Result<(), Cancelled> {
        if n == 0 {
            return Ok(());
        }
        let needed = (n as f64).min(self.capacity);
        loop {
            if cancel.is_cancelled() {
                return Err(Cancelled);
            }
            let wait = {
                let mut state = self.state.lock().expect("token bucket lock poisoned");
                Self::refill(&mut state, self.rate_per_sec, self.capacity);
                if state.tokens >= needed {
                    state.tokens -= needed;
                    return Ok(());
                }
                let deficit = needed - state.tokens;
                Duration::from_secs_f64(deficit / self.rate_per_sec)
            };
            tokio::select! {
                _ = cancel.cancelled() => return Err(Cancelled),
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// Wrap a response body stream so every chunk is throttled by `limiter`.
pub fn throttle_stream(
    body: BodyStream,
    limiter: Arc<dyn RateLimiter>,
    cancel: CancellationToken,
) -> BodyStream {
    Box::pin(stream::unfold(
        (body, limiter, cancel),
        |(mut body, limiter, cancel)| async move {
            match body.next().await {
                None => None,
                Some(Err(e)) => Some((Err(e), (body, limiter, cancel))),
                Some(Ok(chunk)) => {
                    let res = limiter.acquire(chunk.len(), &cancel).await;
                    let item = match res {
                        Ok(()) => Ok(chunk),
                        Err(Cancelled) => Err(HttpError::Cancelled),
                    };
                    Some((item, (body, limiter, cancel)))
                }
            }
        },
    ))
}

/// Convenience helper to build a one-chunk body stream for tests.
pub fn bytes_body_stream(chunks: Vec<Bytes>) -> BodyStream {
    Box::pin(stream::iter(chunks.into_iter().map(Ok)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_allows_burst_then_waits_and_cancels() {
        let bucket = TokenBucket::new(10, 4);
        let cancel = CancellationToken::new();
        assert!(bucket.try_acquire(4));
        assert!(!bucket.try_acquire(1));
        assert!(bucket.try_acquire(0));

        let fresh = TokenBucket::new(10, 4);
        fresh.acquire(4, &cancel).await.unwrap();
        // Next byte needs 100 ms at 10 B/s; a 20 ms timeout must elapse first.
        let waited =
            tokio::time::timeout(Duration::from_millis(20), fresh.acquire(1, &cancel)).await;
        assert!(waited.is_err(), "bucket should have blocked for refill");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(fresh.acquire(1, &cancelled).await, Err(Cancelled));
    }

    #[tokio::test]
    async fn throttled_stream_acquires_per_chunk() {
        struct Counting(std::sync::atomic::AtomicUsize);
        #[async_trait]
        impl RateLimiter for Counting {
            async fn acquire(
                &self,
                n: usize,
                _cancel: &CancellationToken,
            ) -> Result<(), Cancelled> {
                self.0.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }
        let limiter = Arc::new(Counting(std::sync::atomic::AtomicUsize::new(0)));
        let body = bytes_body_stream(vec![Bytes::from_static(b"abc"), Bytes::from_static(b"de")]);
        let throttled = throttle_stream(body, limiter.clone(), CancellationToken::new());
        let collected: Vec<Bytes> = throttled.map(|c| c.unwrap()).collect().await;
        assert_eq!(collected.len(), 2);
        assert_eq!(limiter.0.load(std::sync::atomic::Ordering::SeqCst), 5);
    }
}
