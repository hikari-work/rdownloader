use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::{Builder, Handle, Runtime as TokioRuntime};

use crate::error::ServiceError;

/// Single shared Tokio runtime (contract §3): workers = min(max(parallelism, 2), 8), `RD_WORKERS` override.
pub struct Runtime {
    inner: TokioRuntime,
}

impl Runtime {
    pub fn new(workers: Option<usize>) -> Result<Self, std::io::Error> {
        let workers = workers
            .or_else(|| {
                std::env::var("RD_WORKERS")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
            })
            .unwrap_or_else(default_workers)
            .clamp(1, 64);
        let inner = Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("rd-worker")
            .enable_all()
            .build()?;
        Ok(Self { inner })
    }

    pub fn default_multi_thread() -> Result<Self, std::io::Error> {
        Self::new(None)
    }

    pub fn handle(&self) -> Handle {
        self.inner.handle().clone()
    }

    pub fn block_on<F: Future>(&self, fut: F) -> F::Output {
        self.inner.block_on(fut)
    }

    /// Cancels outstanding work and waits up to `timeout` for blocking tasks.
    pub fn shutdown_timeout(self, timeout: Duration) {
        self.inner.shutdown_timeout(timeout);
    }
}

pub fn default_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 8)
}

/// Helpers for bounded mailboxes (capacity 1024 per contract §3).
pub const MAILBOX_CAPACITY: usize = 1024;

pub async fn send_await<T>(tx: &tokio::sync::mpsc::Sender<T>, msg: T) -> Result<(), ServiceError> {
    tx.send(msg).await.map_err(|_| ServiceError::Shutdown)
}

/// UI/API fire-and-forget path: backpressure is surfaced, never blocked on.
pub fn send_try<T>(tx: &tokio::sync::mpsc::Sender<T>, msg: T) -> Result<(), ServiceError> {
    match tx.try_send(msg) {
        Ok(()) => Ok(()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Err(ServiceError::Backpressure),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(ServiceError::Shutdown),
    }
}

pub type MailboxSender<T> = Arc<tokio::sync::mpsc::Sender<T>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_workers_within_contract_bounds() {
        let n = default_workers();
        assert!((2..=8).contains(&n));
    }

    #[test]
    fn runtime_runs_tasks() {
        let rt = Runtime::new(Some(2)).unwrap();
        let h = rt.handle();
        let out = rt.block_on(async move { h.spawn(async { 40 + 2 }).await.unwrap() });
        assert_eq!(out, 42);
        rt.shutdown_timeout(Duration::from_millis(100));
    }

    #[tokio::test]
    async fn send_try_reports_backpressure() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(1);
        assert!(send_try(&tx, 1).is_ok());
        assert!(matches!(send_try(&tx, 2), Err(ServiceError::Backpressure)));
    }
}
