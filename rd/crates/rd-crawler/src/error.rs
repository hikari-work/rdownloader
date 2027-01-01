//! Error types for the crawler and linkgrabber service.

use rd_core::JobId;
use rd_store::StoreError;

/// Errors surfaced by the linkgrabber service and crawl helpers.
#[derive(Debug, thiserror::Error)]
pub enum CrawlerError {
    /// Persistence failure.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Referenced crawl job does not exist.
    #[error("job {0} not found")]
    JobNotFound(JobId),
    /// Service mailbox or reply channel closed.
    #[error("service shut down")]
    Shutdown,
    /// Invalid crawl job input.
    #[error("invalid job: {0}")]
    InvalidJob(String),
    /// Container import failed.
    #[error("container error: {0}")]
    Container(String),
    /// HTTP request failed.
    #[error("http error: {0}")]
    Http(String),
    /// Crawl rule evaluation failed.
    #[error("rule error: {0}")]
    Rule(String),
    /// Crawl failed.
    #[error("crawl failed: {0}")]
    CrawlFailed(String),
}
