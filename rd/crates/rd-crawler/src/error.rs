//! Error types for the crawler and linkgrabber service.

use rd_core::JobId;
use rd_store::StoreError;

/// Errors surfaced by the linkgrabber service and crawl helpers.
#[derive(Debug, thiserror::Error)]
pub enum CrawlerError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("job {0} not found")]
    JobNotFound(JobId),
    #[error("service shut down")]
    Shutdown,
    #[error("invalid job: {0}")]
    InvalidJob(String),
    #[error("container error: {0}")]
    Container(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("rule error: {0}")]
    Rule(String),
    #[error("crawl failed: {0}")]
    CrawlFailed(String),
}
