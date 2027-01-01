//! Crate error type for automation persistence and rule loading.

/// Automation persistence or validation failure.
#[derive(Debug, thiserror::Error)]
pub enum AutomationError {
    /// Underlying `rd-store` failure.
    #[error("store error: {0}")]
    Store(#[from] rd_store::StoreError),
    /// Underlying `rd-config` failure.
    #[error("config error: {0}")]
    Config(#[from] rd_config::ConfigError),
    /// Rule input rejected.
    #[error("invalid rule: {0}")]
    InvalidRule(String),
}
