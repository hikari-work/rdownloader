//! Reconnect error type.

use crate::state::{ReconnectState, ReconnectTrigger};
use crate::IpCheckError;

/// Failure while running or steering reconnect.
#[derive(Debug, thiserror::Error)]
pub enum ReconnectError {
    #[error("invalid plugin: {0}")]
    InvalidPlugin(String),
    #[error("invalid state transition from {from:?} on {trigger:?}")]
    InvalidTransition {
        from: ReconnectState,
        trigger: ReconnectTrigger,
    },
    #[error("reconnect attempt finished before minimum duration")]
    AttemptTooShort,
    #[error("auto reconnect is disabled")]
    Disabled,
    #[error("plugin failed: {0}")]
    PluginFailed(String),
    #[error("ip check failed: {0}")]
    IpCheck(#[from] IpCheckError),
}
