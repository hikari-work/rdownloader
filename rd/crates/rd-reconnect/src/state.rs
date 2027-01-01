//! Reconnect state machine (doc 04 §5.7).

use serde::{Deserialize, Serialize};

use crate::ReconnectError;

/// Lifecycle state of a reconnect invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectState {
    Idle,
    Requested,
    Running,
    Success,
    Failed,
    Disabled,
}

/// Legacy `ReconnectResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReconnectResult {
    ValidIp,
    Failed,
    Successful,
    Running,
}

/// Inputs that drive a state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReconnectTrigger {
    Request,
    CancelRequest,
    Begin,
    Succeeded,
    Failed,
    ValidIp,
    Acknowledge,
    Disable,
    Reenable,
}

impl ReconnectState {
    /// Apply `trigger`, returning the next state or [`ReconnectError::InvalidTransition`].
    pub fn next(self, trigger: ReconnectTrigger) -> Result<Self, ReconnectError> {
        use ReconnectTrigger as T;
        let next = match (self, trigger) {
            (Self::Idle, T::Request) | (Self::Success, T::Request) | (Self::Failed, T::Request) => {
                Self::Requested
            }
            (Self::Requested, T::CancelRequest) => Self::Idle,
            (Self::Requested, T::Begin) => Self::Running,
            (Self::Running, T::Succeeded) => Self::Success,
            (Self::Running, T::Failed) => Self::Failed,
            (Self::Running, T::ValidIp) => Self::Idle,
            (Self::Success, T::Acknowledge) | (Self::Failed, T::Acknowledge) => Self::Idle,
            (Self::Failed, T::Disable) => Self::Disabled,
            (Self::Disabled, T::Reenable) => Self::Idle,
            _ => {
                return Err(ReconnectError::InvalidTransition {
                    from: self,
                    trigger,
                })
            }
        };
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ReconnectTrigger as T;

    #[test]
    fn happy_path_transitions() {
        let s = ReconnectState::Idle.next(T::Request).expect("request");
        assert_eq!(s, ReconnectState::Requested);
        let s = s.next(T::Begin).expect("begin");
        assert_eq!(s, ReconnectState::Running);
        let s = s.next(T::Succeeded).expect("succeed");
        assert_eq!(s, ReconnectState::Success);
        let s = s.next(T::Acknowledge).expect("ack");
        assert_eq!(s, ReconnectState::Idle);
    }

    #[test]
    fn failure_path_and_disable() {
        assert_eq!(
            ReconnectState::Requested
                .next(T::CancelRequest)
                .expect("cancel"),
            ReconnectState::Idle
        );
        let failed = ReconnectState::Running.next(T::Failed).expect("fail");
        assert_eq!(failed, ReconnectState::Failed);
        assert_eq!(
            failed.next(T::Request).expect("retry"),
            ReconnectState::Requested
        );
        assert_eq!(
            failed.next(T::Disable).expect("disable"),
            ReconnectState::Disabled
        );
        assert_eq!(
            ReconnectState::Disabled
                .next(T::Reenable)
                .expect("reenable"),
            ReconnectState::Idle
        );
    }

    #[test]
    fn valid_ip_returns_to_idle_without_attempt_result() {
        assert_eq!(
            ReconnectState::Running.next(T::ValidIp).expect("valid ip"),
            ReconnectState::Idle
        );
    }

    #[test]
    fn invalid_transitions_are_rejected() {
        for (state, trigger) in [
            (ReconnectState::Idle, T::Begin),
            (ReconnectState::Idle, T::Succeeded),
            (ReconnectState::Requested, T::Succeeded),
            (ReconnectState::Running, T::Request),
            (ReconnectState::Running, T::Reenable),
            (ReconnectState::Disabled, T::Request),
            (ReconnectState::Disabled, T::Begin),
            (ReconnectState::Success, T::Begin),
        ] {
            assert!(
                matches!(
                    state.next(trigger),
                    Err(ReconnectError::InvalidTransition { .. })
                ),
                "{state:?} + {trigger:?} should be invalid"
            );
        }
    }
}
