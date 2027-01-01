//! Plugin error model mapped onto `rd-core` link status bits and legacy values.

use std::fmt;
use std::time::Duration;

use rd_core::ConditionalSkipReason;
use rd_core::{FinalLinkState, LinkStatus, SkipReason};
use serde::{Deserialize, Serialize};

/// Why a decrypter could not finish; mirrors the 18 legacy retry reasons 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecrypterRetryReason {
    AgeVerificationRequired,
    Captcha,
    EmptyFolder,
    EmptyProfile,
    EmptySearchQuery,
    NoAccount,
    FileNotFound,
    PluginDefect,
    PluginSettings,
    Password,
    Host,
    HostRateLimit,
    Geo,
    Ip,
    UnsupportedLivestream,
    UnsupportedDrm,
    UnsupportedCaptcha,
    BlockedBy,
}

impl DecrypterRetryReason {
    /// All 18 legacy values in declaration order.
    pub const ALL: [Self; 18] = [
        Self::AgeVerificationRequired,
        Self::Captcha,
        Self::EmptyFolder,
        Self::EmptyProfile,
        Self::EmptySearchQuery,
        Self::NoAccount,
        Self::FileNotFound,
        Self::PluginDefect,
        Self::PluginSettings,
        Self::Password,
        Self::Host,
        Self::HostRateLimit,
        Self::Geo,
        Self::Ip,
        Self::UnsupportedLivestream,
        Self::UnsupportedDrm,
        Self::UnsupportedCaptcha,
        Self::BlockedBy,
    ];

    /// `SCREAMING_SNAKE_CASE` wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgeVerificationRequired => "AGE_VERIFICATION_REQUIRED",
            Self::Captcha => "CAPTCHA",
            Self::EmptyFolder => "EMPTY_FOLDER",
            Self::EmptyProfile => "EMPTY_PROFILE",
            Self::EmptySearchQuery => "EMPTY_SEARCH_QUERY",
            Self::NoAccount => "NO_ACCOUNT",
            Self::FileNotFound => "FILE_NOT_FOUND",
            Self::PluginDefect => "PLUGIN_DEFECT",
            Self::PluginSettings => "PLUGIN_SETTINGS",
            Self::Password => "PASSWORD",
            Self::Host => "HOST",
            Self::HostRateLimit => "HOST_RATE_LIMIT",
            Self::Geo => "GEO",
            Self::Ip => "IP",
            Self::UnsupportedLivestream => "UNSUPPORTED_LIVESTREAM",
            Self::UnsupportedDrm => "UNSUPPORTED_DRM",
            Self::UnsupportedCaptcha => "UNSUPPORTED_CAPTCHA",
            Self::BlockedBy => "BLOCKED_BY",
        }
    }
}

impl fmt::Display for DecrypterRetryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Engine retry classification carried alongside a retryable error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetryReason {
    ConnectionLoss,
    TempUnavailable,
    HosterUnavailable,
    HashCheckFailed,
    PluginRestart,
    AccountError,
    Decrypter(DecrypterRetryReason),
}

/// Error class returned by a plugin; maps 1:1 to a [`LinkStatus`] bit and final state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginErrorKind {
    Offline,
    FileNotFound,
    Retry,
    CaptchaRequired,
    IpBlocked,
    PremiumOnly,
    AccountRequired,
    AccountInvalid,
    TempUnavailable,
    HosterTempUnavailable,
    AlreadyExists,
    DownloadIncomplete,
    DownloadFailed,
    Fatal,
    PluginDefect,
    Skip(SkipReason),
    ConditionalSkip(ConditionalSkipReason),
    Decrypter(DecrypterRetryReason),
    Stopped,
}

impl PluginErrorKind {
    /// `LinkStatus` bit implied by this error class.
    pub fn status(&self) -> LinkStatus {
        match self {
            Self::Offline | Self::FileNotFound => LinkStatus::ERROR_FILE_NOT_FOUND,
            Self::Retry => LinkStatus::ERROR_RETRY,
            Self::CaptchaRequired => LinkStatus::ERROR_CAPTCHA,
            Self::IpBlocked => LinkStatus::ERROR_IP_BLOCKED,
            Self::PremiumOnly | Self::AccountRequired | Self::AccountInvalid => {
                LinkStatus::ERROR_PREMIUM
            }
            Self::TempUnavailable => LinkStatus::ERROR_TEMPORARILY_UNAVAILABLE,
            Self::HosterTempUnavailable => LinkStatus::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE,
            Self::AlreadyExists => LinkStatus::ERROR_ALREADYEXISTS,
            Self::DownloadIncomplete => LinkStatus::ERROR_DOWNLOAD_INCOMPLETE,
            Self::DownloadFailed => LinkStatus::ERROR_DOWNLOAD_FAILED,
            Self::Fatal => LinkStatus::ERROR_FATAL,
            Self::PluginDefect => LinkStatus::ERROR_PLUGIN_DEFECT,
            Self::Skip(_) | Self::ConditionalSkip(_) | Self::Decrypter(_) | Self::Stopped => {
                LinkStatus::empty()
            }
        }
    }

    /// Terminal link state for error classes that finish a link immediately.
    pub fn final_link_state(&self) -> Option<FinalLinkState> {
        match self {
            Self::Offline | Self::FileNotFound => Some(FinalLinkState::Offline),
            Self::AlreadyExists => Some(FinalLinkState::FailedExists),
            Self::DownloadFailed => Some(FinalLinkState::Failed),
            Self::Fatal => Some(FinalLinkState::FailedFatal),
            Self::PluginDefect => Some(FinalLinkState::PluginDefect),
            _ => None,
        }
    }
}

impl fmt::Display for PluginErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline => f.write_str("offline"),
            Self::FileNotFound => f.write_str("file not found"),
            Self::Retry => f.write_str("retry"),
            Self::CaptchaRequired => f.write_str("captcha required"),
            Self::IpBlocked => f.write_str("ip blocked"),
            Self::PremiumOnly => f.write_str("premium only"),
            Self::AccountRequired => f.write_str("account required"),
            Self::AccountInvalid => f.write_str("account invalid"),
            Self::TempUnavailable => f.write_str("temporarily unavailable"),
            Self::HosterTempUnavailable => f.write_str("hoster temporarily unavailable"),
            Self::AlreadyExists => f.write_str("already exists"),
            Self::DownloadIncomplete => f.write_str("download incomplete"),
            Self::DownloadFailed => f.write_str("download failed"),
            Self::Fatal => f.write_str("fatal"),
            Self::PluginDefect => f.write_str("plugin defect"),
            Self::Skip(reason) => write!(f, "skip {reason:?}"),
            Self::ConditionalSkip(_) => f.write_str("conditional skip"),
            Self::Decrypter(reason) => write!(f, "decrypter {reason}"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

/// The only error type crossing the plugin boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct PluginError {
    pub kind: PluginErrorKind,
    pub status: LinkStatus,
    pub value: i64,
    pub message: String,
    pub wait: Option<Duration>,
    pub retry: Option<RetryReason>,
}

impl PluginError {
    /// Build an error whose status is derived from `kind`.
    pub fn new(kind: PluginErrorKind, message: impl Into<String>) -> Self {
        let status = kind.status();
        Self {
            kind,
            status,
            value: 0,
            message: message.into(),
            wait: None,
            retry: None,
        }
    }

    /// Link or file is offline.
    pub fn offline(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::Offline, message)
    }

    /// File was not found on the hoster.
    pub fn file_not_found(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::FileNotFound, message)
    }

    /// Retryable failure with an explicit wait.
    pub fn retry(message: impl Into<String>, wait: Duration) -> Self {
        Self::new(PluginErrorKind::Retry, message).with_wait(wait)
    }

    /// Retryable failure classified with a retry reason.
    pub fn retry_with(
        reason: RetryReason,
        wait: Option<Duration>,
        message: impl Into<String>,
    ) -> Self {
        let mut err = Self::new(PluginErrorKind::Retry, message).with_retry(reason);
        if let Some(wait) = wait {
            err = err.with_wait(wait);
        }
        err
    }

    /// Captcha challenge is required before continuing.
    pub fn captcha_required(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::CaptchaRequired, message)
    }

    /// The caller's IP is blocked by the hoster.
    pub fn ip_blocked(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::IpBlocked, message)
    }

    /// Feature requires a premium account.
    pub fn premium_only(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::PremiumOnly, message).with_value(rd_core::VALUE_PREMIUM_ONLY)
    }

    /// An account is required.
    pub fn account_required(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::AccountRequired, message)
    }

    /// The supplied account is invalid.
    pub fn account_invalid(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::AccountInvalid, message)
    }

    /// File is temporarily unavailable.
    pub fn temp_unavailable(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::TempUnavailable, message)
    }

    /// The whole hoster is temporarily unavailable.
    pub fn hoster_temp_unavailable(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::HosterTempUnavailable, message)
    }

    /// Target file already exists.
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::AlreadyExists, message)
    }

    /// Download was incomplete and may be resumed.
    pub fn download_incomplete(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::DownloadIncomplete, message)
    }

    /// Download failed without retry.
    pub fn download_failed(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::DownloadFailed, message)
    }

    /// Fatal, non-retryable failure.
    pub fn fatal(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::Fatal, message)
    }

    /// Plugin bug or unclassified failure.
    pub fn defect(message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::PluginDefect, message)
    }

    /// Link skipped with an engine-level skip reason.
    pub fn skipped(reason: SkipReason) -> Self {
        Self::new(PluginErrorKind::Skip(reason), "skipped")
    }

    /// Link conditionally skipped until `reason` releases.
    pub fn conditional_skip(reason: ConditionalSkipReason) -> Self {
        Self::new(
            PluginErrorKind::ConditionalSkip(reason),
            "conditionally skipped",
        )
    }

    /// Decrypter failure carrying one of the 18 retry reasons.
    pub fn decrypter(reason: DecrypterRetryReason, message: impl Into<String>) -> Self {
        Self::new(PluginErrorKind::Decrypter(reason), message)
    }

    /// User stopped the operation; not a defect.
    pub fn stopped() -> Self {
        Self::new(PluginErrorKind::Stopped, "stopped")
    }

    /// Set the legacy `value` field.
    pub fn with_value(mut self, value: i64) -> Self {
        self.value = value;
        self
    }

    /// Set the retry wait.
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = Some(wait);
        self
    }

    /// Set the retry reason.
    pub fn with_retry(mut self, retry: RetryReason) -> Self {
        self.retry = Some(retry);
        self
    }

    /// Terminal link state implied by the error kind.
    pub fn final_link_state(&self) -> Option<FinalLinkState> {
        self.kind.final_link_state()
    }
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{}", self.kind)
        } else {
            f.write_str(&self.message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_constructor_keeps_status_consistent() {
        let cases = [
            (
                PluginError::offline("gone"),
                LinkStatus::ERROR_FILE_NOT_FOUND,
                Some(FinalLinkState::Offline),
            ),
            (
                PluginError::file_not_found("gone"),
                LinkStatus::ERROR_FILE_NOT_FOUND,
                Some(FinalLinkState::Offline),
            ),
            (
                PluginError::retry("wait", Duration::from_secs(5)),
                LinkStatus::ERROR_RETRY,
                None,
            ),
            (
                PluginError::captcha_required("solve"),
                LinkStatus::ERROR_CAPTCHA,
                None,
            ),
            (
                PluginError::ip_blocked("blocked"),
                LinkStatus::ERROR_IP_BLOCKED,
                None,
            ),
            (
                PluginError::premium_only("premium"),
                LinkStatus::ERROR_PREMIUM,
                None,
            ),
            (
                PluginError::account_required("account"),
                LinkStatus::ERROR_PREMIUM,
                None,
            ),
            (
                PluginError::account_invalid("invalid"),
                LinkStatus::ERROR_PREMIUM,
                None,
            ),
            (
                PluginError::temp_unavailable("later"),
                LinkStatus::ERROR_TEMPORARILY_UNAVAILABLE,
                None,
            ),
            (
                PluginError::hoster_temp_unavailable("later"),
                LinkStatus::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE,
                None,
            ),
            (
                PluginError::already_exists("exists"),
                LinkStatus::ERROR_ALREADYEXISTS,
                Some(FinalLinkState::FailedExists),
            ),
            (
                PluginError::download_incomplete("partial"),
                LinkStatus::ERROR_DOWNLOAD_INCOMPLETE,
                None,
            ),
            (
                PluginError::download_failed("failed"),
                LinkStatus::ERROR_DOWNLOAD_FAILED,
                Some(FinalLinkState::Failed),
            ),
            (
                PluginError::fatal("fatal"),
                LinkStatus::ERROR_FATAL,
                Some(FinalLinkState::FailedFatal),
            ),
            (
                PluginError::defect("bug"),
                LinkStatus::ERROR_PLUGIN_DEFECT,
                Some(FinalLinkState::PluginDefect),
            ),
            (
                PluginError::skipped(SkipReason::Manual),
                LinkStatus::empty(),
                None,
            ),
            (
                PluginError::decrypter(DecrypterRetryReason::Password, "needs pass"),
                LinkStatus::empty(),
                None,
            ),
            (PluginError::stopped(), LinkStatus::empty(), None),
        ];
        for (err, status, final_state) in cases {
            assert_eq!(err.status, status, "kind {:?}", err.kind);
            assert_eq!(err.status, err.kind.status(), "kind {:?}", err.kind);
            assert_eq!(err.final_link_state(), final_state, "kind {:?}", err.kind);
        }
        assert_eq!(
            PluginError::premium_only("x").value,
            rd_core::VALUE_PREMIUM_ONLY
        );
        assert_eq!(
            PluginError::retry("x", Duration::from_secs(3)).wait,
            Some(Duration::from_secs(3))
        );
    }

    #[test]
    fn decrypter_reasons_serialize_to_legacy_names() {
        let names: Vec<String> = DecrypterRetryReason::ALL
            .iter()
            .map(|r| serde_json::to_string(r).expect("serialize reason"))
            .collect();
        assert_eq!(names.len(), 18);
        assert!(names.contains(&"\"PASSWORD\"".to_string()));
        assert!(names.contains(&"\"AGE_VERIFICATION_REQUIRED\"".to_string()));
        assert!(names.contains(&"\"BLOCKED_BY\"".to_string()));
        assert!(names.contains(&"\"UNSUPPORTED_CAPTCHA\"".to_string()));
        assert!(
            names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == 18
        );
    }
}
