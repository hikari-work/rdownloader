//! Decrypter failure mapping and `LinkCrawlerRetry` placeholder URLs
//! (docs/rust-gpui/07-linkgrabber-and-crawler.md §6, `jd/plugins/PluginForDecrypt.java`).

use rd_plugin_api::{
    DecrypterRetryReason, PluginConfigStore, PluginError, PluginErrorKind, RetryReason,
};

/// Synthetic host and plugin name of decrypter retry placeholders.
pub const RETRY_HOST: &str = "LinkCrawlerRetry";
/// Scheme used by placeholder URLs that encode original URL and retry reason.
pub const RETRY_SCHEME: &str = "linkcrawlerretry";

/// What the crawler does with a decrypter failure carrying `reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAction {
    /// `FILE_NOT_FOUND`: permanent offline link in the `POFFLINE` package.
    PermanentOffline,
    /// Empty content reasons: drop without error.
    Filter,
    /// Unsupported content/captcha: visible error, no retry.
    Unsupported,
    /// Plugin bug: log defect and surface error, no retry.
    PluginDefect,
    /// Manual retry placeholder; visible, never auto-retried.
    Placeholder {
        /// True for temporary availability blocks (geo/IP/blocked).
        temp_unavailable: bool,
    },
    /// Delayed automatic retry bounded by config; placeholder once exhausted.
    DelayedRetry,
}

/// Map one of the 18 legacy retry reasons to its crawler behavior.
pub const fn action(reason: DecrypterRetryReason) -> RetryAction {
    use DecrypterRetryReason as R;
    match reason {
        R::FileNotFound => RetryAction::PermanentOffline,
        R::EmptyFolder | R::EmptyProfile | R::EmptySearchQuery => RetryAction::Filter,
        R::UnsupportedDrm | R::UnsupportedLivestream | R::UnsupportedCaptcha => {
            RetryAction::Unsupported
        }
        R::PluginDefect => RetryAction::PluginDefect,
        R::Host | R::HostRateLimit => RetryAction::DelayedRetry,
        R::Geo | R::Ip | R::BlockedBy => RetryAction::Placeholder {
            temp_unavailable: true,
        },
        R::AgeVerificationRequired
        | R::Captcha
        | R::NoAccount
        | R::PluginSettings
        | R::Password => RetryAction::Placeholder {
            temp_unavailable: false,
        },
    }
}

/// Extract the decrypter retry reason carried by `err`, if any.
///
/// Explicit `Decrypter(reason)` values win; generic error kinds map to the closest legacy
/// `PluginForDecrypt.decryptLink` reason. `None` means the link was skipped/stopped.
pub fn reason_from_error(err: &PluginError) -> Option<DecrypterRetryReason> {
    if let Some(RetryReason::Decrypter(reason)) = &err.retry {
        return Some(*reason);
    }
    use DecrypterRetryReason as R;
    match &err.kind {
        PluginErrorKind::Decrypter(reason) => Some(*reason),
        PluginErrorKind::Offline | PluginErrorKind::FileNotFound => Some(R::FileNotFound),
        PluginErrorKind::CaptchaRequired => Some(R::Captcha),
        PluginErrorKind::PremiumOnly
        | PluginErrorKind::AccountRequired
        | PluginErrorKind::AccountInvalid => Some(R::NoAccount),
        PluginErrorKind::IpBlocked => Some(R::Ip),
        PluginErrorKind::TempUnavailable
        | PluginErrorKind::HosterTempUnavailable
        | PluginErrorKind::Retry => Some(R::Host),
        PluginErrorKind::PluginDefect => Some(R::PluginDefect),
        PluginErrorKind::Skip(_)
        | PluginErrorKind::ConditionalSkip(_)
        | PluginErrorKind::Stopped => None,
        _ => Some(R::PluginDefect),
    }
}

/// Reason name from the wire spelling.
pub fn reason_from_name(name: &str) -> Option<DecrypterRetryReason> {
    DecrypterRetryReason::ALL
        .iter()
        .copied()
        .find(|reason| reason.as_str().eq_ignore_ascii_case(name.trim()))
}

/// True when the user configured this retry reason to be ignored.
///
/// Reads `ignore_retry_tasks` (array of reason names) from the plugin config store.
pub fn retry_ignored(config: &dyn PluginConfigStore, reason: DecrypterRetryReason) -> bool {
    for key in ["ignore_retry_tasks", "plugins.ignore_retry_tasks"] {
        let Some(entries) = config.get(key) else {
            continue;
        };
        let Some(entries) = entries.as_array() else {
            continue;
        };
        if entries.iter().any(|entry| {
            entry
                .as_str()
                .and_then(reason_from_name)
                .is_some_and(|listed| listed == reason)
        }) {
            return true;
        }
    }
    false
}

/// True when `raw` is a `LinkCrawlerRetry` placeholder URL.
pub fn is_retry_placeholder_url(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    trimmed.len() >= RETRY_SCHEME.len() + 3
        && trimmed[..RETRY_SCHEME.len()].eq_ignore_ascii_case(RETRY_SCHEME)
        && trimmed[RETRY_SCHEME.len()..].starts_with("://")
}

/// Encode `original_url` and `reason` into a `linkcrawlerretry://` placeholder URL.
pub fn retry_placeholder_url(reason: DecrypterRetryReason, original_url: &str) -> String {
    format!(
        "{RETRY_SCHEME}://{}/{}",
        reason.as_str().to_ascii_lowercase(),
        percent_encode(original_url)
    )
}

/// Decode a placeholder URL back into `(reason, original_url)`.
pub fn parse_retry_placeholder_url(raw: &str) -> Option<(DecrypterRetryReason, String)> {
    if !is_retry_placeholder_url(raw) {
        return None;
    }
    let rest = &raw.trim_start()[RETRY_SCHEME.len() + 3..];
    let (reason_name, target) = rest.split_once('/')?;
    let reason = reason_from_name(reason_name)?;
    let original = percent_decode(target)?;
    if original.is_empty() {
        return None;
    }
    Some((reason, original))
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = bytes.get(index + 1).copied()?;
            let low = bytes.get(index + 2).copied()?;
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            out.push(hex(high)? * 16 + hex(low)?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_eighteen_reasons_have_behavior() {
        let expected = [
            (
                DecrypterRetryReason::AgeVerificationRequired,
                RetryAction::Placeholder {
                    temp_unavailable: false,
                },
            ),
            (
                DecrypterRetryReason::Captcha,
                RetryAction::Placeholder {
                    temp_unavailable: false,
                },
            ),
            (DecrypterRetryReason::EmptyFolder, RetryAction::Filter),
            (DecrypterRetryReason::EmptyProfile, RetryAction::Filter),
            (DecrypterRetryReason::EmptySearchQuery, RetryAction::Filter),
            (
                DecrypterRetryReason::NoAccount,
                RetryAction::Placeholder {
                    temp_unavailable: false,
                },
            ),
            (
                DecrypterRetryReason::FileNotFound,
                RetryAction::PermanentOffline,
            ),
            (
                DecrypterRetryReason::PluginDefect,
                RetryAction::PluginDefect,
            ),
            (
                DecrypterRetryReason::PluginSettings,
                RetryAction::Placeholder {
                    temp_unavailable: false,
                },
            ),
            (
                DecrypterRetryReason::Password,
                RetryAction::Placeholder {
                    temp_unavailable: false,
                },
            ),
            (DecrypterRetryReason::Host, RetryAction::DelayedRetry),
            (
                DecrypterRetryReason::HostRateLimit,
                RetryAction::DelayedRetry,
            ),
            (
                DecrypterRetryReason::Geo,
                RetryAction::Placeholder {
                    temp_unavailable: true,
                },
            ),
            (
                DecrypterRetryReason::Ip,
                RetryAction::Placeholder {
                    temp_unavailable: true,
                },
            ),
            (
                DecrypterRetryReason::UnsupportedLivestream,
                RetryAction::Unsupported,
            ),
            (
                DecrypterRetryReason::UnsupportedDrm,
                RetryAction::Unsupported,
            ),
            (
                DecrypterRetryReason::UnsupportedCaptcha,
                RetryAction::Unsupported,
            ),
            (
                DecrypterRetryReason::BlockedBy,
                RetryAction::Placeholder {
                    temp_unavailable: true,
                },
            ),
        ];
        assert_eq!(expected.len(), 18);
        for (reason, expected_action) in expected {
            assert_eq!(action(reason), expected_action, "{reason}");
        }
    }

    #[test]
    fn placeholder_url_round_trips_reason_and_original() {
        let original = "https://crypt.test/folder?a=1&b=ü#frag";
        for reason in DecrypterRetryReason::ALL {
            let url = retry_placeholder_url(reason, original);
            assert!(is_retry_placeholder_url(&url));
            assert_eq!(
                parse_retry_placeholder_url(&url),
                Some((reason, original.to_string()))
            );
        }
        assert!(!is_retry_placeholder_url("https://crypt.test/x"));
        assert_eq!(
            parse_retry_placeholder_url("linkcrawlerretry://bogus/x"),
            None
        );
    }
}
