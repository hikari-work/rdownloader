//! Site-URL privacy filtering for interactive/browser and external solvers
//! (docs/rust-gpui/11-captcha.md §18).

use rd_core::CaptchaKind;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::settings::PrivacyLevel;

/// Reason a challenge cannot be exposed under the configured privacy level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrivacyVeto {
    /// Challenge type needs the full interactive URL, which `STRICT` forbids.
    #[error("full url required under strict privacy")]
    FullUrlRequired,
}

/// True when the captcha kind needs the full interactive page URL to be solved.
pub fn kind_requires_full_url(kind: CaptchaKind) -> bool {
    matches!(
        kind,
        CaptchaKind::Recaptcha
            | CaptchaKind::Hcaptcha
            | CaptchaKind::Turnstile
            | CaptchaKind::Geetest
            | CaptchaKind::Pow
            | CaptchaKind::Altcha
            | CaptchaKind::CutCaptcha
            | CaptchaKind::Oauth
    )
}

/// Reduce a URL to `scheme://host[:port]`; returns `None` for unparseable input.
pub fn reduce_to_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    let host = url.host_str()?;
    let mut origin = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Some(origin)
}

/// Apply the configured privacy level to a challenge site URL.
///
/// - `Auto`: omit URL when solving does not need it, keep full URL for page-URL kinds.
/// - `Normal`: always reduce to origin.
/// - `Strict`: origin only; veto page-URL kinds with [`PrivacyVeto::FullUrlRequired`].
pub fn filter_site_url(
    kind: CaptchaKind,
    site_url: Option<&str>,
    level: PrivacyLevel,
) -> Result<Option<String>, PrivacyVeto> {
    let Some(raw) = site_url.filter(|s| !s.is_empty()) else {
        return match level {
            PrivacyLevel::Strict if kind_requires_full_url(kind) => {
                Err(PrivacyVeto::FullUrlRequired)
            }
            _ => Ok(None),
        };
    };
    match level {
        PrivacyLevel::Auto => {
            if kind_requires_full_url(kind) {
                Ok(Some(raw.to_owned()))
            } else {
                Ok(None)
            }
        }
        PrivacyLevel::Normal => Ok(reduce_to_origin(raw)),
        PrivacyLevel::Strict => {
            if kind_requires_full_url(kind) {
                Err(PrivacyVeto::FullUrlRequired)
            } else {
                Ok(reduce_to_origin(raw))
            }
        }
    }
}

/// Serializable view of a challenge's URL exposure for events/tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyReport {
    /// Effective privacy level.
    pub level: PrivacyLevel,
    /// URL that will be shared with a remote/browser solver, if any.
    pub shared_url: Option<String>,
}
