//! Shared HTTP profile and error mapping for built-in plugins.

use std::time::Duration;

use rd_http::{BrowserProfile, HttpError};
use rd_plugin_api::PluginError;

/// Browser profile with error statuses visible so plugins can classify them; 401/407 stay auth errors.
pub(crate) fn plugin_profile() -> BrowserProfile {
    let mut profile = BrowserProfile::new();
    for status in 400..=599u16 {
        if status != 401 && status != 407 {
            profile.allow_status(status);
        }
    }
    profile
}

/// Map transport failures onto the plugin error contract.
pub(crate) fn map_http_error(err: HttpError) -> PluginError {
    match err {
        HttpError::Cancelled => PluginError::stopped(),
        other => PluginError::retry(other.to_string(), Duration::from_secs(30)),
    }
}
