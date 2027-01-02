//! Shared manifest builder and HTTP helpers for native hoster plugins.

use chrono::{NaiveDate, NaiveDateTime, TimeZone, Utc};
use rd_http::{BrowserProfile, CookieJar, RequestSpec, Response};
use rd_plugin_api::{
    EntryKind, ManifestEntry, PluginContext, PluginError, PluginFeatures, PluginKind,
    PluginManifest,
};
use serde_json::Value;

use crate::http_util::{map_http_error, plugin_profile};

pub(crate) fn hoster_manifest(
    id: &str,
    name: &str,
    hosts: &[&str],
    url_patterns: &[&str],
    features: PluginFeatures,
) -> PluginManifest {
    PluginManifest {
        id: id.to_string(),
        kind: PluginKind::Host,
        name: name.to_string(),
        display_name: hosts.first().map(|host| (*host).to_string()),
        version: "1.0.0".to_string(),
        api_version: 1,
        min_app_version: None,
        entry: ManifestEntry {
            kind: EntryKind::Native,
            file: None,
            sha256: None,
        },
        hosts: hosts.iter().map(|host| (*host).to_string()).collect(),
        url_patterns: url_patterns
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect(),
        extensions: Vec::new(),
        features,
        max_concurrent: None,
        config_schema: None,
        dependencies: Vec::new(),
        extra: Default::default(),
    }
}

/// Browser profile seeded with the account cookie jar.
pub(crate) fn login_profile(cookies: &CookieJar) -> BrowserProfile {
    let mut profile = plugin_profile();
    profile.cookies = cookies.clone();
    profile
}

/// Send one request while honoring plugin cancellation.
pub(crate) async fn send(
    cx: &PluginContext,
    profile: &mut BrowserProfile,
    spec: RequestSpec,
) -> Result<Response, PluginError> {
    tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => Err(PluginError::stopped()),
        result = cx.http.request(profile, spec) => result.map_err(map_http_error),
    }
}

/// Drain a response body while honoring plugin cancellation.
pub(crate) async fn body_text(
    cx: &PluginContext,
    response: Response,
) -> Result<String, PluginError> {
    tokio::select! {
        biased;
        _ = cx.cancel.cancelled() => Err(PluginError::stopped()),
        result = response.body.text() => result.map_err(map_http_error),
    }
}

/// Encode form fields as `application/x-www-form-urlencoded`.
pub(crate) fn encode_form(fields: &[(String, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

/// Parse a JSON response body or fail as a plugin defect.
pub(crate) fn parse_json(label: &str, body: &str) -> Result<Value, PluginError> {
    serde_json::from_str(body).map_err(|_| PluginError::defect(format!("{label}: invalid json")))
}

/// Number or numeric string as `i64`.
pub(crate) fn value_as_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            number
                .as_f64()
                .filter(|v| v.is_finite() && v.fract() == 0.0)
                .map(|v| v as i64)
        }),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Parse a datetime string (UTC) to epoch ms.
pub(crate) fn parse_datetime_ms(raw: &str, format: &str) -> Option<i64> {
    let parsed = NaiveDateTime::parse_from_str(raw.trim(), format).ok()?;
    Some(Utc.from_utc_datetime(&parsed).timestamp_millis())
}

/// Parse a date-only string to end-of-day (23:59:59 UTC) epoch ms.
pub(crate) fn parse_date_end_of_day_ms(raw: &str, format: &str) -> Option<i64> {
    let date = NaiveDate::parse_from_str(raw.trim(), format).ok()?;
    let parsed = date.and_hms_opt(23, 59, 59)?;
    Some(Utc.from_utc_datetime(&parsed).timestamp_millis())
}
