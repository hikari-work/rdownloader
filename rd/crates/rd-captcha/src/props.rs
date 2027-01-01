//! Pure helpers for reading captcha challenge metadata from `properties`.

use rd_core::{CaptchaChallenge, CaptchaId, LinkId};
use serde_json::Value;

/// Priority property key (higher value runs first, FIFO on ties).
pub const PROP_PRIORITY: &str = "priority";
/// Link id property key.
pub const PROP_LINK_ID: &str = "link_id";
/// Package name property key.
pub const PROP_PACKAGE: &str = "package";
/// Same-IP-required property key.
pub const PROP_SAME_IP_REQUIRED: &str = "same_ip_required";
/// Challenge has a proxy available property key.
pub const PROP_HAS_PROXY: &str = "has_proxy";
/// Crawler-origin challenge property key.
pub const PROP_CRAWLER: &str = "crawler";
/// Token site key property key.
pub const PROP_SITE_KEY: &str = "site_key";
/// User-facing explain property key.
pub const PROP_EXPLAIN: &str = "explain";

fn bool_prop(challenge: &CaptchaChallenge, key: &str) -> bool {
    match challenge.properties.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        Some(Value::Number(n)) => n.as_i64().is_some_and(|v| v != 0),
        _ => false,
    }
}

/// Link this challenge belongs to, if any.
pub fn challenge_link_id(challenge: &CaptchaChallenge) -> Option<LinkId> {
    match challenge.properties.get(PROP_LINK_ID) {
        Some(Value::Number(n)) => n.as_u64().map(LinkId),
        Some(Value::String(s)) => s.parse::<u64>().ok().map(LinkId),
        _ => None,
    }
}

/// Queue priority; higher runs first, ties preserve arrival order.
pub fn challenge_priority(challenge: &CaptchaChallenge) -> i64 {
    match challenge.properties.get(PROP_PRIORITY) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

/// Package name attached to this challenge.
pub fn challenge_package(challenge: &CaptchaChallenge) -> Option<&str> {
    challenge
        .properties
        .get(PROP_PACKAGE)
        .and_then(Value::as_str)
}

/// True when the hoster requires the solving IP to match the download IP.
pub fn challenge_requires_same_ip(challenge: &CaptchaChallenge) -> bool {
    bool_prop(challenge, PROP_SAME_IP_REQUIRED)
}

/// True when a proxy is available for this challenge.
pub fn challenge_has_proxy(challenge: &CaptchaChallenge) -> bool {
    bool_prop(challenge, PROP_HAS_PROXY)
}

/// True for crawler-originated challenges.
pub fn challenge_is_crawler(challenge: &CaptchaChallenge) -> bool {
    bool_prop(challenge, PROP_CRAWLER)
}

/// Optional site key for token captchas.
pub fn challenge_site_key(challenge: &CaptchaChallenge) -> Option<&str> {
    challenge
        .properties
        .get(PROP_SITE_KEY)
        .and_then(Value::as_str)
}

/// Optional user-facing explain text.
pub fn challenge_explain(challenge: &CaptchaChallenge) -> Option<&str> {
    challenge
        .properties
        .get(PROP_EXPLAIN)
        .and_then(Value::as_str)
}

/// Explicit challenge id property override (session blacklist entries).
pub fn challenge_id_matches(challenge: &CaptchaChallenge, id: CaptchaId) -> bool {
    challenge.id == id
}
