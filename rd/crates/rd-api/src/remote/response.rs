//! RemoteAPI response envelopes and security headers.

use axum::http::HeaderMap;
use serde_json::{json, Value};

use crate::error::ApiError;

/// Default Content-Security-Policy value.
pub const DEFAULT_CSP: &str = "default-src 'self'";
/// Default X-Frame-Options value.
pub const DEFAULT_FRAME_OPTIONS: &str = "DENY";
/// Default Referrer-Policy value.
pub const DEFAULT_REFERRER_POLICY: &str = "no-referrer";

/// Builds the success envelope `{"rid":N,"data":...}`.
#[must_use]
pub fn success_envelope(rid: i64, data: Value) -> Value {
    json!({ "rid": rid, "data": data })
}

/// Builds the error envelope `{"rid":N,"data":null,"error":{"code","message"}}`.
#[must_use]
pub fn error_envelope(rid: i64, error: &ApiError) -> Value {
    json!({
        "rid": rid,
        "data": Value::Null,
        "error": { "code": error.code, "message": error.message }
    })
}

/// Applies default security headers to a response.
pub fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        "content-security-policy",
        DEFAULT_CSP.parse().expect("static header"),
    );
    headers.insert(
        "x-frame-options",
        DEFAULT_FRAME_OPTIONS.parse().expect("static header"),
    );
    headers.insert(
        "referrer-policy",
        DEFAULT_REFERRER_POLICY.parse().expect("static header"),
    );
    headers.insert(
        "x-content-type-options",
        "nosniff".parse().expect("static header"),
    );
}
