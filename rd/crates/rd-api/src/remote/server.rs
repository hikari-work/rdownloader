//! Local RemoteAPI HTTP server (axum, port 3128).

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::Value;
use tokio::net::TcpListener;

use crate::backend::ApiBackend;
use crate::config::ApiConfig;
use crate::error::{ApiError, ServerError};
use crate::myjd::device::generate_device_id;
use crate::remote::auth::{
    authenticate, evaluate_origin, host_allowed, CorsDecision, RateLimiter, SessionStore,
};
use crate::remote::interfaces::dispatch;
use crate::remote::params::{parse_urlencoded, Params};
use crate::remote::response::{apply_security_headers, error_envelope, success_envelope};

/// Maximum JSONP callback identifier length.
const MAX_CALLBACK_LEN: usize = 64;

/// Local RemoteAPI server state.
pub struct RemoteApi {
    config: ApiConfig,
    backend: Arc<dyn ApiBackend>,
    sessions: Arc<SessionStore>,
    limiter: Arc<RateLimiter>,
    device_id: String,
}

impl RemoteApi {
    #[must_use]
    pub fn new(config: ApiConfig, backend: Arc<dyn ApiBackend>) -> Self {
        let device_id = if config.device_id.trim().is_empty() {
            generate_device_id(config.token.expose_secret().as_bytes())
        } else {
            config.device_id.clone()
        };
        let sessions = Arc::new(SessionStore::new(Duration::from_secs(
            config.session_ttl_secs,
        )));
        let limiter = Arc::new(RateLimiter::new(
            config.rate_limit.per_second,
            config.rate_limit.burst,
        ));
        Self {
            config,
            backend,
            sessions,
            limiter,
            device_id,
        }
    }

    #[must_use]
    pub fn config(&self) -> &ApiConfig {
        &self.config
    }

    /// Binds the configured listener; disabled or non-loopback (without
    /// `allow_remote`) configurations are rejected.
    ///
    /// # Errors
    /// Returns [`ServerError::Disabled`], [`ServerError::Config`], or [`ServerError::Io`].
    pub async fn bind(config: &ApiConfig) -> Result<TcpListener, ServerError> {
        if !config.enabled {
            return Err(ServerError::Disabled);
        }
        let addr = format!("{}:{}", config.host, config.port);
        if !config.allow_remote && !crate::remote::auth::is_loopback_authority(&addr) {
            return Err(ServerError::Config(
                "refusing non-loopback bind without allow_remote".to_owned(),
            ));
        }
        Ok(TcpListener::bind(&addr).await?)
    }

    pub fn router(self) -> Router {
        Router::new().fallback(handle).with_state(Arc::new(self))
    }

    /// Serves until the listener fails.
    ///
    /// # Errors
    /// Returns [`ServerError::Io`] when the server stops with an I/O error.
    pub async fn serve(self, listener: TcpListener) -> Result<(), ServerError> {
        axum::serve(listener, self.router()).await?;
        Ok(())
    }
}

fn base_headers(response: &mut Response<Body>, cors: &CorsDecision, include_preflight: bool) {
    let headers = response.headers_mut();
    apply_security_headers(headers);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(origin) = cors.header_value() {
        if let Ok(value) = HeaderValue::from_str(origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        if matches!(cors, CorsDecision::Echo(_)) {
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
        if include_preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type"),
            );
        }
    }
}

fn json_response(
    rid: i64,
    result: Result<Value, ApiError>,
    cors: &CorsDecision,
    callback: Option<&str>,
) -> Response<Body> {
    let (mut status, envelope) = match result {
        Ok(data) => (StatusCode::OK, success_envelope(rid, data)),
        Err(err) => {
            let code =
                StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (code, error_envelope(rid, &err))
        }
    };
    let json = match serde_json::to_string(&envelope) {
        Ok(json) => json,
        Err(_) => {
            status = StatusCode::INTERNAL_SERVER_ERROR;
            let fallback = ApiError::internal("response serialization failed");
            serde_json::to_string(&error_envelope(rid, &fallback)).unwrap_or_else(|_| {
                r#"{"rid":-1,"data":null,"error":{"code":"BACKEND_ERROR","message":"response serialization failed"}}"#.to_owned()
            })
        }
    };
    let (content_type, body) = match callback {
        Some(cb) => (
            "application/javascript; charset=utf-8",
            format!("{cb}({json});"),
        ),
        None => ("application/json; charset=utf-8", json),
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"RDownloader\""),
        );
    }
    base_headers(&mut response, cors, false);
    response
}

fn preflight_response(cors: &CorsDecision) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    base_headers(&mut response, cors, true);
    response
}

fn valid_callback(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_CALLBACK_LEN {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}

async fn handle(State(api): State<Arc<RemoteApi>>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or("").to_owned();
    let headers = parts.headers;

    let mut pairs = parse_urlencoded(&query);
    let rid = pairs
        .iter()
        .find(|(k, _)| k == "rid")
        .and_then(|(_, v)| v.parse::<i64>().ok())
        .unwrap_or(-1);
    let callback = pairs
        .iter()
        .find(|(k, _)| k == "callback")
        .map(|(_, v)| v.clone());

    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !host_allowed(host_header, &api.config) {
        return json_response(
            rid,
            Err(ApiError::forbidden(
                "HOST_NOT_ALLOWED",
                "host header rejected",
            )),
            &CorsDecision::None,
            None,
        );
    }

    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let cors = match &origin {
        Some(o) => match evaluate_origin(o, &api.config) {
            Ok(decision) => decision,
            Err(err) => return json_response(rid, Err(err), &CorsDecision::None, None),
        },
        None => CorsDecision::None,
    };

    if method == Method::OPTIONS {
        return preflight_response(&cors);
    }
    if method != Method::GET && method != Method::POST {
        return json_response(
            rid,
            Err(ApiError::new(
                405,
                "METHOD_NOT_ALLOWED",
                "only GET and POST are supported",
            )),
            &cors,
            None,
        );
    }

    let rate_key = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("anonymous");
    if !api.limiter.check(rate_key) {
        return json_response(
            rid,
            Err(ApiError::new(429, "RATE_LIMITED", "too many requests")),
            &cors,
            None,
        );
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let cookie_header = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let identity = match authenticate(auth_header, cookie_header, &api.config, &api.sessions) {
        Ok(identity) => identity,
        Err(err) => return json_response(rid, Err(err), &cors, None),
    };

    let body_bytes = if method == Method::POST {
        match to_bytes(body, api.config.body_limit_bytes).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return json_response(
                    rid,
                    Err(ApiError::new(
                        413,
                        "BODY_TOO_LARGE",
                        "request body exceeds limit",
                    )),
                    &cors,
                    None,
                )
            }
        }
    } else {
        axum::body::Bytes::new()
    };

    let mut body_json: Option<Value> = None;
    if !body_bytes.is_empty() {
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let text = String::from_utf8_lossy(&body_bytes);
        let looks_json = content_type.to_ascii_lowercase().contains("json")
            || text.trim_start().starts_with('{')
            || text.trim_start().starts_with('[');
        if looks_json {
            match serde_json::from_str::<Value>(&text) {
                Ok(value) => body_json = Some(value),
                Err(_) => {
                    return json_response(
                        rid,
                        Err(ApiError::bad_request("invalid json body")),
                        &cors,
                        None,
                    )
                }
            }
        } else {
            pairs.extend(parse_urlencoded(&text));
        }
    }
    let params = Params::new(pairs, body_json);

    let callback = match callback {
        Some(cb) => {
            if !api.config.jsonp_enabled {
                return json_response(
                    rid,
                    Err(ApiError::new(
                        400,
                        "JSONP_DISABLED",
                        "jsonp callback is disabled",
                    )),
                    &cors,
                    None,
                );
            }
            if !valid_callback(&cb) {
                return json_response(
                    rid,
                    Err(ApiError::bad_request("invalid callback name")),
                    &cors,
                    None,
                );
            }
            Some(cb)
        }
        None => None,
    };

    if path.trim_end_matches('/') == "/api/v1/session" {
        if method != Method::POST {
            return json_response(
                rid,
                Err(ApiError::new(405, "METHOD_NOT_ALLOWED", "use POST")),
                &cors,
                callback.as_deref(),
            );
        }
        if !identity.via_token {
            return json_response(
                rid,
                Err(ApiError::forbidden(
                    "FORBIDDEN_SCOPE",
                    "session cannot mint sessions",
                )),
                &cors,
                callback.as_deref(),
            );
        }
        let sid = api.sessions.issue(identity.scopes);
        let data = serde_json::json!({
            "session": sid,
            "expiresInSecs": api.sessions.ttl().as_secs(),
            "scopes": identity.scopes.bits(),
        });
        return json_response(rid, Ok(data), &cors, callback.as_deref());
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    if segments.len() != 2 || segments[0].is_empty() || segments[1].is_empty() {
        return json_response(
            rid,
            Err(ApiError::not_found(
                "UNKNOWN_NAMESPACE",
                "unknown namespace",
            )),
            &cors,
            callback.as_deref(),
        );
    }
    let result = dispatch(
        api.backend.as_ref(),
        &api.device_id,
        segments[0],
        segments[1],
        &params,
        identity.scopes,
    )
    .await;
    json_response(rid, result, &cors, callback.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{ApiBackend, MemoryBackend};
    use crate::config::AuthScopes;
    use crate::testing::{send, spawn_router, TestResponse};
    use base64::Engine as _;
    use std::net::SocketAddr;

    fn config() -> ApiConfig {
        let mut cfg = ApiConfig::enabled_with_token("test-token");
        cfg.rate_limit.per_second = 1000.0;
        cfg.rate_limit.burst = 1000.0;
        cfg
    }

    async fn start(cfg: ApiConfig) -> (SocketAddr, Arc<MemoryBackend>) {
        let backend = Arc::new(MemoryBackend::new());
        let api = RemoteApi::new(cfg, backend.clone());
        let addr = spawn_router(api.router()).await;
        (addr, backend)
    }

    const AUTH: (&str, &str) = ("Authorization", "Bearer test-token");

    async fn get(addr: SocketAddr, path: &str) -> TestResponse {
        send(addr, "GET", path, "127.0.0.1:3128", &[AUTH], "").await
    }

    #[tokio::test]
    async fn auth_required_and_token_variants_work() {
        let (addr, _) = start(config()).await;

        let missing = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[],
            "",
        )
        .await;
        assert_eq!(missing.status, 401);
        assert_eq!(missing.json()["error"]["code"], "AUTH_REQUIRED");

        let wrong = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Authorization", "Bearer wrong-token")],
            "",
        )
        .await;
        assert_eq!(wrong.status, 401);

        let ok = get(addr, "/downloadsV2/queryLinks").await;
        assert_eq!(ok.status, 200);

        let basic = base64::engine::general_purpose::STANDARD.encode("anyuser:test-token");
        let basic_resp = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Authorization", &format!("Basic {basic}"))],
            "",
        )
        .await;
        assert_eq!(basic_resp.status, 200);

        let bad_basic = base64::engine::general_purpose::STANDARD.encode("anyuser:wrong");
        let bad_basic_resp = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Authorization", &format!("Basic {bad_basic}"))],
            "",
        )
        .await;
        assert_eq!(bad_basic_resp.status, 401);
    }

    #[tokio::test]
    async fn session_issue_works_and_expires() {
        let (addr, _) = start(config()).await;
        let minted = send(
            addr,
            "POST",
            "/api/v1/session",
            "127.0.0.1:3128",
            &[AUTH],
            "",
        )
        .await;
        assert_eq!(minted.status, 200);
        let sid = minted.json()["data"]["session"]
            .as_str()
            .expect("sid")
            .to_owned();

        let bearer = format!("Bearer {sid}");
        let via_bearer = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Authorization", &bearer)],
            "",
        )
        .await;
        assert_eq!(via_bearer.status, 200);

        let cookie = format!("APISID={sid}");
        let via_cookie = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Cookie", &cookie)],
            "",
        )
        .await;
        assert_eq!(via_cookie.status, 200);

        let mut expiring = config();
        expiring.session_ttl_secs = 0;
        let (expired_addr, _) = start(expiring).await;
        let minted = send(
            expired_addr,
            "POST",
            "/api/v1/session",
            "127.0.0.1:3128",
            &[AUTH],
            "",
        )
        .await;
        let sid = minted.json()["data"]["session"]
            .as_str()
            .expect("sid")
            .to_owned();
        let bearer = format!("Bearer {sid}");
        let expired = send(
            expired_addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[("Authorization", &bearer)],
            "",
        )
        .await;
        assert_eq!(expired.status, 401);
    }

    #[tokio::test]
    async fn rid_envelope_and_unknown_namespace_error() {
        let (addr, _) = start(config()).await;
        let ok = get(addr, "/downloadsV2/queryLinks?rid=42").await;
        assert_eq!(ok.status, 200);
        let json = ok.json();
        assert_eq!(json["rid"], 42);
        assert!(json["data"].is_array());

        let unknown = get(addr, "/nope/queryLinks?rid=7").await;
        assert_eq!(unknown.status, 404);
        let json = unknown.json();
        assert_eq!(json["rid"], 7);
        assert!(json["data"].is_null());
        assert_eq!(json["error"]["code"], "UNKNOWN_NAMESPACE");

        let unknown_method = get(addr, "/downloadsV2/nope?rid=8").await;
        assert_eq!(unknown_method.status, 404);
        assert_eq!(unknown_method.json()["error"]["code"], "UNKNOWN_METHOD");
    }

    #[tokio::test]
    async fn jsonp_disabled_by_default_and_works_when_enabled() {
        let (addr, _) = start(config()).await;
        let rejected = get(addr, "/downloadsV2/queryLinks?callback=cb&rid=1").await;
        assert_eq!(rejected.status, 400);
        assert_eq!(rejected.json()["error"]["code"], "JSONP_DISABLED");

        let mut cfg = config();
        cfg.jsonp_enabled = true;
        let (jsonp_addr, _) = start(cfg).await;
        let ok = get(jsonp_addr, "/downloadsV2/queryLinks?callback=cb").await;
        assert_eq!(ok.status, 200);
        assert!(ok.body.starts_with("cb("), "body: {}", ok.body);
        assert!(ok
            .header("content-type")
            .unwrap_or("")
            .contains("javascript"));
        let bad = get(jsonp_addr, "/downloadsV2/queryLinks?callback=1bad").await;
        assert_eq!(bad.status, 400);
    }

    #[tokio::test]
    async fn security_headers_cors_and_host_validation() {
        let (addr, _) = start(config()).await;
        let ok = get(addr, "/downloadsV2/queryLinks").await;
        assert_eq!(
            ok.header("content-security-policy"),
            Some("default-src 'self'")
        );
        assert_eq!(ok.header("x-frame-options"), Some("DENY"));
        assert_eq!(ok.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(ok.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(ok.header("access-control-allow-origin"), None);

        let evil_host = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "evil.com:3128",
            &[AUTH],
            "",
        )
        .await;
        assert_eq!(evil_host.status, 403);
        assert_eq!(evil_host.json()["error"]["code"], "HOST_NOT_ALLOWED");

        let evil_origin = send(
            addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[AUTH, ("Origin", "https://evil.example")],
            "",
        )
        .await;
        assert_eq!(evil_origin.status, 403);
        assert_eq!(evil_origin.header("access-control-allow-origin"), None);

        let mut cfg = config();
        cfg.cors_allowlist = vec!["https://app.example".to_owned()];
        let (allow_addr, _) = start(cfg).await;
        let allowed = send(
            allow_addr,
            "GET",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[AUTH, ("Origin", "https://app.example")],
            "",
        )
        .await;
        assert_eq!(
            allowed.header("access-control-allow-origin"),
            Some("https://app.example")
        );
        assert_eq!(allowed.header("access-control-allow-credentials"), None);
    }

    #[tokio::test]
    async fn rate_limit_returns_429_after_burst() {
        let mut cfg = config();
        cfg.rate_limit.per_second = 0.001;
        cfg.rate_limit.burst = 2.0;
        let (addr, _) = start(cfg).await;
        assert_eq!(get(addr, "/downloadsV2/queryLinks").await.status, 200);
        assert_eq!(get(addr, "/downloadsV2/queryLinks").await.status, 200);
        let limited = get(addr, "/downloadsV2/queryLinks?rid=9").await;
        assert_eq!(limited.status, 429);
        let json = limited.json();
        assert_eq!(json["rid"], 9);
        assert_eq!(json["error"]["code"], "RATE_LIMITED");
    }

    #[tokio::test]
    async fn add_query_links_pagination_and_field_flags() {
        let (addr, _) = start(config()).await;
        let added = send(
            addr,
            "POST",
            "/linkgrabberV2/addLinks?url=http%3A%2F%2Fa%2F1&url=http%3A%2F%2Fa%2F2&url=http%3A%2F%2Fa%2F3&packageName=pkg",
            "127.0.0.1:3128",
            &[AUTH],
            "",
        )
        .await;
        assert_eq!(added.status, 200);
        assert_eq!(
            added.json()["data"]["linkIds"]
                .as_array()
                .expect("ids")
                .len(),
            3
        );

        let page = get(
            addr,
            "/linkgrabberV2/queryLinks?startAt=1&maxResults=1&url=false",
        )
        .await;
        assert_eq!(page.status, 200);
        let json = page.json();
        let items = json["data"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "2");
        assert!(
            items[0].get("url").is_none(),
            "url should be omitted: {:?}",
            items[0]
        );
        assert!(items[0].get("size").is_some());

        let full = get(addr, "/linkgrabberV2/queryLinks").await;
        let full_json = full.json();
        let full_items = full_json["data"].as_array().expect("array");
        assert_eq!(full_items.len(), 3);
        assert_eq!(full_items[0]["url"], "http://a/1");
    }

    #[tokio::test]
    async fn scope_gating_blocks_system_with_narrow_token() {
        let mut cfg = config();
        cfg.token_scopes = AuthScopes::READ;
        let (addr, _) = start(cfg).await;
        let info = get(addr, "/system/getSystemInfos").await;
        assert_eq!(info.status, 200);
        let shutdown = get(addr, "/system/shutdown").await;
        assert_eq!(shutdown.status, 403);
        assert_eq!(shutdown.json()["error"]["code"], "FORBIDDEN_SCOPE");
        let config_set = get(
            addr,
            "/config/set?interfaceName=general&key=MaxSimultaneDownloads&value=4",
        )
        .await;
        assert_eq!(config_set.status, 403);
    }

    #[tokio::test]
    async fn backend_errors_and_method_rules() {
        let (addr, _) = start(config()).await;
        let bad = get(addr, "/linkgrabberV2/addLinks").await;
        assert_eq!(bad.status, 400);
        assert_eq!(bad.json()["error"]["code"], "BAD_REQUEST");

        let put = send(
            addr,
            "PUT",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[AUTH],
            "",
        )
        .await;
        assert_eq!(put.status, 405);

        let options = send(
            addr,
            "OPTIONS",
            "/downloadsV2/queryLinks",
            "127.0.0.1:3128",
            &[],
            "",
        )
        .await;
        assert_eq!(options.status, 200);
        assert_eq!(options.header("content-length"), Some("0"));
    }

    #[tokio::test]
    async fn backend_receives_mutations() {
        let (addr, backend) = start(config()).await;
        let added = get(addr, "/linkgrabberV2/addLinks?url=http%3A%2F%2Fa%2F1").await;
        assert_eq!(added.status, 200);
        let confirmed = get(addr, "/linkgrabberV2/confirm").await;
        assert_eq!(confirmed.status, 200);
        let downloads = backend
            .query_links(
                crate::backend::ListKind::Downloads,
                &crate::backend::QueryOptions::default(),
            )
            .await
            .expect("query");
        assert_eq!(downloads.len(), 1);
        let grabber = backend
            .query_links(
                crate::backend::ListKind::LinkGrabber,
                &crate::backend::QueryOptions::default(),
            )
            .await
            .expect("query");
        assert!(grabber.is_empty());

        let config_set = get(
            addr,
            "/config/set?interfaceName=general&key=MaxSimultaneDownloads&value=4",
        )
        .await;
        assert_eq!(config_set.status, 200);
        let got = get(
            addr,
            "/config/get?interfaceName=general&key=MaxSimultaneDownloads",
        )
        .await;
        assert_eq!(got.status, 200);
        assert_eq!(got.json()["data"]["value"], 4);
    }

    #[tokio::test]
    async fn bind_refuses_disabled_and_non_loopback() {
        let disabled = ApiConfig::default();
        assert!(matches!(
            RemoteApi::bind(&disabled).await,
            Err(ServerError::Disabled)
        ));

        let mut remote = ApiConfig::enabled_with_token("t");
        remote.host = "0.0.0.0".to_owned();
        remote.port = 0;
        assert!(matches!(
            RemoteApi::bind(&remote).await,
            Err(ServerError::Config(_))
        ));
    }

    #[test]
    fn config_debug_redacts_token() {
        let cfg = ApiConfig::enabled_with_token("super-secret-token");
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("super-secret-token"));
        assert!(debug.contains("[redacted]"));
    }
}
