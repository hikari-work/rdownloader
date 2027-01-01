//! CNL2 / FlashGot localhost router (port 9666).
//!
//! Origin allowlist defaults to empty; unknown browser origins require
//! confirmation through [`OriginConfirmer`] (default deny). CORS never emits
//! `*`; unknown origins never receive `Access-Control-Allow-Origin`.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use base64::Engine as _;
use rd_security::SecretString;
use tokio::net::TcpListener;

use crate::backend::{ApiBackend, ListKind};
use crate::config::Cnl2Config;
use crate::error::ServerError;
use crate::myjd::crypto::constant_time_eq;
use crate::remote::auth::{is_loopback_authority, CorsDecision};
use crate::remote::params::parse_urlencoded;
use crate::remote::params::Params;

/// Maximum CNL2 request body size.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Asks the user (or host policy) whether an unknown web origin may submit links.
#[async_trait]
pub trait OriginConfirmer: Send + Sync {
    /// Returns true when the origin is allowed for this request.
    async fn confirm(&self, origin: &str, links: &[String]) -> bool;
}

/// Default confirmer that denies every unknown origin.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAll;

#[async_trait]
impl OriginConfirmer for DenyAll {
    async fn confirm(&self, _origin: &str, _links: &[String]) -> bool {
        false
    }
}

/// Recorded-decision confirmer for tests and host prompts.
#[derive(Debug, Default)]
pub struct StaticConfirmer {
    allowed: bool,
}

impl StaticConfirmer {
    /// Confirmer that allows (`true`) or denies (`false`) every unknown origin.
    #[must_use]
    pub fn new(allowed: bool) -> Self {
        Self { allowed }
    }
}

#[async_trait]
impl OriginConfirmer for StaticConfirmer {
    async fn confirm(&self, _origin: &str, _links: &[String]) -> bool {
        self.allowed
    }
}

/// CNL2 / FlashGot server state.
pub struct Cnl2Server {
    config: Cnl2Config,
    backend: Arc<dyn ApiBackend>,
    confirmer: Arc<dyn OriginConfirmer>,
    device_id: String,
}

impl Cnl2Server {
    /// Creates a CNL2 server.
    #[must_use]
    pub fn new(
        config: Cnl2Config,
        backend: Arc<dyn ApiBackend>,
        confirmer: Arc<dyn OriginConfirmer>,
        device_id: impl Into<String>,
    ) -> Self {
        Self {
            config,
            backend,
            confirmer,
            device_id: device_id.into(),
        }
    }

    /// Binds the configured listener.
    ///
    /// # Errors
    /// Returns [`ServerError::Disabled`], [`ServerError::Config`], or [`ServerError::Io`].
    pub async fn bind(config: &Cnl2Config) -> Result<TcpListener, ServerError> {
        if !config.enabled {
            return Err(ServerError::Disabled);
        }
        let addr = format!("{}:{}", config.host, config.port);
        if config.localhost_only && !is_loopback_authority(&addr) {
            return Err(ServerError::Config(
                "refusing non-loopback CNL2 bind with localhost_only".to_owned(),
            ));
        }
        Ok(TcpListener::bind(&addr).await?)
    }

    /// Builds the axum router.
    pub fn router(self) -> Router {
        Router::new().fallback(handle).with_state(Arc::new(self))
    }

    /// Serves until shutdown or listener failure.
    ///
    /// # Errors
    /// Returns [`ServerError::Io`] when the server stops with an I/O error.
    pub async fn serve(self, listener: TcpListener) -> Result<(), ServerError> {
        axum::serve(listener, self.router()).await?;
        Ok(())
    }
}

fn cnl2_headers(response: &mut Response<Body>, cors: &CorsDecision, preflight: bool) {
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if let CorsDecision::Echo(origin) = cors {
        if let Ok(value) = HeaderValue::from_str(origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
        if preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Content-Type"),
            );
        }
    }
}

fn text_response(
    status: StatusCode,
    body: impl Into<String>,
    cors: &CorsDecision,
) -> Response<Body> {
    let mut response = Response::new(Body::from(body.into()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    cnl2_headers(&mut response, cors, false);
    response
}

fn error_response(status: StatusCode, reason: &str, cors: &CorsDecision) -> Response<Body> {
    text_response(status, format!("jdownloader=false\n{reason}\n"), cors)
}

fn ok_response(cors: &CorsDecision) -> Response<Body> {
    text_response(StatusCode::OK, "jdownloader=true", cors)
}

fn collect_links_hint(params: &Params, path: &str) -> Vec<String> {
    if path.contains("addcrypted") {
        return params
            .get("crypted")
            .map(|c| vec![format!("crypted payload ({} chars)", c.len())])
            .unwrap_or_default();
    }
    let mut links = Vec::new();
    for key in ["url", "link", "links"] {
        links.extend(params.get_all(key));
    }
    links
}

async fn handle(State(server): State<Arc<Cnl2Server>>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or("").to_owned();
    let headers = parts.headers;
    let config = &server.config;

    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if config.localhost_only && !is_loopback_authority(host) {
        return error_response(
            StatusCode::FORBIDDEN,
            "host not allowed",
            &CorsDecision::None,
        );
    }

    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(ToOwned::to_owned);
    let mut cors = CorsDecision::None;
    let mut origin_allowed = true;
    if let Some(origin) = &origin {
        if config
            .allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(origin))
        {
            cors = CorsDecision::Echo(origin.clone());
        } else {
            origin_allowed = false;
        }
    }

    if method == Method::OPTIONS {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::OK;
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        cnl2_headers(&mut response, &cors, true);
        return response;
    }
    if method != Method::GET && method != Method::POST {
        return error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", &cors);
    }

    let body_bytes = if method == Method::POST {
        match to_bytes(body, MAX_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return error_response(StatusCode::PAYLOAD_TOO_LARGE, "body too large", &cors)
            }
        }
    } else {
        axum::body::Bytes::new()
    };

    let mut pairs = parse_urlencoded(&query);
    let mut body_json: Option<serde_json::Value> = None;
    if !body_bytes.is_empty() {
        let text = String::from_utf8_lossy(&body_bytes);
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if content_type.to_ascii_lowercase().contains("json") || text.trim_start().starts_with('{')
        {
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(value) => body_json = Some(value),
                Err(_) => {
                    return error_response(StatusCode::BAD_REQUEST, "invalid json body", &cors)
                }
            }
        } else {
            pairs.extend(parse_urlencoded(&text));
        }
    }
    let params = Params::new(pairs, body_json);
    let is_mutating = path.starts_with("/flash/add");

    // Unknown origin: mutating calls require confirmation; others proceed without CORS.
    if is_mutating && !origin_allowed {
        if let Some(origin) = &origin {
            let links = collect_links_hint(&params, &path);
            if !server.confirmer.confirm(origin, &links).await {
                return error_response(StatusCode::FORBIDDEN, "origin not allowed", &cors);
            }
        }
    }

    // Per-origin shared secret `jk` when configured for that origin.
    if is_mutating {
        if let Some(origin) = &origin {
            if let Some(secret) = config.origin_secrets.get(origin) {
                let supplied = params.get("jk").unwrap_or_default();
                if !jk_matches(secret, &supplied) {
                    return error_response(StatusCode::FORBIDDEN, "invalid jk secret", &cors);
                }
            }
        }
    }

    let normalized = path.trim_end_matches('/');
    match (method, normalized) {
        (Method::GET, "/jdcheck.js") => {
            let body = format!(
                "jdownloader=true;\r\nvar version='{}';\r\nvar deviceId='{}';\r\n",
                rd_core::VERSION,
                server.device_id
            );
            let mut response = Response::new(Body::from(body));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            );
            cnl2_headers(&mut response, &cors, false);
            response
        }
        (Method::GET, "/jdcheckjson") => {
            let json = serde_json::json!({
                "version": rd_core::VERSION,
                "deviceId": server.device_id,
                "name": config.device_name,
            });
            let mut response = Response::new(Body::from(json.to_string()));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            cnl2_headers(&mut response, &cors, false);
            response
        }
        (Method::GET, "/flash") => text_response(StatusCode::OK, rd_core::PRODUCT_NAME, &cors),
        (Method::POST, "/flash/add") => {
            let request = match params.add_links_request("cnl2", ListKind::LinkGrabber) {
                Ok(request) => request,
                Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.message, &cors),
            };
            match server.backend.add_links(request).await {
                Ok(_) => ok_response(&cors),
                Err(err) => error_response(
                    StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
                    &err.message,
                    &cors,
                ),
            }
        }
        (Method::POST, "/flash/addcrypted2") => {
            let crypted = params.get("crypted").unwrap_or_default();
            let crypted = crypted.trim();
            if crypted.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "missing crypted", &cors);
            }
            let has_key = !params.get("jk").unwrap_or_default().trim().is_empty()
                || !params.get("k").unwrap_or_default().trim().is_empty();
            if !has_key {
                return error_response(StatusCode::BAD_REQUEST, "missing jk", &cors);
            }
            if base64::engine::general_purpose::STANDARD
                .decode(crypted)
                .is_err()
            {
                return error_response(StatusCode::BAD_REQUEST, "invalid crypted payload", &cors);
            }
            let request = crate::backend::AddLinksRequest {
                urls: Vec::new(),
                package_name: params.get("packageName").or_else(|| params.get("package")),
                comment: params.get("comment"),
                autostart: params.bool_flag("autostart").unwrap_or(false),
                source: "cnl2".to_owned(),
                destination: ListKind::LinkGrabber,
                crypted: Some(crypted.to_owned()),
            };
            match server.backend.add_links(request).await {
                Ok(_) => ok_response(&cors),
                Err(err) => error_response(
                    StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
                    &err.message,
                    &cors,
                ),
            }
        }
        (Method::GET, _) | (Method::POST, _) => {
            error_response(StatusCode::NOT_FOUND, "not found", &cors)
        }
        _ => error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed", &cors),
    }
}

fn jk_matches(secret: &SecretString, supplied: &str) -> bool {
    let expected = secret.expose_secret().as_bytes();
    !expected.is_empty() && constant_time_eq(expected, supplied.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{MemoryBackend, QueryOptions};
    use crate::testing::{send, spawn_router, TestResponse};
    use std::collections::BTreeMap;

    fn config() -> Cnl2Config {
        Cnl2Config {
            allowed_origins: vec!["https://allowed.example".to_owned()],
            origin_secrets: BTreeMap::new(),
            ..Cnl2Config::default()
        }
    }

    async fn start(
        cfg: Cnl2Config,
        confirmer: Arc<dyn OriginConfirmer>,
    ) -> (std::net::SocketAddr, Arc<MemoryBackend>) {
        let backend: Arc<MemoryBackend> = Arc::new(MemoryBackend::new());
        let server = Cnl2Server::new(cfg, backend.clone(), confirmer, "dev-123");
        let addr = spawn_router(server.router()).await;
        (addr, backend)
    }

    async fn get(addr: std::net::SocketAddr, path: &str, origin: Option<&str>) -> TestResponse {
        let mut headers = Vec::new();
        if let Some(o) = origin {
            headers.push(("Origin", o));
        }
        send(addr, "GET", path, "127.0.0.1:9666", &headers, "").await
    }

    #[tokio::test]
    async fn jdcheck_js_json_and_flash_info() {
        let (addr, _) = start(config(), Arc::new(DenyAll)).await;
        let js = get(addr, "/jdcheck.js", None).await;
        assert_eq!(js.status, 200);
        assert!(
            js.body.starts_with("jdownloader=true;"),
            "body: {}",
            js.body
        );
        assert!(js.body.contains(rd_core::VERSION));
        assert!(js.body.contains("dev-123"));
        assert!(js
            .header("content-type")
            .unwrap_or("")
            .contains("javascript"));
        assert_eq!(js.header("x-content-type-options"), Some("nosniff"));

        let json = get(addr, "/jdcheckjson", None).await;
        assert_eq!(json.status, 200);
        let parsed = json.json();
        assert_eq!(parsed["version"], rd_core::VERSION);
        assert_eq!(parsed["deviceId"], "dev-123");

        let flash = get(addr, "/flash", None).await;
        assert_eq!(flash.status, 200);
        assert_eq!(flash.body, rd_core::PRODUCT_NAME);
    }

    #[tokio::test]
    async fn flash_add_allowed_origin_adds_to_backend() {
        let (addr, backend) = start(config(), Arc::new(DenyAll)).await;
        let resp = send(
            addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            "url=http%3A%2F%2Ffiles.example%2Fa.bin&packageName=pkg",
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.trim(), "jdownloader=true");
        assert_eq!(
            resp.header("access-control-allow-origin"),
            Some("https://allowed.example")
        );
        let links = backend
            .query_links(ListKind::LinkGrabber, &QueryOptions::default())
            .await
            .expect("query");
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "http://files.example/a.bin");
    }

    #[tokio::test]
    async fn flash_add_unknown_origin_denied_by_default() {
        let (addr, backend) = start(config(), Arc::new(DenyAll)).await;
        let resp = send(
            addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://evil.example")],
            "url=http%3A%2F%2Ffiles.example%2Fa.bin",
        )
        .await;
        assert_eq!(resp.status, 403);
        assert!(resp.body.contains("jdownloader=false"));
        assert_eq!(resp.header("access-control-allow-origin"), None);
        assert!(backend
            .query_links(ListKind::LinkGrabber, &QueryOptions::default())
            .await
            .expect("query")
            .is_empty());

        let (allowed_addr, _) = start(config(), Arc::new(StaticConfirmer::new(true))).await;
        let confirmed = send(
            allowed_addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://other.example")],
            "url=http%3A%2F%2Ffiles.example%2Fb.bin",
        )
        .await;
        assert_eq!(confirmed.status, 200);
        assert_eq!(confirmed.header("access-control-allow-origin"), None);
    }

    #[tokio::test]
    async fn jk_secret_required_when_configured_for_origin() {
        let mut cfg = config();
        cfg.origin_secrets.insert(
            "https://allowed.example".to_owned(),
            SecretString::new("jk-secret".to_owned()),
        );
        let (addr, _) = start(cfg, Arc::new(DenyAll)).await;
        let body = "url=http%3A%2F%2Ffiles.example%2Fa.bin";

        let missing = send(
            addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            body,
        )
        .await;
        assert_eq!(missing.status, 403);

        let wrong = send(
            addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            "url=http%3A%2F%2Ffiles.example%2Fa.bin&jk=nope",
        )
        .await;
        assert_eq!(wrong.status, 403);

        let ok = send(
            addr,
            "POST",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            "url=http%3A%2F%2Ffiles.example%2Fa.bin&jk=jk-secret",
        )
        .await;
        assert_eq!(ok.status, 200);
    }

    #[tokio::test]
    async fn addcrypted2_validates_payload_and_jk() {
        let (addr, backend) = start(config(), Arc::new(DenyAll)).await;
        let payload = base64::engine::general_purpose::STANDARD.encode("crypted-links");
        let ok = send(
            addr,
            "POST",
            "/flash/addcrypted2",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            &format!("crypted={payload}&jk=k"),
        )
        .await;
        assert_eq!(ok.status, 200);
        let links = backend
            .query_links(ListKind::LinkGrabber, &QueryOptions::default())
            .await
            .expect("query");
        assert_eq!(links.len(), 1);

        let bad_payload = send(
            addr,
            "POST",
            "/flash/addcrypted2",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            "crypted=!!!&jk=k",
        )
        .await;
        assert_eq!(bad_payload.status, 400);

        let missing_key = send(
            addr,
            "POST",
            "/flash/addcrypted2",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            &format!("crypted={payload}"),
        )
        .await;
        assert_eq!(missing_key.status, 400);
    }

    #[tokio::test]
    async fn host_header_and_cors_never_wildcard() {
        let (addr, _) = start(config(), Arc::new(DenyAll)).await;
        let evil_host = send(
            addr,
            "POST",
            "/flash/add",
            "evil.com:9666",
            &[("Origin", "https://allowed.example")],
            "url=http%3A%2F%2Fa.example%2F1",
        )
        .await;
        assert_eq!(evil_host.status, 403);
        assert!(evil_host.body.contains("jdownloader=false"));

        let options = send(
            addr,
            "OPTIONS",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://evil.example")],
            "",
        )
        .await;
        assert_eq!(options.status, 200);
        assert_eq!(options.header("access-control-allow-origin"), None);

        let options_allowed = send(
            addr,
            "OPTIONS",
            "/flash/add",
            "127.0.0.1:9666",
            &[("Origin", "https://allowed.example")],
            "",
        )
        .await;
        assert_eq!(
            options_allowed.header("access-control-allow-origin"),
            Some("https://allowed.example")
        );
    }

    #[tokio::test]
    async fn bind_respects_enabled_and_localhost_only() {
        let disabled = Cnl2Config {
            enabled: false,
            ..Cnl2Config::default()
        };
        assert!(matches!(
            Cnl2Server::bind(&disabled).await,
            Err(ServerError::Disabled)
        ));
        let remote = Cnl2Config {
            host: "0.0.0.0".to_owned(),
            port: 0,
            ..Cnl2Config::default()
        };
        assert!(matches!(
            Cnl2Server::bind(&remote).await,
            Err(ServerError::Config(_))
        ));
    }

    #[test]
    fn config_debug_redacts_origin_secrets() {
        let mut cfg = Cnl2Config::default();
        cfg.origin_secrets.insert(
            "https://a.example".to_owned(),
            SecretString::new("top-secret".to_owned()),
        );
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("top-secret"));
    }
}
