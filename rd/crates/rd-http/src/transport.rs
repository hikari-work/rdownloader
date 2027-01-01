//! Transport trait and the reqwest-backed implementation
//! (docs/rust-gpui/12-networking-http.md §4, §15).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use futures::StreamExt;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::{HttpError, NetworkKind, TimeoutPhase, TlsError};
use crate::profile::BrowserProfile;
use crate::proxy::{ProxyKind, ProxySpec};
use crate::request::RequestSpec;
use crate::response::{Response, ResponseBody};

/// Single-hop HTTP transport. Redirects, cookies, auth challenges and decoding live in the engine.
#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(
        &self,
        profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError>;
}

/// reqwest-based transport with HTTP/1.1, no auto-redirects, no auto-decompression,
/// and a small client pool keyed by proxy + connect timeout.
pub struct ReqwestTransport {
    clients: Mutex<HashMap<String, reqwest::Client>>,
}

impl std::fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self
            .clients
            .lock()
            .expect("reqwest client pool lock poisoned")
            .len();
        f.debug_struct("ReqwestTransport")
            .field("clients", &len)
            .finish()
    }
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestTransport {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
        }
    }

    fn selected_proxy(&self, profile: &BrowserProfile, url: &Url) -> Option<ProxySpec> {
        if let Some(proxy) = &profile.proxy {
            return Some(proxy.clone());
        }
        profile
            .proxy_selector
            .get_proxies_by_url(url)
            .into_iter()
            .next()
    }

    fn client_key(spec: Option<&ProxySpec>, connect_timeout_ms: u128) -> String {
        match spec {
            None => format!("direct|{connect_timeout_ms}"),
            Some(spec) => {
                let mut hasher = Sha256::new();
                hasher.update(spec.user.as_deref().unwrap_or("").as_bytes());
                hasher.update(b":");
                hasher.update(spec.pass.as_deref().unwrap_or("").as_bytes());
                let auth_hash = hex::encode(hasher.finalize());
                format!(
                    "{:?}|{}:{}|{}|{}|{connect_timeout_ms}",
                    spec.kind, spec.host, spec.port, spec.remote_dns, auth_hash
                )
            }
        }
    }

    fn build_client(
        spec: Option<&ProxySpec>,
        profile: &BrowserProfile,
    ) -> Result<reqwest::Client, HttpError> {
        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .http1_only()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .connect_timeout(profile.connect_timeout);
        if let Some(spec) = spec {
            if spec.kind.is_proxy() {
                // Shortcut: local_bind is not expressible via reqwest's client-level proxy;
                // upgrade to a custom connector when local source binding is required.
                let scheme = match spec.kind {
                    ProxyKind::Http => "http",
                    ProxyKind::Https => "https",
                    ProxyKind::Socks5 => {
                        if spec.remote_dns {
                            "socks5h"
                        } else {
                            "socks5"
                        }
                    }
                    ProxyKind::Socks4 | ProxyKind::Socks4a => {
                        return Err(HttpError::Proxy(spec.kind));
                    }
                    _ => "http",
                };
                let endpoint = format!("{scheme}://{}:{}", spec.host, spec.port);
                let mut proxy =
                    reqwest::Proxy::all(&endpoint).map_err(|_| HttpError::Proxy(spec.kind))?;
                if let Some(user) = &spec.user {
                    proxy = proxy.basic_auth(user, spec.pass.as_deref().unwrap_or(""));
                }
                builder = builder.proxy(proxy);
            } else if spec.kind != ProxyKind::Auto {
                builder = builder.no_proxy();
            }
        } else {
            builder = builder.no_proxy();
        }
        builder.build().map_err(|e| HttpError::Connect {
            message: e.to_string(),
        })
    }

    fn client_for(
        &self,
        profile: &BrowserProfile,
        url: &Url,
    ) -> Result<reqwest::Client, HttpError> {
        let spec = self.selected_proxy(profile, url);
        let key = Self::client_key(spec.as_ref(), profile.connect_timeout.as_millis());
        {
            let clients = self
                .clients
                .lock()
                .expect("reqwest client pool lock poisoned");
            if let Some(client) = clients.get(&key) {
                return Ok(client.clone());
            }
        }
        let client = Self::build_client(spec.as_ref(), profile)?;
        let mut clients = self
            .clients
            .lock()
            .expect("reqwest client pool lock poisoned");
        Ok(clients.entry(key).or_insert(client).clone())
    }
}

fn error_chain(err: &reqwest::Error) -> String {
    let mut message = err.to_string();
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

fn map_reqwest_error(err: reqwest::Error) -> HttpError {
    let message = error_chain(&err);
    if err.is_timeout() {
        let phase = if err.is_connect() {
            TimeoutPhase::Connect
        } else {
            TimeoutPhase::Read
        };
        return HttpError::Timeout { phase };
    }
    if err.is_connect() {
        let lower = message.to_ascii_lowercase();
        if lower.contains("dns")
            || lower.contains("resolve")
            || lower.contains("name or service")
            || lower.contains("failed to lookup")
        {
            return HttpError::Dns(message);
        }
        if lower.contains("refused") {
            return HttpError::Network(NetworkKind::Refused);
        }
        if lower.contains("reset") {
            return HttpError::Network(NetworkKind::Reset);
        }
        if lower.contains("no route") {
            return HttpError::Network(NetworkKind::NoRoute);
        }
        if lower.contains("network is unreachable") || lower.contains("host is unreachable") {
            return HttpError::Network(NetworkKind::NoGateway);
        }
        if lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl") {
            return HttpError::Tls(TlsError::Other(message));
        }
        return HttpError::Connect { message };
    }
    if err.is_body() || err.is_decode() {
        return HttpError::Decode(message);
    }
    if err.is_request() {
        return HttpError::Network(NetworkKind::Other(message));
    }
    HttpError::Protocol(message)
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(
        &self,
        profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError> {
        let client = self.client_for(profile, &req.url)?;
        let method = reqwest::Method::from_bytes(req.method.as_str().as_bytes())
            .map_err(|_| HttpError::Protocol(format!("invalid method {}", req.method)))?;
        let mut builder = client.request(method, req.url.clone());
        for (name, value) in &req.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if let Some(range) = req.range_header_value() {
            if !req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("range"))
            {
                builder = builder.header("Range", range);
            }
        }
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        if let Some(timeout) = req.timeout.or(profile.request_timeout) {
            builder = builder.timeout(timeout);
        }
        let resp = builder.send().await.map_err(map_reqwest_error)?;
        let status = resp.status().as_u16();
        let url = resp.url().clone();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let stream = resp
            .bytes_stream()
            .map(|item| item.map_err(map_reqwest_error));
        Ok(Response {
            status,
            url,
            headers,
            body: ResponseBody::from_stream(Box::pin(stream)),
        })
    }
}
