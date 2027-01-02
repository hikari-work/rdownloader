//! HTTP engine: request pipeline with manual redirects, cookies, auth, blocks and decoding.

use std::sync::Arc;

use async_trait::async_trait;
use url::Url;

use crate::auth::{parse_challenge, Auth, AuthScheme};
use crate::block::ResponseMeta;
use crate::cloudflare::{is_challenge_response, CloudflareConfig, CloudflareSolver};
use crate::debug::DebugCapture;
use crate::decode::{decode_body, has_supported_encoding};
use crate::error::{AuthError, HttpError, TimeoutPhase};
use crate::profile::{BrowserProfile, DEFAULT_ACCEPT_ENCODING};
use crate::redirect::{
    redirect_method, resolve_location, same_origin, strip_body_headers, strip_cross_origin_headers,
    RedirectTracker,
};
use crate::request::{Method, RequestSpec};
use crate::response::{exact_length_body, Response, ResponseBody};
use crate::transport::{HttpTransport, ReqwestTransport};

const BLOCK_SNIPPET_LIMIT: usize = 64 * 1024;

/// Object-safe HTTP client used by plugins, crawler, engine and accounts.
#[async_trait]
pub trait HttpClient: Send + Sync {
    async fn request(
        &self,
        profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError>;
}

/// Default client implementation driving a single transport.
pub struct HttpEngine {
    transport: Arc<dyn HttpTransport>,
    cloudflare: Option<Arc<CloudflareSolver>>,
}

impl std::fmt::Debug for HttpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpEngine")
    }
}

impl HttpEngine {
    pub fn new(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport,
            cloudflare: None,
        }
    }

    /// Build an engine around a concrete transport.
    pub fn from_transport<T: HttpTransport + 'static>(transport: T) -> Self {
        Self::new(Arc::new(transport))
    }

    /// Engine using the real reqwest transport.
    pub fn reqwest() -> Self {
        Self::new(Arc::new(ReqwestTransport::new()))
            .with_cloudflare_solver(CloudflareSolver::new(CloudflareConfig::from_env()))
    }

    /// Attach a Cloudflare challenge solver (tests and custom wiring).
    pub fn with_cloudflare_solver(mut self, solver: CloudflareSolver) -> Self {
        self.cloudflare = Some(Arc::new(solver));
        self
    }

    async fn execute(
        &self,
        profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError> {
        let mut current = req;
        let url_auth = Auth::from_url_userinfo(&current.url);
        strip_userinfo(&mut current.url);
        let whole_timeout = current.timeout;

        apply_profile_headers(profile, &mut current);
        if let Some(range) = current.range_header_value() {
            if current.header_value("range").is_none() {
                current.headers.push(("Range".to_string(), range));
            }
        }

        let mut tracker = RedirectTracker::new(&current.url);
        let mut hops = 0usize;
        let mut auth_retried = false;
        let mut forced_auth: Option<Auth> = None;
        let mut solved_hosts: Vec<String> = Vec::new();

        loop {
            let mut hop = current.clone();
            hop.timeout = whole_timeout;
            prepare_cookie_header(profile, &mut hop);
            apply_auth_header(profile, &mut hop, url_auth.as_ref(), forced_auth.as_ref());
            if let Some(cloudflare) = &self.cloudflare {
                cloudflare.apply_cached(&hop.url, profile.now_ms(), &mut hop.headers);
            }

            for detector in &profile.block_detectors {
                let _ = detector.prepare(profile, &hop);
            }
            if profile.debug {
                tracing::debug!(target: "rd_http", "{}", DebugCapture::request(&hop));
            }

            let mut resp = self.transport.send(profile, hop.clone()).await?;
            if profile.debug {
                tracing::debug!(
                    target: "rd_http",
                    "{}",
                    DebugCapture::exchange(&hop, resp.status, &resp.headers)
                );
            }

            let now = profile.now_ms();
            profile
                .cookies
                .set_from_headers(&resp.headers, &resp.url, now);
            profile.cookies.remove_expired(now);

            let status = resp.status;
            let allowed = profile.is_status_allowed(status);

            // 401 challenge: retry once with matching Basic/Bearer credentials.
            if status == 401 && !allowed && !auth_retried {
                let challenge = resp
                    .header_values("www-authenticate")
                    .into_iter()
                    .filter_map(parse_challenge)
                    .next();
                let Some(challenge) = challenge else {
                    return Err(HttpError::Auth(AuthError::Unauthorized {
                        status,
                        scheme: None,
                    }));
                };
                if challenge.scheme == AuthScheme::Other {
                    return Err(HttpError::Auth(AuthError::UnsupportedScheme(
                        challenge.raw_scheme,
                    )));
                }
                let host = hop.url.host_str().unwrap_or("").to_ascii_lowercase();
                let candidate = crate::auth::find_auth(&profile.auths, &host, Some(&challenge))
                    .or_else(|| {
                        url_auth
                            .as_ref()
                            .filter(|a| a.matches_host(&host) && a.scheme() == challenge.scheme)
                    });
                let Some(auth) = candidate else {
                    return Err(HttpError::Auth(AuthError::MissingCredentials {
                        scheme: Some(challenge.raw_scheme),
                    }));
                };
                forced_auth = Some(auth.clone());
                auth_retried = true;
                continue;
            }
            if status == 401 && !allowed {
                return Err(HttpError::Auth(AuthError::Unauthorized {
                    status,
                    scheme: None,
                }));
            }
            if status == 407 && !allowed {
                return Err(HttpError::Auth(AuthError::Unauthorized {
                    status,
                    scheme: None,
                }));
            }

            // Solve Cloudflare challenges before block detection; fail open on any solver failure.
            // Plugin profiles allow 4xx/5xx so they can inspect raw responses; challenge pages
            // still need solving before the plugin sees them.
            if matches!(status, 403 | 503) {
                if let Some(cloudflare) = &self.cloudflare {
                    if cloudflare.enabled() {
                        let mut challenge = is_challenge_response(status, &resp.headers, None);
                        if !challenge {
                            let body = std::mem::replace(&mut resp.body, ResponseBody::Empty);
                            let (snippet, restored) = body.peek_prefix(BLOCK_SNIPPET_LIMIT).await?;
                            resp.body = restored;
                            challenge =
                                is_challenge_response(status, &resp.headers, Some(&snippet));
                        }
                        let host = resp.url.host_str().unwrap_or_default().to_ascii_lowercase();
                        if challenge
                            && !host.is_empty()
                            && resp.url.scheme() == "https"
                            && !solved_hosts.contains(&host)
                        {
                            cloudflare.invalidate(&resp.url);
                            if cloudflare
                                .solve_and_cache(&resp.url, profile.now_ms())
                                .await
                                .is_some()
                            {
                                solved_hosts.push(host);
                                drop(resp);
                                continue;
                            }
                        }
                    }
                }
            }

            // Block detection before the body is returned to the caller.
            if !profile.block_detectors.is_empty() && !allowed {
                let mut meta = ResponseMeta {
                    status,
                    url: resp.url.clone(),
                    headers: resp.headers.clone(),
                    body_snippet: None,
                };
                let wants_body = profile.block_detectors.iter().any(|d| d.wants_body(&meta));
                if wants_body {
                    let body = std::mem::replace(&mut resp.body, ResponseBody::Empty);
                    let (snippet, restored) = body.peek_prefix(BLOCK_SNIPPET_LIMIT).await?;
                    meta.body_snippet = Some(snippet.to_vec());
                    resp.body = restored;
                }
                for detector in &profile.block_detectors {
                    if let Some(level) = detector.detect(profile, &hop, &meta) {
                        return Err(HttpError::Blocked {
                            level,
                            detector: detector.name().to_string(),
                            status,
                            url: resp.url.clone(),
                        });
                    }
                }
            }

            if current.follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = resp.header("location").map(str::to_string) {
                    hops += 1;
                    if hops > profile.redirect_limit {
                        return Err(HttpError::TooManyRedirects);
                    }
                    let Some(next) = resolve_location(&current.url, &location) else {
                        return Err(HttpError::Protocol(format!(
                            "invalid redirect location: {location}"
                        )));
                    };
                    if !tracker.visit(&next) {
                        return Err(HttpError::TooManyRedirects);
                    }
                    let (new_method, drop_body) = redirect_method(&current.method, status);
                    if drop_body {
                        current.body = None;
                        strip_body_headers(&mut current.headers);
                    }
                    current.method = new_method;
                    if !same_origin(&current.url, &next) {
                        strip_cross_origin_headers(&mut current.headers);
                    }
                    current.url = next;
                    forced_auth = None;
                    auth_retried = false;
                    drop(resp);
                    continue;
                }
            }

            return finalize(profile, &hop, resp);
        }
    }
}

#[async_trait]
impl HttpClient for HttpEngine {
    async fn request(
        &self,
        profile: &mut BrowserProfile,
        req: RequestSpec,
    ) -> Result<Response, HttpError> {
        let timeout = req.timeout.or(profile.request_timeout);
        match timeout {
            Some(limit) => {
                let outcome = tokio::time::timeout(limit, self.execute(profile, req)).await;
                match outcome {
                    Ok(result) => result,
                    Err(_) => Err(HttpError::Timeout {
                        phase: TimeoutPhase::Request,
                    }),
                }
            }
            None => self.execute(profile, req).await,
        }
    }
}

fn strip_userinfo(url: &mut Url) {
    if url.username().is_empty() && url.password().is_none() {
        return;
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
}

fn apply_profile_headers(profile: &BrowserProfile, req: &mut RequestSpec) {
    for (name, value) in &profile.headers {
        if req.header_value(name).is_none() {
            req.headers.push((name.clone(), value.clone()));
        }
    }
    if req.header_value("user-agent").is_none() {
        let ua = profile
            .header("user-agent")
            .map(str::to_string)
            .unwrap_or_else(|| profile.user_agent.resolve());
        req.headers.push(("User-Agent".to_string(), ua));
    }
    if profile.decompress && req.header_value("accept-encoding").is_none() {
        req.headers.push((
            "Accept-Encoding".to_string(),
            DEFAULT_ACCEPT_ENCODING.to_string(),
        ));
    }
}

fn prepare_cookie_header(profile: &BrowserProfile, hop: &mut RequestSpec) {
    if let Some(cookie) = profile.cookies.header_for(&hop.url, profile.now_ms()) {
        hop.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        hop.headers.push(("Cookie".to_string(), cookie));
    }
}

fn apply_auth_header(
    profile: &BrowserProfile,
    hop: &mut RequestSpec,
    url_auth: Option<&Auth>,
    forced: Option<&Auth>,
) {
    if hop.header_value("authorization").is_some() {
        return;
    }
    let host = hop.url.host_str().unwrap_or("").to_ascii_lowercase();
    let chosen = forced
        .filter(|a| a.matches_host(&host))
        .or_else(|| crate::auth::find_auth(&profile.auths, &host, None))
        .or_else(|| url_auth.filter(|a| a.matches_host(&host)));
    if let Some(auth) = chosen {
        hop.headers
            .push(("Authorization".to_string(), auth.header_value()));
    }
}

fn finalize(
    profile: &BrowserProfile,
    req: &RequestSpec,
    mut resp: Response,
) -> Result<Response, HttpError> {
    let status = resp.status;
    if status >= 400 && !profile.is_status_allowed(status) {
        if status == 401 || status == 407 {
            return Err(HttpError::Auth(AuthError::Unauthorized {
                status,
                scheme: None,
            }));
        }
        return Err(HttpError::HttpStatus {
            status,
            url: resp.url.clone(),
        });
    }

    let encoding = resp.header("content-encoding").map(str::to_string);
    let mut decoded = false;
    if profile.decompress {
        if let Some(enc) = &encoding {
            if has_supported_encoding(enc) {
                let body = std::mem::replace(&mut resp.body, ResponseBody::Empty);
                resp.body = decode_body(body, enc);
                decoded = true;
            }
        }
    }
    if decoded {
        resp.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
        resp.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    } else if req.method != Method::Head
        && !matches!(status, 204 | 304)
        && !(100..200).contains(&status)
    {
        if let Some(expected) = resp.content_length() {
            let body = std::mem::replace(&mut resp.body, ResponseBody::Empty);
            resp.body = exact_length_body(body, expected);
        }
    }
    Ok(resp)
}
