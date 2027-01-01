//! External captcha-solver HTTP client (docs §11): multipart for image challenges,
//! JSON for page-URL/token challenges, privacy-filtered fields and redacted secrets.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{CaptchaAnswer, CaptchaChallenge, CaptchaKind, CaptchaSolverId, SolverType};
use rd_http::{BrowserProfile, HttpClient, RequestSpec};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::privacy::{filter_site_url, PrivacyVeto};
use crate::props::challenge_site_key;
use crate::settings::PrivacyLevel;
use crate::solver::{CaptchaSolver, SolverError};

/// External solver request body for JSON (page-URL/token) challenges.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ExternalSolveRequest {
    /// API key (never logged).
    pub key: String,
    /// Challenge kind.
    pub kind: CaptchaKind,
    /// Hoster string.
    pub hoster: String,
    /// Privacy-filtered site URL.
    pub site_url: Option<String>,
    /// Token site key when available.
    pub site_key: Option<String>,
    /// True for login captchas.
    pub login: bool,
}

impl std::fmt::Debug for ExternalSolveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalSolveRequest")
            .field("key", &"[redacted]")
            .field("kind", &self.kind)
            .field("hoster", &self.hoster)
            .field("site_url", &self.site_url)
            .field("site_key", &self.site_key)
            .field("login", &self.login)
            .finish()
    }
}

/// External solver response body.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExternalSolveResponse {
    /// Optional status token (`ok` on success).
    #[serde(default)]
    pub status: Option<String>,
    /// Answer payload.
    #[serde(default)]
    pub answer: Option<String>,
    /// Error token/reason.
    #[serde(default)]
    pub error: Option<String>,
}

/// API key wrapper that redacts itself from Debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Wrap an API key.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Borrow the plaintext key (for request serialization only).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Configuration/construction errors for the external solver client.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExternalSolverError {
    /// Endpoint is not a valid URL.
    #[error("invalid external solver endpoint: {0}")]
    InvalidEndpoint(String),
}

/// Generic HTTP solver client implementing [`CaptchaSolver`].
pub struct ExternalSolverClient {
    id: CaptchaSolverId,
    http: Arc<dyn HttpClient>,
    endpoint: Url,
    api_key: ApiKey,
    supported_kinds: Vec<CaptchaKind>,
    privacy: PrivacyLevel,
    proxy_supported: bool,
    enabled: bool,
    request_timeout: Duration,
}

impl std::fmt::Debug for ExternalSolverClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalSolverClient")
            .field("id", &self.id)
            .field("endpoint", &self.endpoint.as_str())
            .field("api_key", &self.api_key)
            .field("supported_kinds", &self.supported_kinds)
            .field("privacy", &self.privacy)
            .field("proxy_supported", &self.proxy_supported)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl ExternalSolverClient {
    /// Build a client. `id` is usually the solver plugin host (e.g. `twocaptcha`).
    pub fn new(
        http: Arc<dyn HttpClient>,
        id: CaptchaSolverId,
        endpoint: &str,
        api_key: impl Into<String>,
        supported_kinds: Vec<CaptchaKind>,
        privacy: PrivacyLevel,
    ) -> Result<Self, ExternalSolverError> {
        let endpoint = Url::parse(endpoint)
            .map_err(|e| ExternalSolverError::InvalidEndpoint(e.to_string()))?;
        Ok(Self {
            id,
            http,
            endpoint,
            api_key: ApiKey::new(api_key),
            supported_kinds,
            privacy,
            proxy_supported: false,
            enabled: true,
            request_timeout: Duration::from_secs(60),
        })
    }

    /// Advertise proxy capability for same-IP rules.
    pub fn with_proxy_supported(mut self, supported: bool) -> Self {
        self.proxy_supported = supported;
        self
    }

    /// Enable or disable this solver instance.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Override the request timeout (default 60 s).
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Privacy level applied to the site URL.
    pub fn privacy(&self) -> PrivacyLevel {
        self.privacy
    }

    fn effective_site_url(
        &self,
        challenge: &CaptchaChallenge,
    ) -> Result<Option<String>, SolverError> {
        match filter_site_url(challenge.kind, challenge.site_url.as_deref(), self.privacy) {
            Ok(url) => Ok(url),
            Err(PrivacyVeto::FullUrlRequired) => Err(SolverError::Unavailable(
                "full url required under strict privacy".to_owned(),
            )),
        }
    }

    fn build_request(
        &self,
        challenge: &CaptchaChallenge,
        site_url: Option<String>,
    ) -> Result<RequestSpec, SolverError> {
        if matches!(
            challenge.kind,
            CaptchaKind::Image | CaptchaKind::Click | CaptchaKind::MultiClick
        ) {
            let image = challenge
                .image_png
                .as_deref()
                .ok_or_else(|| SolverError::Unavailable("missing captcha image".to_owned()))?;
            let boundary = format!("rdcaptcha{}", challenge.id.0);
            let mut fields: Vec<(&str, String)> = vec![
                ("key", self.api_key.expose().to_owned()),
                ("kind", kind_name(challenge.kind).to_owned()),
                ("hoster", challenge.hoster.clone()),
            ];
            if let Some(url) = &site_url {
                fields.push(("site_url", url.clone()));
            }
            if challenge.login {
                fields.push(("login", "true".to_owned()));
            }
            let body = multipart_body(&boundary, &fields, "image", "captcha.png", image);
            let content_type = format!("multipart/form-data; boundary={boundary}");
            Ok(RequestSpec::post(self.endpoint.clone())
                .header("Content-Type", content_type)
                .header("Accept", "application/json")
                .body(body)
                .timeout(self.request_timeout))
        } else {
            let request = ExternalSolveRequest {
                key: self.api_key.expose().to_owned(),
                kind: challenge.kind,
                hoster: challenge.hoster.clone(),
                site_url,
                site_key: challenge_site_key(challenge).map(str::to_owned),
                login: challenge.login,
            };
            let body = serde_json::to_vec(&request)
                .map_err(|e| SolverError::Failed(format!("request encoding failed: {e}")))?;
            Ok(RequestSpec::post(self.endpoint.clone())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .body(body)
                .timeout(self.request_timeout))
        }
    }
}

fn kind_name(kind: CaptchaKind) -> &'static str {
    match kind {
        CaptchaKind::Image => "IMAGE",
        CaptchaKind::Click => "CLICK",
        CaptchaKind::MultiClick => "MULTI_CLICK",
        CaptchaKind::Recaptcha => "RECAPTCHA",
        CaptchaKind::Hcaptcha => "HCAPTCHA",
        CaptchaKind::Turnstile => "TURNSTILE",
        CaptchaKind::Geetest => "GEETEST",
        CaptchaKind::Pow => "POW",
        CaptchaKind::Altcha => "ALTCHA",
        CaptchaKind::CutCaptcha => "CUTCAPTCHA",
        CaptchaKind::Oauth => "OAUTH",
    }
}

fn multipart_body(
    boundary: &str,
    fields: &[(&str, String)],
    file_field: &str,
    filename: &str,
    file_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(file_bytes.len() + 256);
    for (name, value) in fields {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        out.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(file_bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

/// Map an external solver answer string to the typed answer for the challenge kind.
pub fn parse_external_answer(
    kind: CaptchaKind,
    answer: &str,
) -> Result<CaptchaAnswer, SolverError> {
    let trimmed = answer.trim();
    if trimmed.is_empty() {
        return Err(SolverError::Rejected);
    }
    match kind {
        CaptchaKind::Image => Ok(CaptchaAnswer::Text(trimmed.to_owned())),
        CaptchaKind::Click => {
            let (x, y) = trimmed.split_once(',').ok_or(SolverError::Rejected)?;
            let x = x.trim().parse::<u32>().map_err(|_| SolverError::Rejected)?;
            let y = y.trim().parse::<u32>().map_err(|_| SolverError::Rejected)?;
            Ok(CaptchaAnswer::Point { x, y })
        }
        CaptchaKind::MultiClick => {
            let mut points = Vec::new();
            for pair in trimmed.split(';') {
                let pair = pair.trim();
                if pair.is_empty() {
                    continue;
                }
                let (x, y) = pair.split_once(',').ok_or(SolverError::Rejected)?;
                let x = x.trim().parse::<u32>().map_err(|_| SolverError::Rejected)?;
                let y = y.trim().parse::<u32>().map_err(|_| SolverError::Rejected)?;
                points.push((x, y));
            }
            if points.is_empty() {
                Err(SolverError::Rejected)
            } else {
                Ok(CaptchaAnswer::Points(points))
            }
        }
        CaptchaKind::Oauth => Ok(CaptchaAnswer::OauthAccount(trimmed.to_owned())),
        _ => Ok(CaptchaAnswer::Token(trimmed.to_owned())),
    }
}

#[async_trait]
impl CaptchaSolver for ExternalSolverClient {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::External
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        &self.supported_kinds
    }

    fn requires_human(&self) -> bool {
        false
    }

    fn is_local(&self) -> bool {
        false
    }

    fn supports_proxy(&self) -> bool {
        self.proxy_supported
    }

    fn enabled(&self) -> bool {
        self.enabled
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        if !self.supported_kinds.contains(&challenge.kind) {
            return Err(SolverError::Unavailable(
                "unsupported challenge kind".to_owned(),
            ));
        }
        let site_url = self.effective_site_url(challenge)?;
        let req = self.build_request(challenge, site_url)?;
        tracing::debug!(solver = %self.id, kind = kind_name(challenge.kind), "posting external captcha request");
        let mut profile = BrowserProfile::new();
        let response = tokio::select! {
            res = self.http.request(&mut profile, req) => res,
            _ = cancel.cancelled() => return Err(SolverError::Cancelled),
        };
        let response = match response {
            Ok(resp) => resp,
            Err(rd_http::HttpError::Timeout { .. }) => return Err(SolverError::Timeout),
            Err(rd_http::HttpError::Cancelled) => return Err(SolverError::Cancelled),
            Err(rd_http::HttpError::HttpStatus { status, .. }) => {
                return Err(SolverError::Failed(format!("http status {status}")))
            }
            Err(err) => return Err(SolverError::Failed(err.to_string())),
        };
        let status = response.status;
        if !(200..300).contains(&status) {
            return Err(SolverError::Failed(format!("http status {status}")));
        }
        let text = response
            .body
            .text()
            .await
            .map_err(|e| SolverError::Failed(e.to_string()))?;
        let parsed: ExternalSolveResponse = serde_json::from_str(&text)
            .map_err(|_| SolverError::Failed("invalid solver response".to_owned()))?;
        if parsed.error.is_some() {
            return Err(SolverError::Rejected);
        }
        if let Some(st) = parsed.status.as_deref() {
            if !st.eq_ignore_ascii_case("ok") {
                return Err(SolverError::Rejected);
            }
        }
        let answer = parsed.answer.ok_or(SolverError::Rejected)?;
        parse_external_answer(challenge.kind, &answer)
    }
}
