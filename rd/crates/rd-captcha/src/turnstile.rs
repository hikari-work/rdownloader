//! Bounded Cloudflare Turnstile / Managed Challenge solver (pure Rust, no browser or JS engine).
//!
//! Only [`CaptchaKind::Turnstile`] challenges are accepted. Token issuance for a live
//! Cloudflare challenge requires running Cloudflare's JavaScript orchestration in a JS
//! engine; this solver classifies the challenge page, parses Turnstile widgets/tokens,
//! runs the bounded native proof-of-work stage when present, and hands off `cf_clearance`
//! cookies to the requesting profile. When a token cannot be issued it returns a typed
//! [`TurnstileError::TokenIssuanceUnsupported`] instead of faking success.
//!
//! Portions adapted from `proofofbots/cloudflare-challenge-solver` (MIT):
//! Copyright (c) 2026 proofofbots (https://github.com/proofofbots/cloudflare-challenge-solver).
//! See `NOTICE` in this crate for the license text and the adapted file list.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaCookie, CaptchaKind, CaptchaSolverId, SolverType,
};
use rd_http::{BrowserProfile, Cookie, HttpClient, RequestSpec};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::solver::{CaptchaSolver, SolverError};

/// Challenge kinds accepted by the Turnstile solver.
pub const TURNSTILE_SUPPORTED_KINDS: &[CaptchaKind] = &[CaptchaKind::Turnstile];

/// Default Cloudflare proof-of-work hash rate from the reference solver (hashes per ms).
pub const DEFAULT_POW_RATE_PER_MS: f64 = 177.0;

/// Default upper bound on SHA-256 hashes spent on one proof-of-work program.
pub const DEFAULT_MAX_POW_HASHES: u64 = 500_000;

/// Hashes between cancellation/yield checks during proof-of-work.
const POW_CHUNK_HASHES: u64 = 4_096;

/// Maximum challenge body prefix inspected (Turnstile/Managed pages are far smaller).
const MAX_ARTIFACT_BYTES: usize = 512 * 1024;

/// Cloudflare clearance cookie name.
const CF_CLEARANCE_COOKIE: &str = "cf_clearance";

/// Body markers of a Cloudflare refusal (not a solvable challenge).
const CF_BLOCK_MARKS: [&[u8]; 3] = [
    b"Attention Required! | Cloudflare",
    b"Sorry, you have been blocked",
    b"error code: 1020",
];

/// Cloudflare challenge flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudflareChallengeKind {
    /// Turnstile widget (explicit or implicit) embedded in a page.
    Turnstile,
    /// Cloudflare Managed Challenge interstitial (`cf_chl_opt` / `cf-mitigated: challenge`).
    Managed,
}

impl CloudflareChallengeKind {
    /// Short lowercase identifier for logs and error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Turnstile => "turnstile",
            Self::Managed => "managed",
        }
    }
}

/// Result of classifying a fetched Cloudflare artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudflarePageClass {
    /// Not a Cloudflare Turnstile or Managed Challenge page.
    NotChallenge,
    /// Supported Cloudflare challenge flavor.
    Challenge(CloudflareChallengeKind),
    /// Cloudflare refused the request (block page); never bypassed.
    Blocked,
}

/// Fetched/captured HTTP artifact handed to the classifier and parsers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudflareArtifact {
    /// HTTP status code (0 when carried from an earlier hop).
    pub status: u16,
    /// Response headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl CloudflareArtifact {
    /// First header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Turnstile widget parameters parsed from a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnstileWidget {
    /// `data-sitekey` value.
    pub sitekey: String,
    /// Optional `data-action` value.
    pub action: Option<String>,
    /// Optional `data-cdata` value.
    pub cdata: Option<String>,
}

/// Parsed view of a Cloudflare challenge artifact.
#[derive(Debug, Clone, PartialEq)]
pub struct TurnstileEvaluation {
    /// Page classification.
    pub page: CloudflarePageClass,
    /// Turnstile widgets found in the HTML (may be empty for Managed Challenges).
    pub widgets: Vec<TurnstileWidget>,
    /// Already-populated `cf-turnstile-response` input value, if any.
    pub token: Option<String>,
    /// First parseable inline proof-of-work worker program, if any.
    pub pow: Option<PowJob>,
}

/// Proof-of-work reply field role (from the reference parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowFieldRole {
    /// Best candidate prefix + nonce string.
    Best,
    /// Number of hashes tried.
    Count,
    /// Leading zero bits of the best hash.
    Bits,
}

/// Parsed Cloudflare proof-of-work worker program.
#[derive(Debug, Clone, PartialEq)]
pub struct PowJob {
    /// Time budget declared by the worker program, in milliseconds.
    pub budget_ms: f64,
    /// Hash input prefix ending with `|`.
    pub prefix: String,
    /// Hash salt suffix (at least 32 characters).
    pub salt: String,
    /// Outer property name of the `postMessage` reply.
    pub outer: String,
    /// Reply fields and their roles.
    pub fields: Vec<(String, PowFieldRole)>,
}

/// Completed bounded proof-of-work search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowSolution {
    /// JSON reply object in the shape the worker program posts back.
    pub reply: String,
    /// Best candidate found (`prefix + nonce`).
    pub best: String,
    /// Number of hashes tried.
    pub count: u64,
    /// Leading zero bits found for `best`.
    pub bits: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HandoffEntry {
    Set(Cookie),
    Delete(Cookie),
}

/// Cookies handed back from a challenge response, scoped to the requesting profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieHandoff {
    entries: Vec<HandoffEntry>,
}

impl CookieHandoff {
    /// Active (non-deletion) cookies parsed from the response, in header order.
    pub fn cookies(&self) -> impl DoubleEndedIterator<Item = &Cookie> {
        self.entries.iter().filter_map(|entry| match entry {
            HandoffEntry::Set(cookie) => Some(cookie),
            HandoffEntry::Delete(_) => None,
        })
    }

    /// True when no cookies or deletion markers were handed off.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Last active `cf_clearance` cookie in the handoff.
    pub fn clearance(&self) -> Option<&Cookie> {
        self.cookies()
            .rev()
            .find(|cookie| cookie.key == CF_CLEARANCE_COOKIE)
    }

    /// Apply sets and deletions to `profile`'s jar in header order.
    /// Returns the number of active cookies stored.
    pub fn apply_to_profile(&self, profile: &mut BrowserProfile) -> usize {
        let mut stored = 0;
        for entry in &self.entries {
            match entry {
                HandoffEntry::Set(cookie) => {
                    profile.cookies.store(cookie.clone());
                    stored += 1;
                }
                HandoffEntry::Delete(cookie) => {
                    let mut marker = cookie.clone();
                    marker.value = "deleted".to_owned();
                    profile.cookies.store(marker);
                }
            }
        }
        stored
    }

    fn answer_cookies(&self) -> Vec<CaptchaCookie> {
        self.entries
            .iter()
            .map(|entry| match entry {
                HandoffEntry::Set(cookie) => CaptchaCookie::from(cookie),
                HandoffEntry::Delete(cookie) => {
                    let mut marker = cookie.clone();
                    marker.value = "deleted".to_owned();
                    CaptchaCookie::from(&marker)
                }
            })
            .collect()
    }
}

/// Successful solve output: Turnstile token plus scoped cookie handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnstileSolution {
    /// Issued Turnstile token.
    pub token: String,
    /// Cookies from the challenge response (includes `cf_clearance` when set).
    pub cookies: CookieHandoff,
}

/// Typed Turnstile solver failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TurnstileError {
    /// Challenge kind/artifact is not a Cloudflare Turnstile or Managed Challenge.
    #[error("unsupported challenge: {0}")]
    UnsupportedChallenge(String),
    /// Cloudflare returned a refusal/block page.
    #[error("cloudflare blocked the request")]
    Blocked,
    /// Issuing a Turnstile token needs Cloudflare's JavaScript to run; unavailable here.
    #[error("turnstile token issuance requires javascript execution")]
    TokenIssuanceUnsupported {
        /// Detected challenge flavor.
        flavor: CloudflareChallengeKind,
        /// True when the bounded native PoW stage was solved before stopping.
        pow_solved: bool,
    },
    /// No HTTP client was configured for fetching the challenge page.
    #[error("turnstile solver requires an http client")]
    MissingHttp,
    /// Unexpected non-2xx HTTP status with the responding URL.
    #[error("http status {status} for {url}")]
    HttpStatus { status: u16, url: Url },
    /// Network/transport error.
    #[error("network error: {0}")]
    Network(String),
    /// Request timed out.
    #[error("timed out")]
    Timeout,
    /// Cancellation was requested.
    #[error("cancelled")]
    Cancelled,
}

impl From<TurnstileError> for SolverError {
    fn from(err: TurnstileError) -> Self {
        match err {
            TurnstileError::UnsupportedChallenge(reason) => SolverError::Unsupported(reason),
            TurnstileError::Blocked => SolverError::Unsolvable,
            TurnstileError::TokenIssuanceUnsupported { flavor, .. } => {
                SolverError::Unsupported(format!(
                    "turnstile token issuance requires javascript execution ({} challenge)",
                    flavor.as_str()
                ))
            }
            TurnstileError::MissingHttp => {
                SolverError::Unavailable("turnstile solver requires an http client".to_owned())
            }
            TurnstileError::HttpStatus { status, url } => {
                SolverError::Failed(format!("http status {status} for {url}"))
            }
            TurnstileError::Network(message) => SolverError::Failed(message),
            TurnstileError::Timeout => SolverError::Timeout,
            TurnstileError::Cancelled => SolverError::Cancelled,
        }
    }
}

/// One parsed HTML start tag.
struct HtmlTag {
    name: String,
    attrs: Vec<(String, String)>,
    /// Byte index just past the tag's `>`.
    end: usize,
}

impl HtmlTag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

fn body_contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Classify a Cloudflare artifact as Turnstile, Managed Challenge, Blocked or unrelated.
///
/// Adapted from the reference solver's `vendor.rs` Cloudflare detection; the DiamWall
/// branch is intentionally not ported because this solver is Cloudflare-only.
pub fn classify_cloudflare_artifact(artifact: &CloudflareArtifact) -> CloudflarePageClass {
    let mitigated = artifact.header("cf-mitigated");
    let blocked = mitigated.is_some_and(|value| value.eq_ignore_ascii_case("block"))
        || (matches!(artifact.status, 403 | 503)
            && CF_BLOCK_MARKS
                .iter()
                .any(|mark| body_contains(&artifact.body, mark)));
    if blocked {
        return CloudflarePageClass::Blocked;
    }
    let managed = mitigated.is_some_and(|value| value.eq_ignore_ascii_case("challenge"))
        || (matches!(artifact.status, 0 | 403 | 503)
            && body_contains(&artifact.body, b"cf_chl_opt"));
    if managed {
        return CloudflarePageClass::Challenge(CloudflareChallengeKind::Managed);
    }
    let turnstile = body_contains(&artifact.body, b"cf-turnstile")
        || body_contains(&artifact.body, b"cf-turnstile-response")
        || body_contains(
            &artifact.body,
            b"challenges.cloudflare.com/turnstile/v0/api.js",
        );
    if turnstile {
        return CloudflarePageClass::Challenge(CloudflareChallengeKind::Turnstile);
    }
    CloudflarePageClass::NotChallenge
}

/// Parse Turnstile widgets (`class` token `cf-turnstile`, non-empty `data-sitekey`).
pub fn parse_turnstile_widgets(html: &str) -> Vec<TurnstileWidget> {
    let mut widgets = Vec::new();
    for tag in scan_tags(html) {
        let has_class = tag.attr("class").is_some_and(|class| {
            class
                .split_whitespace()
                .any(|token| token == "cf-turnstile")
        });
        if !has_class {
            continue;
        }
        let Some(sitekey) = tag
            .attr("data-sitekey")
            .map(str::trim)
            .filter(|sitekey| !sitekey.is_empty())
        else {
            continue;
        };
        widgets.push(TurnstileWidget {
            sitekey: sitekey.to_owned(),
            action: non_empty_attr(&tag, "data-action"),
            cdata: non_empty_attr(&tag, "data-cdata"),
        });
    }
    widgets
}

fn non_empty_attr(tag: &HtmlTag, name: &str) -> Option<String> {
    tag.attr(name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Extract an already-populated `cf-turnstile-response` input value from HTML.
///
/// Live Turnstile tokens are written into this field by Cloudflare's JavaScript; a value
/// is only present in captured/replayed artifacts or pre-rendered forms.
pub fn parse_turnstile_response_token(html: &str) -> Option<String> {
    for tag in scan_tags(html) {
        if tag.name != "input" {
            continue;
        }
        let is_response_field = tag
            .attr("name")
            .is_some_and(|name| name.eq_ignore_ascii_case("cf-turnstile-response"));
        if !is_response_field {
            continue;
        }
        if let Some(value) = tag
            .attr("value")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return Some(value.to_owned());
        }
    }
    None
}

/// Parse the first inline `<script>` containing a Cloudflare PoW worker program.
pub fn find_pow_program(html: &str) -> Option<PowJob> {
    for tag in scan_tags(html) {
        if tag.name != "script" {
            continue;
        }
        let close = find_ignore_case(html, tag.end, b"</script").unwrap_or(html.len());
        if close <= tag.end {
            continue;
        }
        if let Some(job) = parse_pow_program(html[tag.end..close].trim()) {
            return Some(job);
        }
    }
    None
}

/// Evaluate a Cloudflare artifact: classification, widgets, token field and inline PoW.
pub fn evaluate_turnstile_artifact(artifact: &CloudflareArtifact) -> TurnstileEvaluation {
    let page = classify_cloudflare_artifact(artifact);
    let body = String::from_utf8_lossy(&artifact.body);
    TurnstileEvaluation {
        page,
        widgets: parse_turnstile_widgets(&body),
        token: parse_turnstile_response_token(&body),
        pow: find_pow_program(&body),
    }
}

/// Parse a Cloudflare PoW worker program (adapted from the reference `impls/pow.rs`).
///
/// Returns `None` for any program shape that does not match the known layout, including
/// programs whose hash input was reordered.
pub fn parse_pow_program(code: &str) -> Option<PowJob> {
    if !code.contains("while(performance[") {
        return None;
    }
    let config = code
        .trim_start()
        .strip_prefix("var ")?
        .split('=')
        .next()?
        .trim()
        .to_string();
    let entries = config_entries(code)?;
    let mut budget_ms = None;
    let mut prefix = None;
    let mut salt = None;
    for (key, value) in &entries {
        if let Some((text, rest)) = quoted(value, '\'') {
            if !rest.is_empty() {
                return None;
            }
            if text.ends_with('|') {
                prefix = Some((key.clone(), text.to_string()));
            } else if text.len() >= 32 {
                salt = Some((key.clone(), text.to_string()));
            }
        } else if let Ok(number) = value.parse::<f64>() {
            budget_ms = Some(number);
        }
    }
    let (prefix_key, prefix) = prefix?;
    let (salt_key, salt) = salt?;
    if !code.contains(&format!("{config}.{prefix_key}+\"\"+"))
        || !code.contains(&format!("+{config}.{salt_key})"))
    {
        return None;
    }
    let (outer, reply) = reply_literal(code)?;
    if reply.len() != 3 {
        return None;
    }
    let mut fields = Vec::new();
    for (key, name) in reply {
        let role = if code.contains(&format!("var {name}=\"\"")) {
            PowFieldRole::Best
        } else if code.contains(&format!("var {name}=-1")) {
            PowFieldRole::Bits
        } else if code.contains(&format!("{name}++")) {
            PowFieldRole::Count
        } else {
            return None;
        };
        fields.push((key, role));
    }
    let roles: Vec<PowFieldRole> = fields.iter().map(|(_, role)| *role).collect();
    if ![PowFieldRole::Best, PowFieldRole::Count, PowFieldRole::Bits]
        .iter()
        .all(|role| roles.contains(role))
    {
        return None;
    }
    Some(PowJob {
        budget_ms: budget_ms?,
        prefix,
        salt,
        outer,
        fields,
    })
}

fn config_entries(code: &str) -> Option<Vec<(String, String)>> {
    let rest = code.trim_start().strip_prefix("var ")?;
    let open = rest.find("={")?;
    if !rest[..open]
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_' || character == '$')
    {
        return None;
    }
    let body = &rest[open + 2..];
    let close = body.find('}')?;
    let mut entries = Vec::new();
    for entry in body[..close].split(',') {
        let (key, value) = entry.split_once(':')?;
        entries.push((key.trim().to_string(), value.trim().to_string()));
    }
    Some(entries)
}

fn quoted(text: &str, open: char) -> Option<(&str, &str)> {
    let inner = text.strip_prefix(open)?;
    let end = inner.find(open)?;
    Some((&inner[..end], &inner[end + 1..]))
}

fn identifier(text: &str) -> (&str, &str) {
    let end = text
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || character == '_' || character == '$')
        })
        .unwrap_or(text.len());
    (&text[..end], &text[end..])
}

fn reply_literal(code: &str) -> Option<(String, Vec<(String, String)>)> {
    let start = code.rfind("postMessage({")? + "postMessage({".len();
    let (outer, rest) = quoted(&code[start..], '"')?;
    let mut rest = rest.strip_prefix(":{")?;
    let mut fields = Vec::new();
    loop {
        let (key, after) = quoted(rest, '"')?;
        let after = after.strip_prefix(':')?;
        let (name, after) = identifier(after);
        if name.is_empty() {
            return None;
        }
        fields.push((key.to_string(), name.to_string()));
        if let Some(next) = after.strip_prefix(',') {
            rest = next;
            continue;
        }
        after.strip_prefix("}})")?;
        break;
    }
    Some((outer.to_string(), fields))
}

fn leading_zero_bits(digest: &[u8]) -> i64 {
    let mut bits = 0;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
            continue;
        }
        bits += byte.leading_zeros() as i64;
        break;
    }
    bits
}

fn search_pow_chunk(job: &PowJob, start: u64, count: u64, best: &mut String, bits: &mut i64) {
    let mut candidate = String::with_capacity(job.prefix.len() + 20);
    for nonce in start..start.saturating_add(count) {
        candidate.clear();
        candidate.push_str(&job.prefix);
        candidate.push_str(&nonce.to_string());
        let mut hasher = Sha256::new();
        hasher.update(candidate.as_bytes());
        hasher.update(job.salt.as_bytes());
        let found = leading_zero_bits(&hasher.finalize());
        if found > *bits {
            *bits = found;
            best.clone_from(&candidate);
        }
    }
}

/// Search a nonce range for the candidate with the most leading zero hash bits.
///
/// Adapted from the reference `search`; the reference's random start/jitter is a caller
/// choice here so tests and offline replays are deterministic.
pub fn search_pow(job: &PowJob, start: u64, count: u64) -> (String, i64) {
    let mut best = String::new();
    let mut bits = -1;
    search_pow_chunk(job, start, count, &mut best, &mut bits);
    (best, bits)
}

/// Hash count for a job, clamped to `[1, max_hashes]`.
fn bounded_pow_count(budget_ms: f64, max_hashes: u64) -> u64 {
    let budget = if budget_ms.is_finite() && budget_ms > 0.0 {
        budget_ms
    } else {
        0.0
    };
    ((DEFAULT_POW_RATE_PER_MS * budget).round() as u64).clamp(1, max_hashes.max(1))
}

fn pow_solution(job: &PowJob, best: String, count: u64, bits: i64) -> PowSolution {
    let mut inner = serde_json::Map::new();
    for (key, role) in &job.fields {
        let value = match role {
            PowFieldRole::Best => serde_json::Value::String(best.clone()),
            PowFieldRole::Count => serde_json::Value::from(count),
            PowFieldRole::Bits => serde_json::Value::from(bits),
        };
        inner.insert(key.clone(), value);
    }
    let mut outer = serde_json::Map::new();
    outer.insert(job.outer.clone(), serde_json::Value::Object(inner));
    PowSolution {
        reply: serde_json::Value::Object(outer).to_string(),
        best,
        count,
        bits,
    }
}

/// Run a bounded PoW search for `job` and build the worker reply JSON.
///
/// The hash count is `DEFAULT_POW_RATE_PER_MS * budget_ms`, clamped to
/// `[1, max_hashes]`; non-finite or non-positive budgets fall back to one hash.
pub fn solve_pow_program(job: &PowJob, start: u64, max_hashes: u64) -> PowSolution {
    let count = bounded_pow_count(job.budget_ms, max_hashes);
    let (best, bits) = search_pow(job, start, count);
    pow_solution(job, best, count, bits)
}

/// Parse Set-Cookie headers into a handoff scoped to `url`'s host.
///
/// Expired cookies and explicit `deleted` markers are preserved as deletion
/// operations so a stale `cf_clearance` in the requesting profile is cleared.
pub fn extract_cookie_handoff(
    headers: &[(String, String)],
    url: &Url,
    now_ms: i64,
) -> CookieHandoff {
    let mut entries = Vec::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let Some(cookie) = rd_http::cookie::parse_set_cookie(value, url, now_ms) else {
            continue;
        };
        if cookie.is_expired(now_ms) || cookie.key == "deleted" || cookie.value == "deleted" {
            entries.push(HandoffEntry::Delete(cookie));
        } else {
            entries.push(HandoffEntry::Set(cookie));
        }
    }
    CookieHandoff { entries }
}

/// Bounded Turnstile / Managed Challenge solver.
///
/// Registers through `ChallengeController::register_solver` like any other
/// [`CaptchaSolver`]; it is never the only or implicit solver path.
pub struct TurnstileSolver {
    id: CaptchaSolverId,
    http: Option<Arc<dyn HttpClient>>,
    max_pow_hashes: u64,
}

impl std::fmt::Debug for TurnstileSolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnstileSolver")
            .field("id", &self.id)
            .field("has_http", &self.http.is_some())
            .field("max_pow_hashes", &self.max_pow_hashes)
            .finish()
    }
}

impl Default for TurnstileSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl TurnstileSolver {
    /// Solver with id `turnstile` and no HTTP client (artifact-less solves return typed errors).
    pub fn new() -> Self {
        Self {
            id: CaptchaSolverId::new("turnstile"),
            http: None,
            max_pow_hashes: DEFAULT_MAX_POW_HASHES,
        }
    }

    /// Configure the HTTP client used to fetch the challenge page.
    pub fn with_http(mut self, http: Arc<dyn HttpClient>) -> Self {
        self.http = Some(http);
        self
    }

    /// Override the PoW hash cap (values below 1 are treated as 1).
    pub fn with_max_pow_hashes(mut self, max_pow_hashes: u64) -> Self {
        self.max_pow_hashes = max_pow_hashes.max(1);
        self
    }

    /// Override the solver id.
    pub fn with_id(mut self, id: CaptchaSolverId) -> Self {
        self.id = id;
        self
    }

    /// Solve using the requesting profile: cookies (`cf_clearance`) come from the
    /// challenge response and are stored only in `profile`'s cookie jar. The fetch uses an
    /// isolated copy of `profile` so no other profile state mutates.
    ///
    /// # Errors
    ///
    /// Returns [`TurnstileError::UnsupportedChallenge`] for non-Turnstile challenges or
    /// non-Cloudflare pages, [`TurnstileError::Blocked`] for Cloudflare refusals,
    /// [`TurnstileError::TokenIssuanceUnsupported`] when live token issuance would need JS,
    /// and transport/cancellation errors as typed.
    pub async fn solve_with_profile(
        &self,
        challenge: &CaptchaChallenge,
        profile: &mut BrowserProfile,
        cancel: CancellationToken,
    ) -> Result<TurnstileSolution, TurnstileError> {
        if cancel.is_cancelled() {
            return Err(TurnstileError::Cancelled);
        }
        if challenge.kind != CaptchaKind::Turnstile {
            return Err(TurnstileError::UnsupportedChallenge(format!(
                "turnstile solver only accepts turnstile challenges, got {:?}",
                challenge.kind
            )));
        }
        let Some(http) = self.http.clone() else {
            return Err(TurnstileError::MissingHttp);
        };
        let Some(raw_url) = challenge.site_url.as_deref().filter(|url| !url.is_empty()) else {
            return Err(TurnstileError::UnsupportedChallenge(
                "turnstile challenge has no site url".to_owned(),
            ));
        };
        let url = Url::parse(raw_url).map_err(|err| {
            TurnstileError::UnsupportedChallenge(format!("invalid site url: {err}"))
        })?;

        let request_url = url.clone();
        let mut fetch_profile = profile.isolated();
        fetch_profile.allow_status(403);
        fetch_profile.allow_status(503);
        let mut request = RequestSpec::get(url);
        if challenge.timeout_ms > 0 {
            request = request.timeout(Duration::from_millis(challenge.timeout_ms as u64));
        }
        let response = tokio::select! {
            result = http.request(&mut fetch_profile, request) => result,
            _ = cancel.cancelled() => return Err(TurnstileError::Cancelled),
        }
        .map_err(|err| map_http_error(err, &request_url))?;

        let status = response.status;
        let headers = response.headers.clone();
        let final_url = response.url.clone();
        let (body, _rest) = response
            .body
            .peek_prefix(MAX_ARTIFACT_BYTES)
            .await
            .map_err(|err| map_http_error(err, &final_url))?;
        let handoff = extract_cookie_handoff(&headers, &final_url, profile.now_ms());

        let artifact = CloudflareArtifact {
            status,
            headers,
            body: body.to_vec(),
        };
        let evaluation = evaluate_turnstile_artifact(&artifact);
        match evaluation.page {
            CloudflarePageClass::NotChallenge => Err(TurnstileError::UnsupportedChallenge(
                "page is not a cloudflare turnstile or managed challenge".to_owned(),
            )),
            CloudflarePageClass::Blocked => Err(TurnstileError::Blocked),
            CloudflarePageClass::Challenge(flavor) => {
                handoff.apply_to_profile(profile);
                if let Some(token) = evaluation.token {
                    return Ok(TurnstileSolution {
                        token,
                        cookies: handoff,
                    });
                }
                let pow_solved = match &evaluation.pow {
                    Some(job) => {
                        let solution = self.solve_pow_job(job, &cancel).await?;
                        tracing::debug!(
                            solver = %self.id,
                            count = solution.count,
                            bits = solution.bits,
                            "solved cloudflare pow stage"
                        );
                        true
                    }
                    None => false,
                };
                Err(TurnstileError::TokenIssuanceUnsupported { flavor, pow_solved })
            }
        }
    }

    async fn solve_pow_job(
        &self,
        job: &PowJob,
        cancel: &CancellationToken,
    ) -> Result<PowSolution, TurnstileError> {
        let count = bounded_pow_count(job.budget_ms, self.max_pow_hashes);
        let mut best = String::new();
        let mut bits = -1;
        let mut nonce = 0u64;
        let mut done = 0u64;
        while done < count {
            if cancel.is_cancelled() {
                return Err(TurnstileError::Cancelled);
            }
            let step = (count - done).min(POW_CHUNK_HASHES);
            search_pow_chunk(job, nonce, step, &mut best, &mut bits);
            nonce = nonce.saturating_add(step);
            done += step;
            if done < count {
                tokio::task::yield_now().await;
            }
        }
        Ok(pow_solution(job, best, count, bits))
    }
}

fn map_http_error(err: rd_http::HttpError, request_url: &Url) -> TurnstileError {
    match err {
        rd_http::HttpError::Timeout { .. } => TurnstileError::Timeout,
        rd_http::HttpError::Cancelled => TurnstileError::Cancelled,
        rd_http::HttpError::Blocked { .. } => TurnstileError::Blocked,
        rd_http::HttpError::HttpStatus { status, url } => {
            TurnstileError::HttpStatus { status, url }
        }
        other => TurnstileError::Network(format!("{other} for {request_url}")),
    }
}

#[async_trait]
impl CaptchaSolver for TurnstileSolver {
    fn id(&self) -> &CaptchaSolverId {
        &self.id
    }

    fn solver_type(&self) -> SolverType {
        SolverType::JdLocal
    }

    fn supported_kinds(&self) -> &[CaptchaKind] {
        TURNSTILE_SUPPORTED_KINDS
    }

    fn requires_human(&self) -> bool {
        false
    }

    fn is_local(&self) -> bool {
        true
    }

    async fn solve(
        &self,
        challenge: &CaptchaChallenge,
        cancel: CancellationToken,
    ) -> Result<CaptchaAnswer, SolverError> {
        let mut profile = BrowserProfile::new();
        let solution = self
            .solve_with_profile(challenge, &mut profile, cancel)
            .await?;
        if solution.cookies.is_empty() {
            Ok(CaptchaAnswer::Token(solution.token))
        } else {
            let cookies = solution.cookies.answer_cookies();
            Ok(CaptchaAnswer::TokenWithCookies {
                token: solution.token,
                cookies,
            })
        }
    }
}

fn find_ignore_case(haystack: &str, from: usize, needle: &[u8]) -> Option<usize> {
    let bytes = haystack.as_bytes();
    if needle.is_empty() || from >= bytes.len() || bytes.len() - from < needle.len() {
        return None;
    }
    (from..=bytes.len() - needle.len())
        .find(|&index| bytes[index..index + needle.len()].eq_ignore_ascii_case(needle))
}

fn decode_html_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let entity = tail[1..].find(';').and_then(|semi| {
            let end = semi + 1;
            let name = &tail[1..end];
            let decoded = match name {
                "amp" => '&',
                "quot" => '"',
                "apos" | "#39" | "#x27" | "#X27" => '\'',
                "lt" => '<',
                "gt" => '>',
                _ => return None,
            };
            Some((decoded, end + 1))
        });
        match entity {
            Some((character, consumed)) => {
                out.push(character);
                rest = &tail[consumed..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Minimal HTML start-tag scanner that skips comments and raw script/style bodies.
fn scan_tags(html: &str) -> Vec<HtmlTag> {
    let bytes = html.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(relative) = html[i..].find('<') else {
            break;
        };
        let start = i + relative;
        let after = start + 1;
        if after >= bytes.len() {
            break;
        }
        if html[start..].starts_with("<!--") {
            match html[start + 4..].find("-->") {
                Some(end) => {
                    i = start + 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if matches!(bytes[after], b'!' | b'?' | b'/') {
            match html[after..].find('>') {
                Some(end) => {
                    i = after + end + 1;
                    continue;
                }
                None => break,
            }
        }
        let mut j = after;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b':' | b'_'))
        {
            j += 1;
        }
        if j == after {
            i = after;
            continue;
        }
        let name = html[after..j].to_ascii_lowercase();
        let mut attrs = Vec::new();
        let mut self_closing = false;
        let mut k = j;
        loop {
            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= bytes.len() {
                break;
            }
            match bytes[k] {
                b'>' => {
                    k += 1;
                    break;
                }
                b'/' => {
                    self_closing = true;
                    k += 1;
                    continue;
                }
                _ => {}
            }
            let name_start = k;
            while k < bytes.len()
                && !bytes[k].is_ascii_whitespace()
                && !matches!(bytes[k], b'=' | b'>' | b'/')
            {
                k += 1;
            }
            if k == name_start {
                k += 1;
                continue;
            }
            let attr_name = html[name_start..k].to_ascii_lowercase();
            let mut p = k;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let mut value = String::new();
            if p < bytes.len() && bytes[p] == b'=' {
                p += 1;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < bytes.len() && matches!(bytes[p], b'"' | b'\'') {
                    let quote = bytes[p];
                    p += 1;
                    let value_start = p;
                    while p < bytes.len() && bytes[p] != quote {
                        p += 1;
                    }
                    value = decode_html_entities(&html[value_start..p]);
                    if p < bytes.len() {
                        p += 1;
                    }
                } else {
                    let value_start = p;
                    while p < bytes.len() && !bytes[p].is_ascii_whitespace() && bytes[p] != b'>' {
                        p += 1;
                    }
                    value = decode_html_entities(&html[value_start..p]);
                }
                k = p;
            }
            attrs.push((attr_name, value));
        }
        let end = k.min(bytes.len());
        let skip_raw = !self_closing && matches!(name.as_str(), "script" | "style");
        let is_script = name == "script";
        tags.push(HtmlTag { name, attrs, end });
        if skip_raw {
            let closing = if is_script {
                b"</script".as_slice()
            } else {
                b"</style".as_slice()
            };
            if let Some(close) = find_ignore_case(html, end, closing) {
                i = html[close..]
                    .find('>')
                    .map(|relative| close + relative + 1)
                    .unwrap_or(bytes.len());
            } else {
                break;
            }
        } else {
            i = end.max(start + 1);
        }
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = r#"var _cfg={ _budget:100,_prefix:'a66dee48aa0fdbab|1796755567299|0|',_salt:'aayiAhPCbdoqQIgZTgQPExNEdJMIRoSJCJRyGhTAmdiLGuauAKuSDORZKEReCzbqKVcGoEFdxUxJbjrlKvabSYnqvocysEaOiWZJvadEGIliYpmzLwwRVEckqONHzHSX'};~function(){var r=performance[x]()+_cfg._budget;var T=0;var p="";var g=-1;var f=0;do{var B=_cfg._prefix+""+f++;var k=await O(B+_cfg._salt);var u=G(k);T++;if(u>g){p=B;g=u}}while(performance[x]()<r);postMessage({"_out":{"_best":p,"_count":T,"_bits":g}})}()"#;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn reads_the_program() {
        let job = parse_pow_program(PROGRAM).expect("proof of work recognised");
        assert_eq!(job.budget_ms, 100.0);
        assert_eq!(job.prefix, "a66dee48aa0fdbab|1796755567299|0|");
        assert_eq!(job.salt.len(), 128);
        assert_eq!(job.outer, "_out");
        assert_eq!(
            job.fields,
            vec![
                ("_best".to_string(), PowFieldRole::Best),
                ("_count".to_string(), PowFieldRole::Count),
                ("_bits".to_string(), PowFieldRole::Bits),
            ]
        );
    }

    #[test]
    fn matches_a_recorded_worker_reply() {
        let job = parse_pow_program(PROGRAM).expect("proof of work recognised");
        let (best, bits) = search_pow(&job, 10916, 1);
        assert_eq!(best, "a66dee48aa0fdbab|1796755567299|0|10916");
        assert_eq!(bits, 14);
    }

    #[test]
    fn ignores_other_programs() {
        assert!(parse_pow_program("onmessage=function(e){postMessage(e.data)}").is_none());
        assert!(parse_pow_program(
            "var a={b:1};while(performance[x]()<1){}postMessage({\"o\":{\"a\":b}})"
        )
        .is_none());
    }

    #[test]
    fn refuses_a_changed_hash_input() {
        let reordered = PROGRAM.replace("O(B+_cfg._salt)", "O(_cfg._salt+B)");
        assert!(parse_pow_program(&reordered).is_none());
    }

    #[test]
    fn pow_solution_is_bounded_and_builds_reply() {
        let job = parse_pow_program(PROGRAM).expect("proof of work recognised");
        let solution = solve_pow_program(&job, 0, 10);
        assert_eq!(solution.count, 10);
        let expected = search_pow(&job, 0, 10);
        assert_eq!(solution.best, expected.0);
        assert_eq!(solution.bits, expected.1);
        let reply: serde_json::Value = serde_json::from_str(&solution.reply).unwrap();
        assert_eq!(reply["_out"]["_best"], expected.0);
        assert_eq!(reply["_out"]["_count"], 10);
        assert_eq!(reply["_out"]["_bits"], expected.1);

        let capped = solve_pow_program(&job, 0, 0);
        assert_eq!(capped.count, 1);
        let unbounded = solve_pow_program(&job, 0, 100_000);
        assert_eq!(unbounded.count, 17_700);
    }

    #[test]
    fn classifies_cloudflare_challenges_blocks_and_other_pages() {
        let managed = CloudflareArtifact {
            status: 403,
            headers: headers(&[("cf-mitigated", "challenge"), ("server", "cloudflare")]),
            body: b"window._cf_chl_opt = {cType: 'managed'}".to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&managed),
            CloudflarePageClass::Challenge(CloudflareChallengeKind::Managed)
        );

        let managed_by_body = CloudflareArtifact {
            status: 503,
            headers: headers(&[("server", "cloudflare")]),
            body: b"<html>var _cf_chl_opt={}</html>".to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&managed_by_body),
            CloudflarePageClass::Challenge(CloudflareChallengeKind::Managed)
        );

        let widget = CloudflareArtifact {
            status: 200,
            headers: headers(&[("server", "cloudflare")]),
            body: br#"<div class="cf-turnstile" data-sitekey="0x4AAA"></div>"#.to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&widget),
            CloudflarePageClass::Challenge(CloudflareChallengeKind::Turnstile)
        );

        let blocked_header = CloudflareArtifact {
            status: 403,
            headers: headers(&[("cf-mitigated", "block")]),
            body: b"<html>denied</html>".to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&blocked_header),
            CloudflarePageClass::Blocked
        );

        let blocked_body = CloudflareArtifact {
            status: 503,
            headers: headers(&[("server", "cloudflare")]),
            body: b"Sorry, you have been blocked".to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&blocked_body),
            CloudflarePageClass::Blocked
        );

        let plain = CloudflareArtifact {
            status: 200,
            headers: headers(&[("server", "nginx")]),
            body: b"<html>hello</html>".to_vec(),
        };
        assert_eq!(
            classify_cloudflare_artifact(&plain),
            CloudflarePageClass::NotChallenge
        );
    }

    #[test]
    fn turnstile_widgets_and_token_field_parse_from_html() {
        let html = r#"<!doctype html>
<html><body>
<script>var fake = '<div class="cf-turnstile" data-sitekey="fake-key"></div>';</script>
<div class="g-recaptcha cf-turnstile" data-sitekey="0xKEY" data-action="login" data-cdata="a&amp;b"></div>
<div class='cf-turnstile' data-sitekey='0xSECOND'></div>
<input type="hidden" name="cf-turnstile-response" value="0.tok&amp;en">
</body></html>"#;
        let widgets = parse_turnstile_widgets(html);
        assert_eq!(
            widgets,
            vec![
                TurnstileWidget {
                    sitekey: "0xKEY".to_owned(),
                    action: Some("login".to_owned()),
                    cdata: Some("a&b".to_owned()),
                },
                TurnstileWidget {
                    sitekey: "0xSECOND".to_owned(),
                    action: None,
                    cdata: None,
                },
            ]
        );
        assert_eq!(
            parse_turnstile_response_token(html).as_deref(),
            Some("0.tok&en")
        );
        assert_eq!(
            parse_turnstile_response_token(r#"<input name="cf-turnstile-response" value="">"#),
            None
        );
        assert_eq!(
            parse_turnstile_response_token(r#"<input name="other" value="x">"#),
            None
        );
    }

    #[test]
    fn finds_inline_pow_program_only_when_valid() {
        let html = format!("<html><script>var x = 1;</script><script>{PROGRAM}</script></html>");
        let job = find_pow_program(&html).expect("inline pow program");
        assert_eq!(job.prefix, "a66dee48aa0fdbab|1796755567299|0|");
        let reordered = PROGRAM.replace("O(B+_cfg._salt)", "O(_cfg._salt+B)");
        let bad = format!("<html><script>{reordered}</script></html>");
        assert!(find_pow_program(&bad).is_none());
        assert!(find_pow_program("<html><body>no scripts</body></html>").is_none());
    }

    #[test]
    fn evaluates_artifact_and_extracts_prefilled_token() {
        let artifact = CloudflareArtifact {
            status: 200,
            headers: headers(&[("server", "cloudflare")]),
            body: br#"<div class="cf-turnstile" data-sitekey="0xKEY"></div>
<input name="cf-turnstile-response" value="tok-1">"#
                .to_vec(),
        };
        let evaluation = evaluate_turnstile_artifact(&artifact);
        assert_eq!(
            evaluation.page,
            CloudflarePageClass::Challenge(CloudflareChallengeKind::Turnstile)
        );
        assert_eq!(evaluation.widgets.len(), 1);
        assert_eq!(evaluation.token.as_deref(), Some("tok-1"));
        assert!(evaluation.pow.is_none());
    }

    #[test]
    fn cookie_handoff_is_scoped_to_profile_and_keeps_clearance() {
        let url = Url::parse("https://sub.example.com/challenge").unwrap();
        let response_headers = headers(&[
            ("cf_clearance", "ignored"),
            (
                "Set-Cookie",
                "cf_clearance=clear123; Path=/; Domain=.example.com; Secure; HttpOnly",
            ),
            ("Set-Cookie", "other=1; Path=/"),
            ("Set-Cookie", "cf_clearance=old; Path=/; Max-Age=0"),
        ]);
        let handoff = extract_cookie_handoff(&response_headers, &url, 10_000);
        assert_eq!(handoff.cookies().count(), 2);
        let clearance = handoff.clearance().expect("clearance cookie");
        assert_eq!(clearance.value, "clear123");
        assert_eq!(clearance.domain, "example.com");
        assert!(!clearance.host_only);

        let mut first = BrowserProfile::new();
        let second = BrowserProfile::new();
        assert_eq!(handoff.apply_to_profile(&mut first), 2);
        assert!(first
            .cookies
            .header_for(&url, 10_000)
            .unwrap()
            .contains("cf_clearance=clear123"));
        assert!(second.cookies.is_empty());

        let stale_url = Url::parse("https://sub.example.com/").unwrap();
        let mut stale_profile = BrowserProfile::new();
        stale_profile
            .cookies
            .store(Cookie::new("cf_clearance", "stale", "sub.example.com"));
        let delete_headers = headers(&[("Set-Cookie", "cf_clearance=stale; Path=/; Max-Age=0")]);
        let delete_handoff = extract_cookie_handoff(&delete_headers, &stale_url, 10_000);
        assert_eq!(delete_handoff.cookies().count(), 0);
        assert!(delete_handoff.clearance().is_none());
        assert_eq!(delete_handoff.apply_to_profile(&mut stale_profile), 0);
        assert!(stale_profile
            .cookies
            .header_for(&stale_url, 10_000)
            .is_none());
    }
}
