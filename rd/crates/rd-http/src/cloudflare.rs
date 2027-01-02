//! External `cf-solve` integration for Cloudflare managed challenges.
//!
//! The helper binary is optional: missing, disabled, timed-out or failing solvers
//! fail open so the original HTTP response reaches the existing block detectors.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;
use url::Url;

pub const ENV_ENABLED: &str = "RD_CF_SOLVER_ENABLED";
pub const ENV_PATH: &str = "RD_CF_SOLVER_PATH";
pub const ENV_TIMEOUT_SECS: &str = "RD_CF_SOLVER_TIMEOUT_SECS";
pub const DEFAULT_BINARY: &str = "cf-solve";
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const CLEARANCE_TTL_MS: i64 = 30 * 60 * 1000;

const CHALLENGE_MARKERS: &[&str] = &["cf_chl_opt", "challenge-platform", "cf-chl"];
const CONFIG_FILE_NAMESPACE: &str = "captcha";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareConfig {
    pub enabled: bool,
    pub binary: String,
    pub timeout: Duration,
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            binary: DEFAULT_BINARY.to_owned(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        }
    }
}

impl CloudflareConfig {
    pub fn from_env() -> Self {
        Self::resolve(
            |key| std::env::var(key).ok(),
            std::env::var_os("RD_HOME").map(PathBuf::from).as_deref(),
        )
    }

    fn resolve(env: impl Fn(&str) -> Option<String>, home: Option<&Path>) -> Self {
        let mut config = Self::default();
        if let Some(home) = home {
            if let Some(values) = read_captcha_values(home) {
                if let Some(Value::Bool(enabled)) = values.get("CloudflareSolverEnabled") {
                    config.enabled = *enabled;
                }
                if let Some(Value::String(path)) = values.get("CloudflareSolverPath") {
                    let path = path.trim();
                    if !path.is_empty() {
                        config.binary = path.to_owned();
                    }
                }
                if let Some(Value::Number(timeout)) = values.get("CloudflareSolverTimeoutSeconds") {
                    if let Some(secs) = timeout.as_i64().filter(|secs| *secs >= 1) {
                        config.timeout = Duration::from_secs(secs as u64);
                    }
                }
            }
        }
        if let Some(raw) = env(ENV_ENABLED) {
            if let Some(enabled) = parse_env_bool(&raw) {
                config.enabled = enabled;
            }
        }
        if let Some(raw) = env(ENV_PATH) {
            let path = raw.trim();
            if !path.is_empty() {
                config.binary = path.to_owned();
            }
        }
        if let Some(raw) = env(ENV_TIMEOUT_SECS) {
            if let Some(secs) = raw.trim().parse::<u64>().ok().filter(|secs| *secs >= 1) {
                config.timeout = Duration::from_secs(secs);
            }
        }
        config
    }
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn read_captcha_values(home: &Path) -> Option<serde_json::Map<String, Value>> {
    let path = home
        .join("cfg")
        .join(format!("{CONFIG_FILE_NAMESPACE}.json"));
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let object = value.as_object()?;
    if let Some(Value::Object(values)) = object.get("values") {
        return Some(values.clone());
    }
    Some(object.clone())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clearance {
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
}

struct CachedClearance {
    clearance: Clearance,
    expires_ms: i64,
}

pub struct CloudflareSolver {
    config: CloudflareConfig,
    cache: Mutex<HashMap<String, CachedClearance>>,
}

impl CloudflareSolver {
    pub fn new(config: CloudflareConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    fn cache_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, CachedClearance>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn apply_cached(&self, url: &Url, now_ms: i64, headers: &mut Vec<(String, String)>) {
        if url.scheme() != "https" {
            return;
        }
        let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
            return;
        };
        let host = host.to_ascii_lowercase();
        let clearance = {
            let mut cache = self.cache_lock();
            if cache
                .get(&host)
                .is_some_and(|cached| now_ms >= cached.expires_ms)
            {
                cache.remove(&host);
            }
            cache.get(&host).map(|cached| cached.clearance.clone())
        };
        let Some(clearance) = clearance else {
            return;
        };
        for (name, value) in &clearance.headers {
            if name.eq_ignore_ascii_case("accept-encoding") {
                continue;
            }
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
            headers.push((name.clone(), value.clone()));
        }
    }

    pub(crate) fn invalidate(&self, url: &Url) {
        let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
            return;
        };
        let host = host.to_ascii_lowercase();
        self.cache_lock().remove(&host);
    }

    pub(crate) async fn solve_and_cache(&self, url: &Url, now_ms: i64) -> Option<Clearance> {
        if !self.enabled() || url.scheme() != "https" {
            return None;
        }
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())?
            .to_ascii_lowercase();
        let wait_secs = self.config.timeout.as_secs().max(1);
        let started = std::time::Instant::now();
        let mut command = Command::new(&self.config.binary);
        command
            .arg(url.as_str())
            .arg("--clearance")
            .arg("--json")
            .arg("--wait")
            .arg(wait_secs.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = match tokio::time::timeout(
            self.config.timeout + Duration::from_secs(1),
            command.output(),
        )
        .await
        {
            Ok(Ok(output)) => output,
            Ok(Err(err)) => {
                tracing::debug!(
                    target: "rd_http",
                    host = %host,
                    reason = %err,
                    "cloudflare solver unavailable"
                );
                return None;
            }
            Err(_) => {
                tracing::debug!(
                    target: "rd_http",
                    host = %host,
                    reason = "timeout",
                    "cloudflare solver unavailable"
                );
                return None;
            }
        };
        if !output.status.success() {
            tracing::debug!(
                target: "rd_http",
                host = %host,
                reason = "non-zero exit",
                "cloudflare solver unavailable"
            );
            return None;
        }
        let Ok(stdout) = String::from_utf8(output.stdout) else {
            tracing::debug!(
                target: "rd_http",
                host = %host,
                reason = "non-utf8 output",
                "cloudflare solver unavailable"
            );
            return None;
        };
        let Some(clearance) = parse_solver_output(&stdout) else {
            tracing::debug!(
                target: "rd_http",
                host = %host,
                reason = "invalid solver output",
                "cloudflare solver unavailable"
            );
            return None;
        };
        {
            let mut cache = self.cache_lock();
            cache.insert(
                host.clone(),
                CachedClearance {
                    clearance: clearance.clone(),
                    expires_ms: now_ms.saturating_add(CLEARANCE_TTL_MS),
                },
            );
        }
        tracing::info!(
            target: "rd_http",
            host = %host,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "cloudflare challenge solved"
        );
        Some(clearance)
    }
}

pub fn is_challenge_response(
    status: u16,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> bool {
    if !matches!(status, 403 | 503) {
        return false;
    }
    if headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cf-mitigated")
            && value.to_ascii_lowercase().contains("challenge")
    }) {
        return true;
    }
    body.is_some_and(|body| {
        let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
        CHALLENGE_MARKERS
            .iter()
            .any(|marker| lower.contains(marker))
    })
}

fn parse_solver_output(stdout: &str) -> Option<Clearance> {
    let value: Value = serde_json::from_str(stdout).ok()?;
    let object = value.as_object()?;
    if object.get("cleared").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let mut headers = Vec::new();
    for entry in object.get("headers").and_then(Value::as_array)? {
        let pair = entry.as_array()?;
        if pair.len() != 2 {
            return None;
        }
        headers.push((pair[0].as_str()?.to_owned(), pair[1].as_str()?.to_owned()));
    }
    if headers.is_empty() {
        return None;
    }
    let mut cookies = Vec::new();
    if let Some(entries) = object.get("cookies").and_then(Value::as_array) {
        for entry in entries {
            let cookie = entry.as_object()?;
            cookies.push((
                cookie.get("name").and_then(Value::as_str)?.to_owned(),
                cookie.get("value").and_then(Value::as_str)?.to_owned(),
            ));
        }
    }
    let header_has_cookie = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("cookie"));
    let header_has_clearance = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cookie") && value.contains("cf_clearance=")
    });
    let cookie_has_clearance = cookies
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("cf_clearance"));
    if !header_has_clearance && !cookie_has_clearance {
        return None;
    }
    if !header_has_cookie && !cookies.is_empty() {
        let joined = cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        headers.push(("Cookie".to_owned(), joined));
    }
    Some(Clearance { headers, cookies })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::CloudflareDetector;
    use crate::client::{HttpClient, HttpEngine};
    use crate::error::HttpError;
    use crate::fixture::{FixtureResponse, FixtureTransport};
    use crate::profile::BrowserProfile;
    use crate::request::{Method, RequestSpec};
    use rd_core::FixedClock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    #[cfg(unix)]
    const VALID_SOLVER_JSON: &str = r#"{"cleared":true,"headers":[["User-Agent","CfTest/1.0"],["X-Cf-Clear","yes"]],"cookies":[{"name":"cf_clearance","value":"fake-clearance"}]}"#;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "rd-cf-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    fn fake_solver(dir: &TempDir, stdout: &str, exit_code: i32, sleep_secs: u64) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let args_path = dir.path().join("args.txt");
        let count_path = dir.path().join("count.txt");
        let exit = if exit_code == 0 {
            String::new()
        } else {
            format!("exit {exit_code}\n")
        };
        let sleep = if sleep_secs == 0 {
            String::new()
        } else {
            format!("sleep {sleep_secs}\n")
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nprintf 'run\\n' >> '{}'\n{exit}{sleep}cat <<'JSON'\n{stdout}\nJSON\n",
            args_path.display(),
            count_path.display(),
        );
        let path = dir.path().join("cf-solve");
        std::fs::write(&path, script).expect("write fake solver");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake solver");
        path
    }

    #[cfg(unix)]
    fn solver_args(dir: &TempDir) -> Vec<String> {
        std::fs::read_to_string(dir.path().join("args.txt"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[cfg(unix)]
    fn solver_runs(dir: &TempDir) -> usize {
        std::fs::read_to_string(dir.path().join("count.txt"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    #[cfg(unix)]
    fn solver_config(binary: &Path, timeout: Duration) -> CloudflareConfig {
        CloudflareConfig {
            enabled: true,
            binary: binary.to_string_lossy().into_owned(),
            timeout,
        }
    }

    #[cfg(unix)]
    fn challenge_fixture(status: u16, header: bool, body: &str) -> FixtureResponse {
        let mut response = FixtureResponse::new(status)
            .header("server", "cloudflare")
            .text(body);
        if header {
            response = response.header("cf-mitigated", "challenge");
        }
        response
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn challenge_header_solves_and_retries_with_clearance() {
        let dir = TempDir::new();
        let script = fake_solver(&dir, VALID_SOLVER_JSON, 0, 0);
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            "https://example.test/page",
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        transport.expect(
            Method::Get,
            "https://example.test/page",
            FixtureResponse::ok().text("ok"),
        );
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&script, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();

        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://example.test/page").unwrap()),
            )
            .await
            .expect("solved request succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.text().await.unwrap(), "ok");

        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].header("x-cf-clear").is_none());
        assert!(recorded[0].header("cookie").is_none());
        assert_eq!(recorded[1].header("user-agent"), Some("CfTest/1.0"));
        assert_eq!(recorded[1].header("x-cf-clear"), Some("yes"));
        let cookie = recorded[1].header("cookie").expect("clearance cookie");
        assert!(cookie.contains("cf_clearance=fake-clearance"));

        assert_eq!(
            solver_args(&dir),
            vec![
                "https://example.test/page",
                "--clearance",
                "--json",
                "--wait",
                "30"
            ]
        );
        assert_eq!(solver_runs(&dir), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn allowed_challenge_status_is_still_solved() {
        let dir = TempDir::new();
        let script = fake_solver(&dir, VALID_SOLVER_JSON, 0, 0);
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            "https://example.test/plugin",
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        transport.expect(
            Method::Get,
            "https://example.test/plugin",
            FixtureResponse::ok().text("ok"),
        );
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&script, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();
        profile.allow_status(403);
        profile.allow_status(503);

        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://example.test/plugin").unwrap()),
            )
            .await
            .expect("allowed challenge status is solved");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.text().await.unwrap(), "ok");
        assert_eq!(transport.request_count(), 2);
        assert_eq!(solver_runs(&dir), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn body_marker_without_header_is_detected() {
        let dir = TempDir::new();
        let script = fake_solver(&dir, VALID_SOLVER_JSON, 0, 0);
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            "https://example.test/challenge",
            challenge_fixture(503, false, "window._cf_chl_opt = {}"),
        );
        transport.expect(
            Method::Get,
            "https://example.test/challenge",
            FixtureResponse::ok().text("ok"),
        );
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&script, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();

        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://example.test/challenge").unwrap()),
            )
            .await
            .expect("solved request succeeds");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.text().await.unwrap(), "ok");
        assert_eq!(transport.request_count(), 2);
        assert_eq!(solver_runs(&dir), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn solver_failure_fails_open_to_original_error() {
        let dir = TempDir::new();
        let failing = fake_solver(&dir, VALID_SOLVER_JSON, 1, 0);
        let fixture_url = "https://example.test/page";

        // Failing solver with CloudflareDetector keeps the Blocked error.
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            fixture_url,
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&failing, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();
        profile.add_block_detector(Arc::new(CloudflareDetector));
        let err = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse(fixture_url).unwrap()),
            )
            .await
            .expect_err("fails open to Blocked");
        match err {
            HttpError::Blocked {
                status, detector, ..
            } => {
                assert_eq!(status, 403);
                assert_eq!(detector, "cloudflare");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(transport.request_count(), 1);

        // Missing solver binary without detector falls through to HttpStatus.
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            fixture_url,
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        let missing = dir.path().join("does-not-exist");
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&missing, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();
        let err = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse(fixture_url).unwrap()),
            )
            .await
            .expect_err("fails open to HttpStatus");
        match err {
            HttpError::HttpStatus { status, .. } => assert_eq!(status, 403),
            other => panic!("expected HttpStatus, got {other:?}"),
        }
        assert_eq!(transport.request_count(), 1);

        // Exiting solver without detector also falls through to HttpStatus.
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            fixture_url,
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&failing, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();
        let err = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse(fixture_url).unwrap()),
            )
            .await
            .expect_err("fails open to HttpStatus");
        assert!(matches!(err, HttpError::HttpStatus { status: 403, .. }));
        assert_eq!(transport.request_count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_json_and_timeout_fail_open() {
        let fixture_url = "https://example.test/page";

        let dir = TempDir::new();
        let invalid = fake_solver(&dir, "not json", 0, 0);
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            fixture_url,
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        let engine = HttpEngine::new(transport).with_cloudflare_solver(CloudflareSolver::new(
            solver_config(&invalid, Duration::from_secs(30)),
        ));
        let mut profile = BrowserProfile::new();
        let err = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse(fixture_url).unwrap()),
            )
            .await
            .expect_err("invalid JSON fails open");
        assert!(matches!(err, HttpError::HttpStatus { status: 403, .. }));

        let dir = TempDir::new();
        let slow = fake_solver(&dir, VALID_SOLVER_JSON, 0, 5);
        let transport = Arc::new(FixtureTransport::new());
        transport.expect(
            Method::Get,
            fixture_url,
            challenge_fixture(403, true, "<html>challenge</html>"),
        );
        let engine = HttpEngine::new(transport).with_cloudflare_solver(CloudflareSolver::new(
            solver_config(&slow, Duration::from_millis(200)),
        ));
        let mut profile = BrowserProfile::new();
        let started = std::time::Instant::now();
        let err = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse(fixture_url).unwrap()),
            )
            .await
            .expect_err("timeout fails open");
        assert!(matches!(err, HttpError::HttpStatus { status: 403, .. }));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_per_host_with_ttl() {
        let dir = TempDir::new();
        let script = fake_solver(&dir, VALID_SOLVER_JSON, 0, 0);
        let clock = FixedClock::shared(1_700_000_000_000);
        let transport = Arc::new(FixtureTransport::new());
        let engine = HttpEngine::new(transport.clone()).with_cloudflare_solver(
            CloudflareSolver::new(solver_config(&script, Duration::from_secs(30))),
        );
        let mut profile = BrowserProfile::new();
        profile.clock = clock.clone();

        transport.expect(
            Method::Get,
            "https://a.test/one",
            challenge_fixture(403, true, "challenge"),
        );
        transport.expect(
            Method::Get,
            "https://a.test/one",
            FixtureResponse::ok().text("ok"),
        );
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://a.test/one").unwrap()),
            )
            .await
            .expect("first solve succeeds");
        assert_eq!(resp.body.text().await.unwrap(), "ok");
        assert_eq!(solver_runs(&dir), 1);

        transport.expect(
            Method::Get,
            "https://a.test/two",
            FixtureResponse::ok().text("cached"),
        );
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://a.test/two").unwrap()),
            )
            .await
            .expect("cached request succeeds");
        assert_eq!(resp.body.text().await.unwrap(), "cached");
        assert_eq!(solver_runs(&dir), 1);
        let recorded = transport.recorded();
        let cached_request = recorded.last().expect("recorded request");
        assert_eq!(cached_request.header("x-cf-clear"), Some("yes"));
        assert!(cached_request
            .header("cookie")
            .is_some_and(|cookie| cookie.contains("cf_clearance=fake-clearance")));

        clock.advance_ms((CLEARANCE_TTL_MS + 1) as u64);
        transport.expect(
            Method::Get,
            "https://a.test/three",
            challenge_fixture(403, true, "challenge"),
        );
        transport.expect(
            Method::Get,
            "https://a.test/three",
            FixtureResponse::ok().text("fresh"),
        );
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://a.test/three").unwrap()),
            )
            .await
            .expect("expired clearance re-solves");
        assert_eq!(resp.body.text().await.unwrap(), "fresh");
        assert_eq!(solver_runs(&dir), 2);

        transport.expect(
            Method::Get,
            "https://b.test/one",
            challenge_fixture(403, true, "challenge"),
        );
        transport.expect(
            Method::Get,
            "https://b.test/one",
            FixtureResponse::ok().text("other"),
        );
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(Url::parse("https://b.test/one").unwrap()),
            )
            .await
            .expect("other host solves separately");
        assert_eq!(resp.body.text().await.unwrap(), "other");
        assert_eq!(solver_runs(&dir), 3);
    }

    #[test]
    fn challenge_detection_matches_status_header_and_markers() {
        let header = vec![("CF-Mitigated".to_owned(), "challenge".to_owned())];
        assert!(is_challenge_response(403, &header, None));
        assert!(is_challenge_response(503, &header, None));
        assert!(!is_challenge_response(200, &header, None));
        assert!(!is_challenge_response(429, &header, None));

        assert!(is_challenge_response(
            403,
            &[],
            Some(b"window._cf_chl_opt = {}")
        ));
        assert!(is_challenge_response(503, &[], Some(b"<div class=cf-chl>")));
        assert!(is_challenge_response(
            403,
            &[],
            Some(b"script src=challenge-platform")
        ));
        assert!(!is_challenge_response(
            403,
            &[],
            Some(b"<html>forbidden</html>")
        ));
        assert!(!is_challenge_response(
            200,
            &[],
            Some(b"window._cf_chl_opt = {}")
        ));
        assert!(!is_challenge_response(403, &[], None));
    }

    #[test]
    fn parse_solver_output_validates_and_orders() {
        let clearance = parse_solver_output(VALID_SOLVER_JSON).expect("valid output");
        assert_eq!(
            clearance.headers,
            vec![
                ("User-Agent".to_owned(), "CfTest/1.0".to_owned()),
                ("X-Cf-Clear".to_owned(), "yes".to_owned()),
                (
                    "Cookie".to_owned(),
                    "cf_clearance=fake-clearance".to_owned()
                ),
            ]
        );
        assert_eq!(
            clearance.cookies,
            vec![("cf_clearance".to_owned(), "fake-clearance".to_owned())]
        );

        let multiple = r#"{"cleared":true,"headers":[["User-Agent","X"]],"cookies":[{"name":"cf_clearance","value":"a"},{"name":"other","value":"2"}]}"#;
        let clearance = parse_solver_output(multiple).expect("synthesized cookie");
        assert_eq!(
            clearance.headers,
            vec![
                ("User-Agent".to_owned(), "X".to_owned()),
                ("Cookie".to_owned(), "cf_clearance=a; other=2".to_owned()),
            ]
        );

        let header_cookie = r#"{"cleared":true,"headers":[["User-Agent","X"],["Cookie","cf_clearance=abc"]],"cookies":[{"name":"cf_clearance","value":"abc"}]}"#;
        let clearance = parse_solver_output(header_cookie).expect("header cookie");
        assert_eq!(
            clearance.headers,
            vec![
                ("User-Agent".to_owned(), "X".to_owned()),
                ("Cookie".to_owned(), "cf_clearance=abc".to_owned()),
            ]
        );

        assert!(parse_solver_output("not json").is_none());
        assert!(parse_solver_output(
            r#"{"cleared":false,"headers":[["Cookie","cf_clearance=abc"]]}"#
        )
        .is_none());
        assert!(parse_solver_output(
            r#"{"cleared":true,"headers":[["User-Agent","X"]],"cookies":[{"name":"sid","value":"1"}]}"#
        )
        .is_none());
        assert!(parse_solver_output(
            r#"{"cleared":true,"headers":[["User-Agent"]],"cookies":[{"name":"cf_clearance","value":"x"}]}"#
        )
        .is_none());
        assert!(parse_solver_output(
            r#"{"cleared":true,"headers":[["X-A",7]],"cookies":[{"name":"cf_clearance","value":"x"}]}"#
        )
        .is_none());
        assert!(parse_solver_output(
            r#"{"cleared":true,"headers":[],"cookies":[{"name":"cf_clearance","value":"x"}]}"#
        )
        .is_none());
    }

    #[test]
    fn config_resolve_prefers_env_over_file_over_defaults() {
        let default = CloudflareConfig::resolve(|_| None, None);
        assert_eq!(default, CloudflareConfig::default());
        assert!(default.enabled);
        assert_eq!(default.binary, "cf-solve");
        assert_eq!(default.timeout, Duration::from_secs(30));

        let dir = TempDir::new();
        assert_eq!(
            CloudflareConfig::resolve(|_| None, Some(dir.path())),
            CloudflareConfig::default()
        );
        std::fs::create_dir_all(dir.path().join("cfg")).unwrap();
        let config_path = dir.path().join("cfg").join("captcha.json");

        std::fs::write(
            &config_path,
            r#"{"schema_version":1,"values":{"CloudflareSolverEnabled":false,"CloudflareSolverPath":" /opt/cf ","CloudflareSolverTimeoutSeconds":45}}"#,
        )
        .unwrap();
        let envelope = CloudflareConfig::resolve(|_| None, Some(dir.path()));
        assert!(!envelope.enabled);
        assert_eq!(envelope.binary, "/opt/cf");
        assert_eq!(envelope.timeout, Duration::from_secs(45));

        std::fs::write(
            &config_path,
            r#"{"CloudflareSolverEnabled":false,"CloudflareSolverPath":"/flat/cf","CloudflareSolverTimeoutSeconds":12}"#,
        )
        .unwrap();
        let flat = CloudflareConfig::resolve(|_| None, Some(dir.path()));
        assert!(!flat.enabled);
        assert_eq!(flat.binary, "/flat/cf");
        assert_eq!(flat.timeout, Duration::from_secs(12));

        let env = |key: &str| match key {
            ENV_ENABLED => Some("YES".to_owned()),
            ENV_PATH => Some("  /env/cf-solve  ".to_owned()),
            ENV_TIMEOUT_SECS => Some("60".to_owned()),
            _ => None,
        };
        let overridden = CloudflareConfig::resolve(env, Some(dir.path()));
        assert!(overridden.enabled);
        assert_eq!(overridden.binary, "/env/cf-solve");
        assert_eq!(overridden.timeout, Duration::from_secs(60));

        let bad_env = |key: &str| match key {
            ENV_ENABLED => Some("maybe".to_owned()),
            ENV_PATH => Some("   ".to_owned()),
            ENV_TIMEOUT_SECS => Some("0".to_owned()),
            _ => None,
        };
        let kept = CloudflareConfig::resolve(bad_env, Some(dir.path()));
        assert!(!kept.enabled);
        assert_eq!(kept.binary, "/flat/cf");
        assert_eq!(kept.timeout, Duration::from_secs(12));

        std::fs::write(&config_path, "not json").unwrap();
        assert_eq!(
            CloudflareConfig::resolve(|_| None, Some(dir.path())),
            CloudflareConfig::default()
        );
    }
}
