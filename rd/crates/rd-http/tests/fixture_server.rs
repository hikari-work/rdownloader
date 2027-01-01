//! Acceptance tests for rd-http. All offline: scripted FixtureTransport plus one ephemeral
//! loopback TCP server exercising ReqwestTransport. No public network.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use rd_core::FixedClock;
use rd_http::auth::Auth;
use rd_http::block::CloudflareDetector;
use rd_http::client::{HttpClient, HttpEngine};
use rd_http::error::{AuthError, HttpError, TimeoutPhase};
use rd_http::fixture::{FixtureResponse, FixtureTransport};
use rd_http::profile::BrowserProfile;
use rd_http::request::{Method, RequestSpec};
use rd_http::response::ResponseBody;
use url::Url;

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

fn fixture_engine() -> (Arc<FixtureTransport>, HttpEngine) {
    let transport = Arc::new(FixtureTransport::new());
    let engine = HttpEngine::new(transport.clone());
    (transport, engine)
}

fn profile_with_clock(clock: Arc<FixedClock>) -> BrowserProfile {
    let mut p = BrowserProfile::new();
    p.clock = clock;
    p
}

// --- cookies ---------------------------------------------------------------

#[tokio::test]
async fn cookie_set_sent_and_expired_after_max_age() {
    let clock = FixedClock::shared(1_700_000_000_000);
    let mut profile = profile_with_clock(clock.clone());
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/login",
        FixtureResponse::ok()
            .set_cookie("sid=abc; Path=/; Max-Age=60")
            .text("welcome"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/next",
        FixtureResponse::ok().text("one"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/next",
        FixtureResponse::ok().text("two"),
    );

    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/login")),
        )
        .await
        .unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "welcome");
    assert_eq!(profile.cookies.len(), 1);

    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/next")),
        )
        .await
        .unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "one");
    let recorded = transport.recorded();
    assert_eq!(recorded[1].header("cookie"), Some("sid=abc"));

    // Advance past Max-Age: cookie is dropped and no longer sent.
    clock.advance(Duration::from_secs(61));
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/next")),
        )
        .await
        .unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "two");
    let recorded = transport.recorded();
    assert!(recorded[2].header("cookie").is_none());
    assert!(profile.cookies.is_empty());
}

#[tokio::test]
async fn set_cookie_deletion_removes_existing_cookie() {
    let clock = FixedClock::shared(1_000);
    let mut profile = profile_with_clock(clock);
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/set",
        FixtureResponse::ok().set_cookie("sid=abc; Path=/"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/clear",
        FixtureResponse::ok().set_cookie("sid=abc; Path=/; Max-Age=0"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/check",
        FixtureResponse::ok().text("ok"),
    );

    engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/set")),
        )
        .await
        .unwrap();
    assert_eq!(profile.cookies.len(), 1);
    engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/clear")),
        )
        .await
        .unwrap();
    assert!(profile.cookies.is_empty());
    engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/check")),
        )
        .await
        .unwrap();
    assert!(transport.recorded()[2].header("cookie").is_none());
}

// --- redirects -------------------------------------------------------------

#[tokio::test]
async fn redirect_self_loop_is_detected() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.always(
        Method::Get,
        "http://example.test/loop",
        FixtureResponse::new(302).location("/loop"),
    );
    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/loop")),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::TooManyRedirects));
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn redirect_hop_cap_is_twenty() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    // /r0 -> /r1 -> ... -> /r21; hop 21 must fail before requesting /r21.
    for i in 0..=20 {
        transport.expect(
            Method::Get,
            format!("http://example.test/r{i}"),
            FixtureResponse::new(302).location(format!("/r{}", i + 1)),
        );
    }
    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/r0")),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::TooManyRedirects));
    assert_eq!(transport.request_count(), 21);

    // A 20-hop chain lands on the final response.
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    for i in 0..20 {
        transport.expect(
            Method::Get,
            format!("http://example.test/h{i}"),
            FixtureResponse::new(302).location(format!("/h{}", i + 1)),
        );
    }
    transport.expect(
        Method::Get,
        "http://example.test/h20",
        FixtureResponse::ok().text("done"),
    );
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/h0")),
        )
        .await
        .unwrap();
    assert_eq!(resp.url, url("http://example.test/h20"));
    assert_eq!(resp.body.text().await.unwrap(), "done");
}

#[tokio::test]
async fn redirect_302_rewrites_post_to_get_and_drops_body() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Post,
        "http://example.test/form",
        FixtureResponse::new(302).location("/done"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/done",
        FixtureResponse::ok().text("ok"),
    );

    let req = RequestSpec::post(url("http://example.test/form"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("a=1");
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "ok");
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].method, Method::Post);
    assert_eq!(recorded[0].body.as_deref(), Some(&b"a=1"[..]));
    assert_eq!(recorded[1].method, Method::Get);
    assert!(recorded[1].body.is_none());
    assert!(recorded[1].header("content-type").is_none());
    assert!(recorded[1].header("content-length").is_none());
}

#[tokio::test]
async fn redirect_307_preserves_method_and_body() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Post,
        "http://example.test/submit",
        FixtureResponse::new(307).location("/target"),
    );
    transport.expect(
        Method::Post,
        "http://example.test/target",
        FixtureResponse::ok().text("ok"),
    );

    let req = RequestSpec::post(url("http://example.test/submit")).body("x=1");
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "ok");
    let recorded = transport.recorded();
    assert_eq!(recorded[1].method, Method::Post);
    assert_eq!(recorded[1].body.as_deref(), Some(&b"x=1"[..]));
}

#[tokio::test]
async fn cross_origin_redirect_strips_auth_and_cookie() {
    let clock = FixedClock::shared(10);
    let mut profile = profile_with_clock(clock);
    profile.add_auth(Auth::basic_for("example.test", "user", "pass"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/start",
        FixtureResponse::new(302)
            .location("http://other.test/dest")
            .set_cookie("sid=abc; Path=/"),
    );
    transport.expect(
        Method::Get,
        "http://other.test/dest",
        FixtureResponse::ok().text("ok"),
    );

    let req = RequestSpec::get(url("http://example.test/start"))
        .header("Authorization", "Bearer explicit")
        .header("Cookie", "explicit=1");
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "ok");
    let recorded = transport.recorded();
    assert_eq!(recorded[0].header("authorization"), Some("Bearer explicit"));
    assert_eq!(recorded[0].header("cookie"), Some("explicit=1"));
    // Target host gets neither credential nor example.test cookie.
    assert!(recorded[1].header("authorization").is_none());
    assert!(recorded[1].header("cookie").is_none());
}

#[tokio::test]
async fn same_origin_redirect_keeps_explicit_auth() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/a",
        FixtureResponse::new(302).location("/b"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/b",
        FixtureResponse::ok().text("ok"),
    );
    let req = RequestSpec::get(url("http://example.test/a")).header("Authorization", "Bearer keep");
    engine.request(&mut profile, req).await.unwrap();
    let recorded = transport.recorded();
    assert_eq!(recorded[1].header("authorization"), Some("Bearer keep"));
}

#[tokio::test]
async fn redirect_disabled_returns_302_to_caller() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/x",
        FixtureResponse::new(302).location("/y").text("moved"),
    );
    let req = RequestSpec::get(url("http://example.test/x")).follow_redirects(false);
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(resp.body.text().await.unwrap(), "moved");
    assert_eq!(transport.request_count(), 1);
}

// --- auth ------------------------------------------------------------------

#[tokio::test]
async fn basic_auth_challenge_retries_once_with_credentials() {
    let mut profile = BrowserProfile::new();
    profile.add_auth(Auth::basic_for("example.test", "user", "pass"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/private",
        FixtureResponse::new(401).header("WWW-Authenticate", "Basic realm=\"Restricted\""),
    );
    transport.expect(
        Method::Get,
        "http://example.test/private",
        FixtureResponse::ok().text("secret"),
    );

    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/private")),
        )
        .await
        .unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "secret");
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 2);
    // Basic is sent preemptively and re-sent once after the 401 challenge.
    assert_eq!(
        recorded[0].header("authorization"),
        Some("Basic dXNlcjpwYXNz")
    );
    assert_eq!(
        recorded[1].header("authorization"),
        Some("Basic dXNlcjpwYXNz")
    );
}

#[tokio::test]
async fn basic_auth_missing_credentials_and_wrong_credentials_fail() {
    // No credentials configured.
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/private",
        FixtureResponse::new(401).header("WWW-Authenticate", "Basic realm=\"x\""),
    );
    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/private")),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HttpError::Auth(AuthError::MissingCredentials { .. })
    ));
    assert_eq!(transport.request_count(), 1);

    // Wrong credentials: retry once, then fail with Unauthorized.
    let mut profile = BrowserProfile::new();
    profile.add_auth(Auth::basic_for("example.test", "user", "wrong"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/private",
        FixtureResponse::new(401).header("WWW-Authenticate", "Basic realm=\"x\""),
    );
    transport.expect(
        Method::Get,
        "http://example.test/private",
        FixtureResponse::new(401).header("WWW-Authenticate", "Basic realm=\"x\""),
    );
    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/private")),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HttpError::Auth(AuthError::Unauthorized { status: 401, .. })
    ));
    assert_eq!(transport.request_count(), 2);
}

#[tokio::test]
async fn bearer_auth_preemptive_and_challenge_retry() {
    let mut profile = BrowserProfile::new();
    profile.add_auth(Auth::bearer_for("example.test", "tok-1"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/a",
        FixtureResponse::ok().text("ok"),
    );
    engine
        .request(&mut profile, RequestSpec::get(url("http://example.test/a")))
        .await
        .unwrap();
    assert_eq!(
        transport.recorded()[0].header("authorization"),
        Some("Bearer tok-1")
    );

    // Bearer only configured for another host: challenge fails.
    let mut other = BrowserProfile::new();
    other.add_auth(Auth::bearer_for("else.test", "tok-1"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/b",
        FixtureResponse::new(401).header("WWW-Authenticate", "Bearer realm=\"api\""),
    );
    let err = engine
        .request(&mut other, RequestSpec::get(url("http://example.test/b")))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HttpError::Auth(AuthError::MissingCredentials { .. })
    ));
}

#[tokio::test]
async fn url_userinfo_becomes_basic_auth_and_is_stripped_from_target() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/secret",
        FixtureResponse::ok().text("ok"),
    );
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://alice:pw@example.test/secret")),
        )
        .await
        .unwrap();
    assert_eq!(resp.body.text().await.unwrap(), "ok");
    let recorded = transport.recorded();
    assert_eq!(recorded[0].url.as_str(), "http://example.test/secret");
    assert_eq!(
        recorded[0].header("authorization"),
        Some("Basic YWxpY2U6cHc=")
    );
}

// --- encoding, ranges, bodies ---------------------------------------------

#[tokio::test]
async fn gzip_and_brotli_responses_are_decoded() {
    let payload = "compressed payload compressed payload compressed payload";
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/gzip",
        FixtureResponse::ok().gzip_text(payload),
    );
    transport.expect(
        Method::Get,
        "http://example.test/br",
        FixtureResponse::ok().brotli_body(payload.as_bytes()),
    );
    transport.expect(
        Method::Get,
        "http://example.test/deflate",
        FixtureResponse::ok().deflate_body(payload.as_bytes()),
    );

    for path in ["gzip", "br", "deflate"] {
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(url(&format!("http://example.test/{path}"))),
            )
            .await
            .unwrap();
        assert!(
            resp.header("content-encoding").is_none(),
            "{path} should be decoded"
        );
        assert_eq!(resp.body.text().await.unwrap(), payload, "path {path}");
    }
    let recorded = transport.recorded();
    assert_eq!(recorded.len(), 3);
    for req in &recorded {
        let ae = req.header("accept-encoding").unwrap_or_default();
        assert!(
            ae.contains("gzip") && ae.contains("br") && ae.contains("deflate"),
            "ae={ae}"
        );
    }
}

#[tokio::test]
async fn decompress_disabled_leaves_raw_body() {
    let payload = "raw compressed payload raw compressed payload";
    let mut profile = BrowserProfile::new();
    profile.decompress = false;
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/gzip",
        FixtureResponse::ok().gzip_text(payload),
    );
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/gzip")),
        )
        .await
        .unwrap();
    assert_eq!(resp.header("content-encoding"), Some("gzip"));
    let raw = resp.body.bytes().await.unwrap();
    assert_ne!(&raw[..], payload.as_bytes());
    assert!(transport.recorded()[0].header("accept-encoding").is_none());
}

#[tokio::test]
async fn range_request_sends_header_and_parses_partial_response() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/file.bin",
        FixtureResponse::new(206)
            .header("Content-Range", "bytes 100-199/1000")
            .header("Accept-Ranges", "bytes")
            .header("Content-Length", "100")
            .body(vec![b'x'; 100]),
    );

    let req = RequestSpec::get(url("http://example.test/file.bin")).range(100, Some(199));
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(resp.status, 206);
    assert_eq!(
        transport.recorded()[0].range_header(),
        Some("bytes=100-199")
    );
    let cr = resp.content_range().unwrap();
    assert_eq!((cr.start, cr.end, cr.total), (100, 199, Some(1000)));
    assert!(resp.accepts_ranges());
    assert_eq!(resp.body.bytes().await.unwrap().len(), 100);

    // Open-ended range uses `bytes=N-`.
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/file.bin",
        FixtureResponse::new(206)
            .header("Content-Range", "bytes 50-59/60")
            .body(vec![0u8; 10]),
    );
    let req = RequestSpec::get(url("http://example.test/file.bin")).range(50, None);
    let resp = engine.request(&mut profile, req).await.unwrap();
    assert_eq!(transport.recorded()[0].range_header(), Some("bytes=50-"));
    assert_eq!(resp.content_range().unwrap().total, Some(60));
}

#[tokio::test]
async fn streamed_body_chunks_pass_through() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/stream",
        FixtureResponse::ok()
            .header("Content-Type", "application/octet-stream")
            .chunks(vec![b"abc".to_vec(), b"def".to_vec(), b"ghi".to_vec()]),
    );
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/stream")),
        )
        .await
        .unwrap();
    let chunks: Vec<Bytes> = resp.body.stream().map(|c| c.unwrap()).collect().await;
    assert_eq!(chunks.len(), 3);
    assert_eq!(&chunks.concat()[..], b"abcdefghi");
}

#[tokio::test]
async fn truncated_body_reports_incomplete_body() {
    let mut profile = BrowserProfile::new();
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/truncated",
        FixtureResponse::ok()
            .header("Content-Length", "10")
            .text("abc"),
    );
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/truncated")),
        )
        .await
        .unwrap();
    let err = resp.body.bytes().await.unwrap_err();
    assert!(
        matches!(
            err,
            HttpError::IncompleteBody {
                expected: 10,
                got: 3
            }
        ),
        "{err:?}"
    );
}

// --- block detection and status handling ----------------------------------

#[tokio::test]
async fn cloudflare_challenge_is_blocked_and_allowed_statuses_pass() {
    let mut profile = BrowserProfile::new();
    profile.add_block_detector(Arc::new(CloudflareDetector::new()));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/blocked",
        FixtureResponse::new(403)
            .header("server", "cloudflare")
            .header("cf-ray", "abc123")
            .header("cf-mitigated", "challenge")
            .text("<title>Just a moment...</title>"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/benign",
        FixtureResponse::new(403).text("<h1>Forbidden</h1>"),
    );
    transport.expect(
        Method::Get,
        "http://example.test/allowed",
        FixtureResponse::new(403).text("plugin signal"),
    );

    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/blocked")),
        )
        .await
        .unwrap_err();
    match err {
        HttpError::Blocked {
            level,
            detector,
            status,
            ..
        } => {
            assert_eq!(level.to_string(), "ip");
            assert_eq!(detector, "cloudflare");
            assert_eq!(status, 403);
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    // Benign 403 passes block detection and becomes an HttpStatus error by default.
    let err = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/benign")),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HttpError::HttpStatus { status: 403, .. }));

    // With 403 allowed, plugins can inspect the response.
    profile.allow_status(403);
    let resp = engine
        .request(
            &mut profile,
            RequestSpec::get(url("http://example.test/allowed")),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 403);
    assert_eq!(resp.body.text().await.unwrap(), "plugin signal");
}

struct SlowTransport;

#[async_trait::async_trait]
impl rd_http::HttpTransport for SlowTransport {
    async fn send(
        &self,
        _profile: &mut BrowserProfile,
        _req: RequestSpec,
    ) -> Result<rd_http::Response, HttpError> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(rd_http::Response::new(
            200,
            url("http://example.test/slow"),
            Vec::new(),
        ))
    }
}

#[tokio::test]
async fn request_timeout_maps_to_timeout_error() {
    let mut profile = BrowserProfile::new();
    let engine = HttpEngine::new(Arc::new(SlowTransport));
    let req = RequestSpec::get(url("http://example.test/slow")).timeout(Duration::from_millis(10));
    let err = engine.request(&mut profile, req).await.unwrap_err();
    assert!(
        matches!(
            err,
            HttpError::Timeout {
                phase: TimeoutPhase::Request
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn error_flags_match_taxonomy() {
    let offline = HttpError::Network(rd_http::NetworkKind::NoRoute);
    assert!(offline.is_offline());
    assert!(offline.is_retryable());
    assert!(!offline.is_blocked());
    let status_429 = HttpError::HttpStatus {
        status: 429,
        url: url("http://x.test/"),
    };
    assert!(status_429.is_retryable());
    let status_404 = HttpError::HttpStatus {
        status: 404,
        url: url("http://x.test/"),
    };
    assert!(!status_404.is_retryable());
    let auth = HttpError::Auth(AuthError::Unauthorized {
        status: 401,
        scheme: None,
    });
    assert!(!auth.is_retryable());
    assert!(!HttpError::Cancelled.is_retryable());
    assert!(!HttpError::TooManyRedirects.is_proxy_failure());
    assert!(HttpError::Proxy(rd_http::ProxyKind::Http).is_proxy_failure());
}

// --- redacted debug capture ------------------------------------------------

#[tokio::test]
async fn debug_capture_redacts_secrets() {
    let mut profile = BrowserProfile::new();
    profile.debug = true;
    profile.add_auth(Auth::bearer("supersecret-token"));
    let (transport, engine) = fixture_engine();
    transport.expect(
        Method::Get,
        "http://example.test/page?token=querysecret",
        FixtureResponse::ok()
            .set_cookie("sid=cookiesecret")
            .text("ok"),
    );
    let req = RequestSpec::get(url("http://example.test/page?token=querysecret"));
    engine.request(&mut profile, req.clone()).await.unwrap();
    assert_eq!(transport.request_count(), 1);
    assert_eq!(
        transport.recorded()[0].header("authorization"),
        Some("Bearer supersecret-token")
    );
    let capture = rd_http::DebugCapture::exchange(
        &req.header("Authorization", "Bearer supersecret-token"),
        200,
        &[("Set-Cookie".into(), "sid=cookiesecret".into())],
    );
    let rendered = capture.to_string();
    assert!(!rendered.contains("supersecret-token"));
    assert!(!rendered.contains("querysecret"));
    assert!(!rendered.contains("cookiesecret"));
}

// --- fake stream body helper for ResponseBody coverage --------------------

#[tokio::test]
async fn response_body_empty_and_text_round_trip() {
    assert!(ResponseBody::empty().is_empty());
    assert_eq!(
        ResponseBody::from_bytes("text").text().await.unwrap(),
        "text"
    );
}

// --- ReqwestTransport against an ephemeral loopback TCP server ------------

mod tcp_server {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use rd_http::client::{HttpClient, HttpEngine};
    use rd_http::profile::BrowserProfile;
    use rd_http::request::RequestSpec;
    use rd_http::transport::ReqwestTransport;
    use url::Url;

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    async fn serve(mut stream: tokio::net::TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let Ok(n) = stream.read(&mut tmp).await else {
                return;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let mut lines = text.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let header = |name: &str| -> Option<String> {
            headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };

        let body_payload: Vec<u8> = b"0123456789".to_vec();
        let (status, extra_headers, body): (u16, Vec<(String, String)>, Vec<u8>) =
            match path.as_str() {
                "/file" => {
                    if let Some(range) = header("range") {
                        if range == "bytes=0-3" && method == "GET" {
                            (
                                206,
                                vec![
                                    ("Content-Range".into(), "bytes 0-3/10".into()),
                                    ("Accept-Ranges".into(), "bytes".into()),
                                ],
                                b"0123".to_vec(),
                            )
                        } else {
                            (
                                416,
                                vec![("Content-Range".into(), "bytes */10".into())],
                                Vec::new(),
                            )
                        }
                    } else {
                        (
                            200,
                            vec![("Accept-Ranges".into(), "bytes".into())],
                            body_payload.clone(),
                        )
                    }
                }
                "/gzip" => (
                    200,
                    vec![("Content-Encoding".into(), "gzip".into())],
                    gzip(b"compressed over tcp"),
                ),
                "/cookie" => (
                    200,
                    vec![("Set-Cookie".into(), "sid=xyz; Path=/".into())],
                    b"ok".to_vec(),
                ),
                "/cookie2" => {
                    let has = header("cookie").is_some_and(|c| c.contains("sid=xyz"));
                    (
                        200,
                        Vec::new(),
                        if has {
                            b"has-cookie".to_vec()
                        } else {
                            b"no-cookie".to_vec()
                        },
                    )
                }
                "/redirect" => (302, vec![("Location".into(), "/file".into())], Vec::new()),
                _ => (404, Vec::new(), b"not found".to_vec()),
            };

        let reason = match status {
            200 => "OK",
            206 => "Partial Content",
            302 => "Found",
            404 => "Not Found",
            _ => "Status",
        };
        let mut response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in &extra_headers {
            response.push_str(&format!("{k}: {v}\r\n"));
        }
        response.push_str("\r\n");
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.flush().await;
    }

    #[tokio::test]
    async fn reqwest_transport_round_trips_against_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream));
            }
        });

        let engine = HttpEngine::new(Arc::new(ReqwestTransport::new()));
        let mut profile = BrowserProfile::new();
        let base = format!("http://{addr}");
        let url = |p: &str| Url::parse(&format!("{base}{p}")).unwrap();

        // Cookie set then replayed.
        let resp = engine
            .request(&mut profile, RequestSpec::get(url("/cookie")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body.text().await.unwrap(), "ok");
        let resp = engine
            .request(&mut profile, RequestSpec::get(url("/cookie2")))
            .await
            .unwrap();
        assert_eq!(resp.body.text().await.unwrap(), "has-cookie");

        // Range request.
        let resp = engine
            .request(
                &mut profile,
                RequestSpec::get(url("/file")).range(0, Some(3)),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 206);
        let cr = resp.content_range().unwrap();
        assert_eq!((cr.start, cr.end, cr.total), (0, 3, Some(10)));
        assert_eq!(
            resp.body.bytes().await.unwrap(),
            bytes::Bytes::from_static(b"0123")
        );

        // Redirect following is manual in the engine, not reqwest.
        let resp = engine
            .request(&mut profile, RequestSpec::get(url("/redirect")))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.url, url("/file"));
        assert_eq!(resp.body.bytes().await.unwrap().len(), 10);

        // Gzip decoded by the engine.
        let resp = engine
            .request(&mut profile, RequestSpec::get(url("/gzip")))
            .await
            .unwrap();
        assert!(resp.header("content-encoding").is_none());
        assert_eq!(resp.body.text().await.unwrap(), "compressed over tcp");

        // Non-allowed 404 is an HttpStatus error.
        let err = engine
            .request(&mut profile, RequestSpec::get(url("/missing")))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            rd_http::HttpError::HttpStatus { status: 404, .. }
        ));

        task.abort();
    }
}
