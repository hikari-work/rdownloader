//! HTTP client for RDownloader: browser profile state, cookies, auth, proxies, redirects,
//! block detection, throttling hooks and offline fixtures
//! (docs/rust-gpui/12-networking-http.md).

pub mod auth;
pub mod block;
pub mod client;
pub mod cloudflare;
pub mod cookie;
pub mod debug;
pub mod decode;
pub mod error;
pub mod fixture;
pub mod profile;
pub mod proxy;
pub mod redirect;
pub mod request;
pub mod response;
pub mod throttle;
pub mod transport;

/// Test helpers: scripted fixture transport and engine.
pub mod testkit {
    pub use crate::client::HttpEngine;
    pub use crate::fixture::{
        fixture_engine, glob_match, FixtureResponse, FixtureTransport, RecordedRequest,
    };
}

pub use auth::{Auth, AuthChallenge, AuthScheme};
pub use block::{BlockDetector, BlockLevel, CloudflareDetector, ResponseMeta};
pub use client::{HttpClient, HttpEngine};
pub use cloudflare::{is_challenge_response, CloudflareConfig, CloudflareSolver};
pub use cookie::{Cookie, CookieJar, CookieSource, SameSite};
pub use debug::DebugCapture;
pub use error::{AuthError, Cancelled, HttpError, NetworkKind, TimeoutPhase, TlsError};
pub use fixture::{FixtureResponse, FixtureTransport, RecordedRequest};
pub use profile::{BrowserProfile, UserAgentMode};
pub use proxy::{
    DirectProxySelector, ProxyKind, ProxySelector, ProxySpec, SharedProxySelector,
    StaticProxySelector,
};
pub use request::{Method, RequestSpec};
pub use response::{ContentRange, Response, ResponseBody};
pub use throttle::{throttle_stream, RateLimiter, TokenBucket};
pub use transport::{HttpTransport, ReqwestTransport};
