//! Local RemoteAPI server: auth, params, routing, response envelopes.

pub mod auth;
pub mod interfaces;
pub mod params;
pub mod response;
pub mod server;

pub use auth::{
    authenticate, evaluate_origin, host_allowed, is_loopback_authority, is_loopback_origin,
    AuthIdentity, CorsDecision, RateLimiter, SessionStore,
};
pub use interfaces::{dispatch, KNOWN_NAMESPACES};
pub use params::{parse_urlencoded, Params};
pub use server::RemoteApi;
