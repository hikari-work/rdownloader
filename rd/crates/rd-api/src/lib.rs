//! Local RemoteAPI (port 3128), MyJD protocol primitives, and CNL2/FlashGot
//! router (port 9666) for RDownloader.
//!
//! Service access goes through [`ApiBackend`]; the host implements it over
//! rd-crawler/rd-engine/rd-accounts/rd-config. Defaults: local API disabled,
//! CNL2 enabled on localhost only, token auth required, no wildcard CORS.

pub mod backend;
pub mod cnl2;
pub mod config;
pub mod error;
pub mod myjd;
pub mod remote;

#[cfg(test)]
mod testing;

pub use backend::{
    AddLinksRequest, ApiBackend, ConfirmRequest, ListKind, MemoryBackend, QueryOptions,
};
pub use cnl2::{Cnl2Server, DenyAll, OriginConfirmer, StaticConfirmer};
pub use config::{ApiConfig, AuthScopes, Cnl2Config, MyJdConfig, RateLimitConfig};
pub use error::{ApiError, DeviceErrorType, MyJdError, ServerError, ServerErrorType};
pub use remote::RemoteApi;
