//! Shared types, no I/O side effects (contract §2). Every other crate depends on this one.

pub mod clock;
pub mod domain;
pub mod error;
pub mod events;
pub mod ids;
pub mod runtime;
pub mod status;
pub mod traits;
pub mod units;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use clock::{Clock, FixedClock, SharedClock, SystemClock};
pub use domain::*;
pub use error::{ErrorPayload, PathError, ServiceError};
pub use events::{topics, CoreEvent, EventBus, EventBusError, Subscription};
pub use ids::*;
pub use runtime::Runtime;
pub use status::*;
pub use traits::*;

/// Crate versions exposed by `system.getSystemInfos`/About.
pub const PRODUCT_NAME: &str = "RDownloader";
pub const PRODUCT_FULL_NAME: &str = "RustDownloader";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn crate_versions() -> serde_json::Value {
    serde_json::json!({
        "product": PRODUCT_NAME,
        "full_name": PRODUCT_FULL_NAME,
        "version": VERSION,
        "core": VERSION,
    })
}
