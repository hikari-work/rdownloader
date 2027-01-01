//! Configuration for RDownloader: app paths, typed key registry, advanced
//! settings metadata, deferred atomic JSON persistence, and per-plugin
//! config files.

pub mod advanced;
pub mod error;
pub mod paths;
pub mod plugin;
pub mod registry;
pub mod service;
pub mod store;

pub use error::{ConfigError, ValidationError};
pub use paths::AppPaths;
pub use plugin::{plugin_config_file_name, PluginConfigStore};
pub use registry::{Bounds, ConfigKey, ConfigKeyDef, ConfigValueType, TypeTag};
pub use service::{
    ChangeOutcome, ConfigService, ConfigSnapshot, NamespaceSnapshot, MAX_FLUSH_DELAY,
    MIN_FLUSH_DELAY,
};
pub use store::SCHEMA_VERSION;

/// Typed general-namespace keys (`general.*`).
pub mod general {
    pub use crate::registry::general::*;
}

/// Typed key registry module.
pub mod keys {
    pub use crate::registry::*;
}
