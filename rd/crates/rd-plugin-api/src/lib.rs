//! Plugin contract for RDownloader: manifests, errors, traits, config schema and registry.
//!
//! Plugins are stateless prototypes; every call receives an explicit [`PluginContext`] or
//! [`CrawlContext`]. Network access goes through `rd_http::HttpClient`, never raw sockets.

pub mod config;
pub mod context;
pub mod error;
pub mod features;
pub mod logger;
pub mod manifest;
pub mod registry;
pub mod testkit;
pub mod traits;

pub use config::{
    ConfigError, ConfigProperty, ConfigSchema, ConfigType, ConfigUi, MemoryPluginConfigStore,
    PluginConfigSchema, PluginConfigStore,
};
pub use context::{
    AccountHandle, AccountLogin, AccountLoginResult, ContainerInput, CrawlContext, CryptedLink,
    DistributeSink, DownloadContext, DownloadableSpec, FileInfo, HostLimits, LinkCheckCtx,
    PluginContext, PluginEnvironment, RawLink, UserInputRequest,
};
pub use error::{DecrypterRetryReason, PluginError, PluginErrorKind, RetryReason};
pub use features::PluginFeatures;
pub use logger::{PluginLogEntry, PluginLogLevel, PluginLogger};
pub use manifest::{
    host_matches_pattern, EntryKind, ManifestDependency, ManifestEntry, ManifestError, PluginKind,
    PluginManifest, ValidatedManifest, MAX_PATTERN_BYTES, MAX_URL_PATTERNS,
};
pub use rd_security::SecretString;
pub use registry::{
    HostIndex, LoadedPlugin, PluginDescriptor, PluginLoadError, PluginRegistry,
    PluginRegistryBuilder, PluginRuntime, QuarantineReason, RegistryDiagnostic, MAX_REWRITE_DEPTH,
};
pub use traits::{ContainerPlugin, DecrypterPlugin, HostPlugin};
