//! Static configuration key registry: types, defaults, validators, and
//! metadata for the advanced-settings API.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ValidationError;

/// Type tag exposed in advanced settings metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeTag {
    /// Boolean.
    Bool,
    /// 32-bit integer.
    Int,
    /// 64-bit integer.
    Long,
    /// Free-form string.
    String,
    /// Legacy enum constant name.
    Enum,
    /// Hex color string.
    Color,
    /// List of strings.
    StringList,
    /// List of rule objects.
    RuleList,
    /// Arbitrary JSON object.
    Object,
    /// Secret stored outside the JSON file.
    Secret,
}

impl TypeTag {
    /// Lowercase tag used in advanced metadata output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "Bool",
            Self::Int => "Int",
            Self::Long => "Long",
            Self::String => "String",
            Self::Enum => "Enum",
            Self::Color => "Color",
            Self::StringList => "StringList",
            Self::RuleList => "RuleList",
            Self::Object => "Object",
            Self::Secret => "Secret",
        }
    }
}

/// Inclusive numeric bounds for spinner clamping and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bounds {
    /// Minimum allowed value.
    pub min: Option<i64>,
    /// Maximum allowed value.
    pub max: Option<i64>,
}

impl Bounds {
    /// Inclusive range.
    #[must_use]
    pub const fn range(min: i64, max: i64) -> Self {
        Self {
            min: Some(min),
            max: Some(max),
        }
    }

    /// Lower bound only.
    #[must_use]
    pub const fn minimum(min: i64) -> Self {
        Self {
            min: Some(min),
            max: None,
        }
    }
}

/// Marker trait mapping Rust types to registry metadata.
pub trait ConfigValueType: Serialize + DeserializeOwned + 'static {
    /// Type tag reported in advanced settings.
    const TYPE_TAG: TypeTag;

    /// Human-readable type label used in validation errors.
    fn type_label() -> &'static str;
}

impl ConfigValueType for bool {
    const TYPE_TAG: TypeTag = TypeTag::Bool;

    fn type_label() -> &'static str {
        "bool"
    }
}

impl ConfigValueType for i64 {
    const TYPE_TAG: TypeTag = TypeTag::Int;

    fn type_label() -> &'static str {
        "integer"
    }
}

impl ConfigValueType for String {
    const TYPE_TAG: TypeTag = TypeTag::String;

    fn type_label() -> &'static str {
        "string"
    }
}

impl ConfigValueType for rd_core::IfFileExistsAction {
    const TYPE_TAG: TypeTag = TypeTag::Enum;

    fn type_label() -> &'static str {
        "enum value (OVERWRITE_FILE, SKIP_FILE, AUTO_RENAME, ASK_FOR_EACH_FILE)"
    }
}

impl ConfigValueType for Vec<String> {
    const TYPE_TAG: TypeTag = TypeTag::StringList;

    fn type_label() -> &'static str {
        "string list"
    }
}

impl ConfigValueType for Value {
    const TYPE_TAG: TypeTag = TypeTag::Object;

    fn type_label() -> &'static str {
        "object"
    }
}

/// Typed static definition of one configuration key.
pub struct ConfigKey<T> {
    /// Namespace (matches `<home>/cfg/<namespace>.json`).
    pub namespace: &'static str,
    /// Key name inside the namespace.
    pub key: &'static str,
    /// Default value factory.
    pub default: fn() -> T,
    /// Validator applied to every write.
    pub validate: fn(&T) -> Result<(), ValidationError>,
    /// English description (UI may localize).
    pub description: &'static str,
    /// Search keywords for advanced settings.
    pub search_keywords: &'static [&'static str],
    /// True when changing the value needs a restart.
    pub requires_restart: bool,
    /// Visible in advanced settings.
    pub advanced: bool,
    /// Stored outside the JSON file, masked in UI.
    pub secret: bool,
    /// Legacy display keys / `Class:key` aliases.
    pub legacy: &'static [&'static str],
    /// Numeric bounds, when the validator enforces a range.
    pub bounds: Option<Bounds>,
}

impl<T> ConfigKey<T> {
    /// `Namespace.Key` identifier.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{}.{}", self.namespace, self.key)
    }
}

impl<T: ConfigValueType> ConfigKey<T> {
    /// Evaluates the default value.
    #[must_use]
    pub fn default_value(&self) -> T {
        (self.default)()
    }

    /// Serializes the default value as JSON.
    #[must_use]
    pub fn default_json(&self) -> Value {
        serde_json::to_value((self.default)()).expect("config default serializes")
    }

    /// Deserializes and validates a raw JSON value.
    pub fn decode_and_validate(&self, value: &Value) -> Result<T, ValidationError> {
        let typed: T = serde_json::from_value(value.clone())
            .map_err(|e| ValidationError::new(format!("expected {}: {e}", T::type_label())))?;
        (self.validate)(&typed)?;
        Ok(typed)
    }

    /// Validates a raw JSON value and returns it unchanged.
    pub fn validate_raw(&self, value: &Value) -> Result<Value, ValidationError> {
        self.decode_and_validate(value)?;
        Ok(value.clone())
    }
}

/// Type-erased view of a registry entry used by the store and advanced API.
pub trait ConfigKeyDef: Sync {
    /// Namespace.
    fn namespace(&self) -> &'static str;
    /// Key name.
    fn key(&self) -> &'static str;
    /// Type tag.
    fn type_tag(&self) -> TypeTag;
    /// Default value as JSON.
    fn default_json(&self) -> Value;
    /// Validates a raw JSON value.
    fn validate_json(&self, value: &Value) -> Result<Value, ValidationError>;
    /// Description.
    fn description(&self) -> &'static str;
    /// Search keywords.
    fn search_keywords(&self) -> &'static [&'static str];
    /// Requires restart.
    fn requires_restart(&self) -> bool;
    /// Visible in advanced settings.
    fn advanced(&self) -> bool;
    /// Secret flag.
    fn secret(&self) -> bool;
    /// Legacy aliases.
    fn legacy(&self) -> &'static [&'static str];
    /// Numeric bounds.
    fn bounds(&self) -> Option<Bounds>;
    /// `Namespace.Key` id.
    fn id(&self) -> String {
        format!("{}.{}", self.namespace(), self.key())
    }
    /// Legacy-style display key (`SimpleInterfaceName.Key`).
    fn display_key(&self) -> String {
        let simple = interface_simple_name(self.namespace()).unwrap_or(self.namespace());
        format!("{simple}.{}", self.key())
    }
}

impl<T: ConfigValueType> ConfigKeyDef for ConfigKey<T> {
    fn namespace(&self) -> &'static str {
        self.namespace
    }

    fn key(&self) -> &'static str {
        self.key
    }

    fn type_tag(&self) -> TypeTag {
        T::TYPE_TAG
    }

    fn default_json(&self) -> Value {
        ConfigKey::default_json(self)
    }

    fn validate_json(&self, value: &Value) -> Result<Value, ValidationError> {
        self.validate_raw(value)
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn search_keywords(&self) -> &'static [&'static str] {
        self.search_keywords
    }

    fn requires_restart(&self) -> bool {
        self.requires_restart
    }

    fn advanced(&self) -> bool {
        self.advanced
    }

    fn secret(&self) -> bool {
        self.secret
    }

    fn legacy(&self) -> &'static [&'static str] {
        self.legacy
    }

    fn bounds(&self) -> Option<Bounds> {
        self.bounds
    }
}

fn range(v: i64, min: i64, max: i64) -> Result<(), ValidationError> {
    if v < min || v > max {
        Err(ValidationError::bounds(min, max))
    } else {
        Ok(())
    }
}

fn at_least(v: i64, min: i64) -> Result<(), ValidationError> {
    if v < min {
        Err(ValidationError::minimum(min))
    } else {
        Ok(())
    }
}

macro_rules! int_key {
    ($name:ident, $validate:ident, $ns:expr, $key:expr, $default:expr, $min:expr, $max:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        fn $validate(v: &i64) -> Result<(), ValidationError> {
            range(*v, $min, $max)
        }

        pub static $name: ConfigKey<i64> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: $validate,
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: Some(Bounds::range($min, $max)),
        };
    };
}

macro_rules! int_min_key {
    ($name:ident, $validate:ident, $ns:expr, $key:expr, $default:expr, $min:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        fn $validate(v: &i64) -> Result<(), ValidationError> {
            at_least(*v, $min)
        }

        pub static $name: ConfigKey<i64> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: $validate,
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: Some(Bounds::minimum($min)),
        };
    };
}

macro_rules! simple_key {
    ($name:ident, $ty:ty, $ns:expr, $key:expr, $default:expr, $desc:expr, $kw:expr, $restart:expr, $legacy:expr) => {
        pub static $name: ConfigKey<$ty> = ConfigKey {
            namespace: $ns,
            key: $key,
            default: || $default,
            validate: |_| Ok(()),
            description: $desc,
            search_keywords: $kw,
            requires_restart: $restart,
            advanced: true,
            secret: false,
            legacy: $legacy,
            bounds: None,
        };
    };
}

/// `general` namespace (`GeneralSettings`).
pub mod general {
    use super::*;

    int_key!(
        MAX_SIMULTANE_DOWNLOADS,
        validate_max_simultane_downloads,
        "general",
        "MaxSimultaneDownloads",
        3,
        1,
        20,
        "number of simultaneous downloads",
        &["downloads", "parallel", "concurrent", "slots"],
        false,
        &[
            "GeneralSettings.MaxSimultaneDownloads",
            "org.jdownloader.settings.GeneralSettings.MaxSimultaneDownloads",
        ]
    );

    int_key!(
        MAX_FORCED_DOWNLOADS,
        validate_max_forced_downloads,
        "general",
        "MaxForcedDownloads",
        5,
        1,
        40,
        "number of forced download slots",
        &["forced", "slots", "downloads"],
        false,
        &["GeneralSettings.MaxForcedDownloads"]
    );

    int_key!(
        MAX_SIMULTANE_DOWNLOADS_PER_HOST,
        validate_max_simultane_downloads_per_host,
        "general",
        "MaxSimultaneDownloadsPerHost",
        1,
        1,
        40,
        "simultaneous downloads per host",
        &["host", "parallel", "downloads"],
        false,
        &["GeneralSettings.MaxSimultaneDownloadsPerHost"]
    );

    int_key!(
        MAX_CHUNKS_PER_FILE,
        validate_max_chunks_per_file,
        "general",
        "MaxChunksPerFile",
        1,
        1,
        20,
        "maximum chunks per file",
        &["chunks", "segments", "file"],
        false,
        &["GeneralSettings.MaxChunksPerFile"]
    );

    int_key!(
        MAX_PLUGIN_RETRIES,
        validate_max_plugin_retries,
        "general",
        "MaxPluginRetries",
        3,
        0,
        20,
        "retries before a link fails permanently",
        &["retries", "plugin", "attempts"],
        true,
        &["GeneralSettings.MaxPluginRetries"]
    );

    int_min_key!(
        FORCED_FREE_SPACE_ON_DISK,
        validate_forced_free_space_on_disk,
        "general",
        "ForcedFreeSpaceOnDisk",
        128,
        0,
        "forced free space on disk in MiB",
        &["disk", "space", "reserve", "free space"],
        false,
        &["GeneralSettings.ForcedFreeSpaceOnDisk"]
    );

    int_min_key!(
        DOWNLOAD_SPEED_LIMIT,
        validate_download_speed_limit,
        "general",
        "DownloadSpeedLimit",
        51200,
        1,
        "global download speed limit in bytes per second",
        &["speed", "limit", "bandwidth", "throttle"],
        false,
        &["GeneralSettings.DownloadSpeedLimit"]
    );

    simple_key!(
        DOWNLOAD_SPEED_LIMIT_ENABLED,
        bool,
        "general",
        "DownloadSpeedLimitEnabled",
        false,
        "enable the global download speed limiter",
        &["speed", "limit", "bandwidth", "throttle", "enabled"],
        false,
        &["GeneralSettings.DownloadSpeedLimitEnabled"]
    );

    int_min_key!(
        PAUSE_SPEED,
        validate_pause_speed,
        "general",
        "PauseSpeed",
        10240,
        0,
        "speed below which the speed limiter pauses in bytes per second",
        &["speed", "pause", "slow"],
        false,
        &["GeneralSettings.PauseSpeed"]
    );

    int_key!(
        LINK_CHECK_THREADS,
        validate_link_check_threads,
        "general",
        "LinkCheckThreads",
        4,
        1,
        64,
        "number of link checker worker threads",
        &["linkcheck", "threads", "workers"],
        true,
        &["LinkCheckerConfig.MaxThreads"]
    );

    int_key!(
        CRAWLER_THREADS,
        validate_crawler_threads,
        "general",
        "CrawlerThreads",
        12,
        1,
        64,
        "number of crawler worker threads",
        &["crawler", "threads", "workers"],
        true,
        &["LinkCrawlerConfig.MaxCrawlerThreads"]
    );

    simple_key!(
        IF_FILE_EXISTS_ACTION,
        rd_core::IfFileExistsAction,
        "general",
        "IfFileExistsAction",
        rd_core::IfFileExistsAction::AskForEachFile,
        "collision handling for existing files",
        &["exists", "overwrite", "rename", "skip", "file"],
        false,
        &[
            "GeneralSettings.IfFileExistsAction",
            "org.jdownloader.settings.GeneralSettings.IfFileExistsAction",
        ]
    );

    simple_key!(
        DEFAULT_DOWNLOAD_FOLDER,
        String,
        "general",
        "DefaultDownloadFolder",
        String::new(),
        "default download folder; empty uses the system downloads directory",
        &["download", "folder", "directory", "path"],
        false,
        &["GeneralSettings.DefaultDownloadFolder"]
    );
}

/// Minimal `laf` namespace entries (color/theme settings).
pub mod laf {
    use super::*;

    simple_key!(
        COLOR_ACCENT,
        String,
        "laf",
        "ColorAccent",
        "#4f8cff".to_owned(),
        "accent colour used by the interface",
        &["color", "colour", "accent", "theme"],
        false,
        &["LAFSettings.ColorAccent"]
    );
}

/// Minimal `gui` namespace entries.
pub mod gui {
    use super::*;

    simple_key!(
        CLIPBOARD_MONITORED,
        bool,
        "gui",
        "ClipboardMonitored",
        true,
        "monitor the clipboard for links",
        &["clipboard", "links", "monitor"],
        false,
        &["GraphicalUserInterfaceSettings.ClipboardMonitored"]
    );
}

/// Minimal `captcha` namespace entries.
pub mod captcha {
    use super::*;

    simple_key!(
        CAPTCHA_MODE,
        String,
        "captcha",
        "CaptchaMode",
        "NORMAL".to_owned(),
        "captcha solver mode",
        &["captcha", "solver", "mode"],
        false,
        &["CaptchaSettings.CaptchaMode"]
    );
}

/// Minimal `linkcrawler` namespace entries.
pub mod linkcrawler {
    use super::*;

    int_key!(
        MAX_CRAWLER_THREADS,
        validate_max_crawler_threads,
        "linkcrawler",
        "MaxCrawlerThreads",
        12,
        1,
        64,
        "number of crawler worker threads (restart)",
        &["crawler", "threads", "workers"],
        true,
        &["LinkCrawlerConfig.MaxCrawlerThreads"]
    );
}

/// Minimal `linkchecker` namespace entries.
pub mod linkchecker {
    use super::*;

    int_key!(
        MAX_THREADS,
        validate_max_threads,
        "linkchecker",
        "MaxThreads",
        4,
        1,
        64,
        "number of link checker worker threads (restart)",
        &["linkchecker", "threads", "workers"],
        true,
        &["LinkCheckerConfig.MaxThreads"]
    );
}

/// Minimal `myjdownloader` namespace entries.
pub mod myjdownloader {
    use super::*;

    simple_key!(
        SERVER_HOST,
        String,
        "myjdownloader",
        "ServerHost",
        "api.jdownloader.org".to_owned(),
        "MyJDownloader server host",
        &["myjd", "myjdownloader", "server", "host"],
        true,
        &["MyJDownloaderSettings.ServerHost"]
    );
}

/// Minimal `packagizer` namespace entries.
pub mod packagizer {
    use super::*;

    simple_key!(
        PACKAGIZER_ENABLED,
        bool,
        "packagizer",
        "PackagizerEnabled",
        true,
        "enable the packagizer rules engine",
        &["packagizer", "rules", "enabled"],
        false,
        &["PackagizerSettings.PackagizerEnabled"]
    );
}

/// Minimal `linkfilter` namespace entries.
pub mod linkfilter {
    use super::*;

    simple_key!(
        LINK_FILTER_ENABLED,
        bool,
        "linkfilter",
        "LinkFilterEnabled",
        true,
        "enable the link filter rules engine",
        &["linkfilter", "filter", "rules", "enabled"],
        false,
        &["LinkFilterSettings.LinkFilterEnabled"]
    );
}

/// Minimal `api` namespace entries.
pub mod api {
    use super::*;

    simple_key!(
        REMOTE_API_ENABLED,
        bool,
        "api",
        "RemoteAPIEnabled",
        false,
        "enable the local RemoteAPI server",
        &["api", "remote", "server", "enabled"],
        true,
        &["RemoteAPIConfig.RemoteAPIEnabled"]
    );

    int_key!(
        REMOTE_API_PORT,
        validate_remote_api_port,
        "api",
        "RemoteAPIPort",
        3128,
        1,
        65535,
        "local RemoteAPI server port",
        &["api", "remote", "port"],
        true,
        &["RemoteAPIConfig.RemoteAPIPort"]
    );
}

/// Minimal `reconnect` namespace entries.
pub mod reconnect {
    use super::*;

    simple_key!(
        AUTO_RECONNECT_ENABLED,
        bool,
        "reconnect",
        "AutoReconnectEnabled",
        true,
        "reconnect when the IP is blocked",
        &["reconnect", "ip", "enabled"],
        false,
        &["ReconnectConfig.AutoReconnectEnabled"]
    );
}

/// Every registered key.
pub static ALL_KEYS: &[&dyn ConfigKeyDef] = &[
    &general::MAX_SIMULTANE_DOWNLOADS,
    &general::MAX_FORCED_DOWNLOADS,
    &general::MAX_SIMULTANE_DOWNLOADS_PER_HOST,
    &general::MAX_CHUNKS_PER_FILE,
    &general::MAX_PLUGIN_RETRIES,
    &general::FORCED_FREE_SPACE_ON_DISK,
    &general::DOWNLOAD_SPEED_LIMIT,
    &general::DOWNLOAD_SPEED_LIMIT_ENABLED,
    &general::PAUSE_SPEED,
    &general::LINK_CHECK_THREADS,
    &general::CRAWLER_THREADS,
    &general::IF_FILE_EXISTS_ACTION,
    &general::DEFAULT_DOWNLOAD_FOLDER,
    &laf::COLOR_ACCENT,
    &gui::CLIPBOARD_MONITORED,
    &captcha::CAPTCHA_MODE,
    &linkcrawler::MAX_CRAWLER_THREADS,
    &linkchecker::MAX_THREADS,
    &myjdownloader::SERVER_HOST,
    &packagizer::PACKAGIZER_ENABLED,
    &linkfilter::LINK_FILTER_ENABLED,
    &api::REMOTE_API_ENABLED,
    &api::REMOTE_API_PORT,
    &reconnect::AUTO_RECONNECT_ENABLED,
];

/// Looks up a registered key by exact namespace and key.
#[must_use]
pub fn lookup(namespace: &str, key: &str) -> Option<&'static dyn ConfigKeyDef> {
    ALL_KEYS
        .iter()
        .copied()
        .find(|def| def.namespace() == namespace && def.key() == key)
}

/// True when the namespace has at least one registered key.
#[must_use]
pub fn is_namespace(namespace: &str) -> bool {
    ALL_KEYS.iter().any(|def| def.namespace() == namespace)
}

/// Sorted unique registered namespace names.
#[must_use]
pub fn namespaces() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = ALL_KEYS.iter().map(|def| def.namespace()).collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// All registered keys in a namespace.
pub fn keys_for_namespace(namespace: &str) -> impl Iterator<Item = &'static dyn ConfigKeyDef> {
    let namespace = namespace.to_owned();
    ALL_KEYS
        .iter()
        .copied()
        .filter(move |def| def.namespace() == namespace)
}

/// Simple legacy interface name for a namespace.
#[must_use]
pub fn interface_simple_name(namespace: &str) -> Option<&'static str> {
    let name = match namespace {
        "general" => "GeneralSettings",
        "gui" => "GraphicalUserInterfaceSettings",
        "laf" => "LAFSettings",
        "captcha" => "CaptchaSettings",
        "myjdownloader" => "MyJDownloaderSettings",
        "linkcrawler" => "LinkCrawlerConfig",
        "linkchecker" => "LinkCheckerConfig",
        "packagizer" => "PackagizerSettings",
        "linkfilter" => "LinkFilterSettings",
        "api" => "RemoteAPIConfig",
        "reconnect" => "ReconnectConfig",
        _ => return None,
    };
    Some(name)
}

/// Resolves a namespace name, simple interface name, or FQCN alias to the
/// canonical namespace.
#[must_use]
pub fn resolve_namespace_alias(input: &str) -> Option<&'static str> {
    if let Some(def) = ALL_KEYS.iter().find(|def| def.namespace() == input) {
        return Some(def.namespace());
    }
    let lowered = input.to_ascii_lowercase();
    let last_segment = lowered.rsplit('.').next().unwrap_or(&lowered);
    for def in ALL_KEYS {
        let ns = def.namespace();
        let simple = interface_simple_name(ns).unwrap_or(ns).to_ascii_lowercase();
        if lowered == ns
            || lowered == simple
            || last_segment == simple
            || lowered == format!("{simple}.json")
        {
            return Some(ns);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_is_unique_and_complete() {
        let mut seen = HashSet::new();
        for def in ALL_KEYS {
            assert!(
                seen.insert((def.namespace(), def.key())),
                "duplicate key {}.{}",
                def.namespace(),
                def.key()
            );
            assert!(
                !def.description().is_empty(),
                "missing description for {}",
                def.id()
            );
            def.validate_json(&def.default_json())
                .unwrap_or_else(|e| panic!("default for {} invalid: {e}", def.id()));
        }
    }

    #[test]
    fn general_defaults_match_contract() {
        assert_eq!(general::MAX_SIMULTANE_DOWNLOADS.default_value(), 3);
        assert_eq!(general::MAX_FORCED_DOWNLOADS.default_value(), 5);
        assert_eq!(general::MAX_SIMULTANE_DOWNLOADS_PER_HOST.default_value(), 1);
        assert_eq!(general::MAX_CHUNKS_PER_FILE.default_value(), 1);
        assert_eq!(general::MAX_PLUGIN_RETRIES.default_value(), 3);
        assert_eq!(general::FORCED_FREE_SPACE_ON_DISK.default_value(), 128);
        assert_eq!(general::DOWNLOAD_SPEED_LIMIT.default_value(), 51200);
        assert_eq!(general::PAUSE_SPEED.default_value(), 10240);
        assert_eq!(general::LINK_CHECK_THREADS.default_value(), 4);
        assert_eq!(general::CRAWLER_THREADS.default_value(), 12);
        assert_eq!(
            general::IF_FILE_EXISTS_ACTION.default_value(),
            rd_core::IfFileExistsAction::AskForEachFile
        );
        assert_eq!(general::DEFAULT_DOWNLOAD_FOLDER.default_value(), "");
    }
}
