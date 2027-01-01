//! Optional native extension registry and lifecycle (doc 14 §3, §4, §8).

use std::collections::BTreeMap;
use std::sync::Arc;

use rd_core::{CoreEvent, EventBus, ExtensionId};
use serde::{Deserialize, Serialize};

/// Maturity tier (contract §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Tier {
    P0,
    P1,
    P2,
}

/// Bitmask of operating systems an extension runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Platforms(u8);

impl Platforms {
    pub const NONE: Self = Self(0);
    pub const LINUX: Self = Self(1);
    pub const WINDOWS: Self = Self(2);
    pub const MACOS: Self = Self(4);
    pub const ALL: Self = Self(7);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The current target OS bit.
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::LINUX
        } else if cfg!(target_os = "windows") {
            Self::WINDOWS
        } else if cfg!(target_os = "macos") {
            Self::MACOS
        } else {
            Self::ALL
        }
    }

    pub const fn runnable_now(self) -> bool {
        self.0 & Self::current().0 != 0
    }
}

/// Static metadata for a compiled-in extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub icon_key: &'static str,
    pub config_interface: &'static str,
    pub tier: Tier,
    pub default_enabled: bool,
    pub headless_runnable: bool,
    pub platforms: Platforms,
    pub config_keys: &'static [&'static str],
}

impl ExtensionDescriptor {
    pub fn extension_id(&self) -> ExtensionId {
        ExtensionId::new(self.id)
    }

    /// Config namespace `ext.<extension-id>`.
    pub fn config_namespace(&self) -> String {
        format!("ext.{}", self.id)
    }

    /// Config file `<home>/cfg/ext/<extension-id>.json`.
    pub fn config_file_name(&self) -> String {
        format!("{}.json", self.id)
    }

    pub fn platform_runnable(&self) -> bool {
        self.platforms.runnable_now()
    }
}

/// Built-in extension descriptors, alphabetical by id (startup order).
pub const BUILTIN_EXTENSIONS: &[ExtensionDescriptor] = &[
    ExtensionDescriptor {
        id: "antistandby",
        name: "AntiStandby",
        description: "Prevent OS standby while downloading, crawling or extracting",
        icon_key: "antistandby",
        config_interface: "AntiStandbyConfig",
        tier: Tier::P2,
        default_enabled: true,
        headless_runnable: true,
        platforms: Platforms::ALL,
        config_keys: &["Condition", "DisplayRequired"],
    },
    ExtensionDescriptor {
        id: "chat",
        name: "Chat",
        description: "Built-in IRC client for the community channel",
        icon_key: "chat",
        config_interface: "ChatConfig",
        tier: Tier::P2,
        default_enabled: false,
        headless_runnable: false,
        platforms: Platforms::ALL,
        config_keys: &[
            "Channel",
            "ChannelLanguage",
            "IrcPort",
            "IrcServer2021",
            "Nick",
            "PerformOnLoginCommands",
            "UserListPosition",
            "UserColorEnabled",
            "NickToFront",
        ],
    },
    ExtensionDescriptor {
        id: "infobar",
        name: "InfoBar",
        description: "Always-on-top drag-and-drop window for collecting links",
        icon_key: "infobar",
        config_interface: "InfoBarConfig",
        tier: Tier::P2,
        default_enabled: false,
        headless_runnable: false,
        platforms: Platforms::ALL,
        config_keys: &[
            "WindowVisible",
            "DragAndDropEnabled",
            "Transparency",
            "DragNDropIconDisplayed",
            "LinkgrabberButtonDisplayed",
        ],
    },
    ExtensionDescriptor {
        id: "shutdown",
        name: "Shutdown",
        description: "Shutdown, logoff, standby, hibernate or close after downloads finish",
        icon_key: "shutdown",
        config_interface: "ShutdownConfig",
        tier: Tier::P2,
        default_enabled: false,
        headless_runnable: true,
        platforms: Platforms::ALL,
        config_keys: &[
            "ShutdownMode",
            "ShutdownActive",
            "CountdownTime",
            "ForceShutdownEnabled",
            "ShutdownActiveByDefaultEnabled",
            "ShowWarningDialog",
            "ForceForMacInstalled",
        ],
    },
    ExtensionDescriptor {
        id: "translator",
        name: "Translator",
        description: "Edit translation files offline",
        icon_key: "translator",
        config_interface: "TranslatorConfig",
        tier: Tier::P2,
        default_enabled: false,
        headless_runnable: false,
        platforms: Platforms::ALL,
        config_keys: &[
            "SVNUser",
            "SVNPassword",
            "RememberLoginsEnabled",
            "LastLoaded",
            "QuickEditBarVisible",
            "QuickEditHeight",
        ],
    },
];

/// Descriptor lookup by extension id.
pub fn descriptor(id: &str) -> Option<&'static ExtensionDescriptor> {
    BUILTIN_EXTENSIONS.iter().find(|desc| desc.id == id)
}

/// Lifecycle failures.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ExtensionError {
    #[error("unknown extension: {0}")]
    Unknown(String),
    #[error("duplicate extension: {0}")]
    Duplicate(String),
    #[error("extension {0} is not runnable in this mode")]
    NotRunnable(String),
    #[error("failed to init {id}: {reason}")]
    InitFailed { id: String, reason: String },
    #[error("failed to start {id}: {reason}")]
    StartFailed { id: String, reason: String },
    #[error("failed to stop {id}: {reason}")]
    StopFailed { id: String, reason: String },
}

/// Context handed to [`Extension::init`].
#[derive(Debug, Clone, Default)]
pub struct ExtensionContext {
    pub headless: bool,
}

/// Runtime contract for an extension (doc 14 §3).
pub trait Extension: Send + Sync + 'static {
    fn id(&self) -> ExtensionId;
    fn tier(&self) -> Tier;
    fn default_enabled(&self) -> bool;
    fn headless_runnable(&self) -> bool;
    fn platform_runnable(&self) -> bool;
    fn init(&mut self, ctx: &ExtensionContext) -> Result<(), ExtensionError>;
    fn start(&mut self) -> Result<(), ExtensionError>;
    fn stop(&mut self) -> Result<(), ExtensionError>;
    fn requires_anti_standby(&self) -> bool {
        false
    }
}

/// Metadata and live state exposed to the UI and RemoteAPI `extensions` namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon_key: String,
    pub config_interface: String,
    pub config_namespace: String,
    pub installed: bool,
    pub enabled: bool,
    pub default_enabled: bool,
    pub tier: Tier,
    pub headless_runnable: bool,
    pub platform_runnable: bool,
    pub requires_anti_standby: bool,
}

/// Event topics published by the registry.
pub mod topics {
    pub const STATE_CHANGED: &str = "extensions.state_changed";
    pub const ERROR: &str = "extensions.error";
}

/// Extension state owner: descriptors, enable/disable state, attached runtimes and events.
pub struct ExtensionRegistry {
    headless: bool,
    enabled: BTreeMap<String, bool>,
    runtimes: BTreeMap<String, Box<dyn Extension>>,
    anti_standby: BTreeMap<String, bool>,
    errors: BTreeMap<String, String>,
    bus: Option<Arc<EventBus>>,
}

impl ExtensionRegistry {
    /// Create the registry with all compiled-in extensions and their default enable state.
    pub fn new(headless: bool) -> Self {
        let enabled = BUILTIN_EXTENSIONS
            .iter()
            .map(|desc| (desc.id.to_string(), desc.default_enabled))
            .collect();
        Self {
            headless,
            enabled,
            runtimes: BTreeMap::new(),
            anti_standby: BTreeMap::new(),
            errors: BTreeMap::new(),
            bus: None,
        }
    }

    /// Attach the shared event bus for `extensions.*` events.
    pub fn with_event_bus(mut self, bus: Arc<EventBus>) -> Self {
        self.bus = Some(bus);
        self
    }

    /// Apply persisted `enabled` values; unknown ids are ignored and missing ids keep defaults.
    pub fn restore<I>(&mut self, persisted: I)
    where
        I: IntoIterator<Item = (String, bool)>,
    {
        for (id, enabled) in persisted {
            if self.enabled.contains_key(&id) {
                self.enabled.insert(id, enabled);
            }
        }
    }

    pub fn headless(&self) -> bool {
        self.headless
    }

    /// All extension infos in alphabetical id order.
    pub fn list(&self) -> Vec<ExtensionInfo> {
        BUILTIN_EXTENSIONS
            .iter()
            .filter_map(|desc| self.info(desc.id))
            .collect()
    }

    pub fn info(&self, id: &str) -> Option<ExtensionInfo> {
        let desc = descriptor(id)?;
        Some(ExtensionInfo {
            id: desc.id.to_string(),
            name: desc.name.to_string(),
            description: desc.description.to_string(),
            icon_key: desc.icon_key.to_string(),
            config_interface: desc.config_interface.to_string(),
            config_namespace: desc.config_namespace(),
            installed: true,
            enabled: self
                .enabled
                .get(id)
                .copied()
                .unwrap_or(desc.default_enabled),
            default_enabled: desc.default_enabled,
            tier: desc.tier,
            headless_runnable: desc.headless_runnable,
            platform_runnable: desc.platform_runnable(),
            requires_anti_standby: self.anti_standby.get(id).copied().unwrap_or(false),
        })
    }

    pub fn is_installed(&self, id: &str) -> bool {
        descriptor(id).is_some()
    }

    pub fn is_enabled(&self, id: &str) -> bool {
        self.enabled.get(id).copied().unwrap_or(false)
    }

    pub fn last_error(&self, id: &str) -> Option<&str> {
        self.errors.get(id).map(String::as_str)
    }

    /// True when any enabled extension requests anti-standby (doc 14 §8.2).
    pub fn requires_anti_standby_active(&self) -> bool {
        self.enabled
            .iter()
            .any(|(id, enabled)| *enabled && self.anti_standby.get(id).copied().unwrap_or(false))
    }

    /// Attach a runtime implementation for a known extension id.
    pub fn register_runtime(&mut self, ext: Box<dyn Extension>) -> Result<(), ExtensionError> {
        let id = ext.id().0;
        if descriptor(&id).is_none() {
            return Err(ExtensionError::Unknown(id));
        }
        if self.runtimes.contains_key(&id) {
            return Err(ExtensionError::Duplicate(id));
        }
        self.anti_standby
            .insert(id.clone(), ext.requires_anti_standby());
        self.runtimes.insert(id, ext);
        Ok(())
    }

    /// Toggle an extension. Persisted state flips only after `start()`/`stop()` succeeds and
    /// only the first `true` for a non-headless extension in headless mode is rejected.
    pub fn set_enabled(
        &mut self,
        id: &str,
        enabled: bool,
    ) -> Result<ExtensionInfo, ExtensionError> {
        let desc = descriptor(id).ok_or_else(|| ExtensionError::Unknown(id.to_string()))?;
        if self.headless && enabled && !desc.headless_runnable {
            let error = ExtensionError::NotRunnable(id.to_string());
            self.fail(id, &error);
            return Err(error);
        }
        let current = self.is_enabled(id);
        if current == enabled {
            return Ok(self.info(id).expect("descriptor exists"));
        }
        if enabled {
            let started = self.runtimes.get_mut(id).map(|runtime| runtime.start());
            if let Some(Err(reason)) = started {
                let error = ExtensionError::StartFailed {
                    id: id.to_string(),
                    reason: reason.to_string(),
                };
                self.fail(id, &error);
                return Err(error);
            }
        } else {
            let stopped = self.runtimes.get_mut(id).map(|runtime| runtime.stop());
            if let Some(Err(reason)) = stopped {
                let error = ExtensionError::StopFailed {
                    id: id.to_string(),
                    reason: reason.to_string(),
                };
                self.fail(id, &error);
                return Err(error);
            }
        }
        self.enabled.insert(id.to_string(), enabled);
        self.errors.remove(id);
        self.publish(
            topics::STATE_CHANGED,
            serde_json::json!({ "id": id, "enabled": enabled }),
        );
        Ok(self.info(id).expect("descriptor exists"))
    }

    /// Initialize and start all enabled, runnable runtimes in alphabetical id order.
    ///
    /// A failing extension is recorded on the bus and in `last_error`, and never aborts the rest.
    pub fn init_all(&mut self, ctx: &ExtensionContext) -> Vec<(ExtensionId, ExtensionError)> {
        let mut failures = Vec::new();
        let ids: Vec<String> = self
            .enabled
            .iter()
            .filter(|(_, enabled)| **enabled)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let Some(desc) = descriptor(&id) else {
                continue;
            };
            if !desc.platform_runnable() || (ctx.headless && !desc.headless_runnable) {
                continue;
            }
            let initialized = self.runtimes.get_mut(&id).map(|runtime| runtime.init(ctx));
            if let Some(Err(reason)) = initialized {
                let error = ExtensionError::InitFailed {
                    id: id.clone(),
                    reason: reason.to_string(),
                };
                self.fail(&id, &error);
                failures.push((ExtensionId::new(id), error));
                continue;
            }
            let started = self.runtimes.get_mut(&id).map(|runtime| runtime.start());
            if let Some(Err(reason)) = started {
                let error = ExtensionError::StartFailed {
                    id: id.clone(),
                    reason: reason.to_string(),
                };
                self.fail(&id, &error);
                // Roll back the persisted enabled state after a failed start (doc 14 §3).
                self.enabled.insert(id.clone(), false);
                self.publish(
                    topics::STATE_CHANGED,
                    serde_json::json!({ "id": id, "enabled": false }),
                );
                failures.push((ExtensionId::new(id), error));
            }
        }
        failures
    }

    /// Stop all enabled runtimes on app exit (state itself is preserved).
    pub fn shutdown(&mut self) -> Vec<(ExtensionId, ExtensionError)> {
        let ids: Vec<String> = self
            .enabled
            .iter()
            .filter(|(_, enabled)| **enabled)
            .map(|(id, _)| id.clone())
            .collect();
        let mut failures = Vec::new();
        for id in ids {
            let stopped = self.runtimes.get_mut(&id).map(|runtime| runtime.stop());
            if let Some(Err(reason)) = stopped {
                let error = ExtensionError::StopFailed {
                    id: id.clone(),
                    reason: reason.to_string(),
                };
                self.fail(&id, &error);
                failures.push((ExtensionId::new(id), error));
            }
        }
        failures
    }

    fn fail(&mut self, id: &str, error: &ExtensionError) {
        self.errors.insert(id.to_string(), error.to_string());
        self.publish(
            topics::ERROR,
            serde_json::json!({ "id": id, "error": error.to_string() }),
        );
    }

    fn publish(&self, topic: &str, payload: serde_json::Value) {
        if let Some(bus) = &self.bus {
            bus.publish(CoreEvent::new(topic, payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct MockExtension {
        id: &'static str,
        fail_init: bool,
        fail_start: bool,
        fail_stop: bool,
        anti_standby: bool,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl MockExtension {
        fn new(id: &'static str) -> (Self, Arc<Mutex<Vec<String>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    id,
                    fail_init: false,
                    fail_start: false,
                    fail_stop: false,
                    anti_standby: false,
                    calls: calls.clone(),
                },
                calls,
            )
        }
        fn log(&self, entry: &str) {
            self.calls.lock().expect("lock").push(entry.to_string());
        }
    }

    impl Extension for MockExtension {
        fn id(&self) -> ExtensionId {
            ExtensionId::new(self.id)
        }
        fn tier(&self) -> Tier {
            Tier::P2
        }
        fn default_enabled(&self) -> bool {
            false
        }
        fn headless_runnable(&self) -> bool {
            true
        }
        fn platform_runnable(&self) -> bool {
            true
        }
        fn init(&mut self, _ctx: &ExtensionContext) -> Result<(), ExtensionError> {
            self.log("init");
            if self.fail_init {
                return Err(ExtensionError::Unknown("init boom".to_string()));
            }
            Ok(())
        }
        fn start(&mut self) -> Result<(), ExtensionError> {
            self.log("start");
            if self.fail_start {
                return Err(ExtensionError::Unknown("start boom".to_string()));
            }
            Ok(())
        }
        fn stop(&mut self) -> Result<(), ExtensionError> {
            self.log("stop");
            if self.fail_stop {
                return Err(ExtensionError::Unknown("stop boom".to_string()));
            }
            Ok(())
        }
        fn requires_anti_standby(&self) -> bool {
            self.anti_standby
        }
    }

    #[test]
    fn builtin_metadata_lists_five_optional_extensions() {
        let ids: Vec<&str> = BUILTIN_EXTENSIONS.iter().map(|d| d.id).collect();
        assert_eq!(
            ids,
            vec!["antistandby", "chat", "infobar", "shutdown", "translator"]
        );
        let registry = ExtensionRegistry::new(false);
        let list = registry.list();
        assert_eq!(list.len(), 5);
        for info in &list {
            assert!(info.installed);
            assert_eq!(info.config_namespace, format!("ext.{}", info.id));
        }
        assert!(registry.is_enabled("antistandby"));
        for id in ["shutdown", "infobar", "chat", "translator"] {
            assert!(!registry.is_enabled(id), "{id} defaults off");
        }
        let infobar = descriptor("infobar").expect("infobar");
        assert!(!infobar.headless_runnable);
        assert_eq!(infobar.config_namespace(), "ext.infobar");
        assert_eq!(infobar.config_file_name(), "infobar.json");
        assert!(infobar.config_keys.contains(&"WindowVisible"));
        assert!(descriptor("shutdown").expect("shutdown").headless_runnable);
        assert!(!descriptor("chat").expect("chat").headless_runnable);
    }

    #[test]
    fn toggling_updates_state_and_emits_event() {
        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let mut registry = ExtensionRegistry::new(false).with_event_bus(bus);
        assert!(!registry.is_enabled("shutdown"));
        let info = registry.set_enabled("shutdown", true).expect("enable");
        assert!(info.enabled);
        assert!(registry.is_enabled("shutdown"));
        assert!(
            registry
                .list()
                .into_iter()
                .find(|i| i.id == "shutdown")
                .expect("info")
                .enabled
        );
        let ev = rx.try_recv().expect("state event");
        assert_eq!(ev.topic, topics::STATE_CHANGED);
        assert_eq!(ev.payload["id"], "shutdown");
        assert_eq!(ev.payload["enabled"], true);

        registry.set_enabled("shutdown", false).expect("disable");
        assert!(!registry.is_enabled("shutdown"));
        assert_eq!(
            rx.try_recv().expect("second event").payload["enabled"],
            false
        );
        assert!(matches!(
            registry.set_enabled("nope", true),
            Err(ExtensionError::Unknown(_))
        ));
    }

    #[test]
    fn failed_start_keeps_state_and_reports_error() {
        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let mut registry = ExtensionRegistry::new(false).with_event_bus(bus);
        let (mut mock, calls) = MockExtension::new("shutdown");
        mock.fail_start = true;
        registry.register_runtime(Box::new(mock)).expect("register");
        let err = registry
            .set_enabled("shutdown", true)
            .expect_err("start fails");
        assert!(matches!(err, ExtensionError::StartFailed { .. }), "{err}");
        assert!(!registry.is_enabled("shutdown"));
        assert!(registry.last_error("shutdown").is_some());
        assert_eq!(calls.lock().expect("lock").as_slice(), &["start"]);
        let ev = rx.try_recv().expect("error event");
        assert_eq!(ev.topic, topics::ERROR);
        assert_eq!(ev.payload["id"], "shutdown");
    }

    #[test]
    fn stop_failure_keeps_enabled_state() {
        let mut registry = ExtensionRegistry::new(false);
        let (mut failing, calls) = MockExtension::new("shutdown");
        failing.fail_stop = true;
        registry
            .register_runtime(Box::new(failing))
            .expect("register");
        registry.set_enabled("shutdown", true).expect("enable");
        let err = registry
            .set_enabled("shutdown", false)
            .expect_err("stop fails");
        assert!(matches!(err, ExtensionError::StopFailed { .. }), "{err}");
        assert!(registry.is_enabled("shutdown"));
        assert_eq!(calls.lock().expect("lock").as_slice(), &["start", "stop"]);
    }

    #[test]
    fn headless_mode_rejects_gui_only_extensions() {
        let mut registry = ExtensionRegistry::new(true);
        for id in ["infobar", "chat", "translator"] {
            assert!(
                matches!(
                    registry.set_enabled(id, true),
                    Err(ExtensionError::NotRunnable(_))
                ),
                "{id}"
            );
            assert!(!registry.is_enabled(id));
        }
        assert!(registry.set_enabled("shutdown", true).is_ok());
        assert!(registry.set_enabled("antistandby", false).is_ok());
    }

    #[test]
    fn restore_overrides_defaults_and_ignores_unknown_ids() {
        let mut registry = ExtensionRegistry::new(false);
        registry.restore([
            ("shutdown".to_string(), true),
            ("antistandby".to_string(), false),
            ("bogus".to_string(), true),
        ]);
        assert!(registry.is_enabled("shutdown"));
        assert!(!registry.is_enabled("antistandby"));
        assert!(!registry.is_installed("bogus"));
        assert_eq!(registry.list().len(), 5);
    }

    #[test]
    fn init_all_starts_enabled_runtimes_in_order_and_skips_disabled() {
        let mut registry = ExtensionRegistry::new(true);
        registry.restore([("shutdown".to_string(), true)]);
        let (antistandby, calls_anti) = MockExtension::new("antistandby");
        registry
            .register_runtime(Box::new(antistandby))
            .expect("anti");
        let (shutdown, calls_shutdown) = MockExtension::new("shutdown");
        registry
            .register_runtime(Box::new(shutdown))
            .expect("shutdown");

        let failures = registry.init_all(&ExtensionContext { headless: true });
        assert!(failures.is_empty());
        assert_eq!(
            calls_anti.lock().expect("lock").as_slice(),
            &["init", "start"]
        );
        assert_eq!(
            calls_shutdown.lock().expect("lock").as_slice(),
            &["init", "start"]
        );

        // Disabled extension runtime is never initialized.
        let mut registry = ExtensionRegistry::new(false);
        let (shutdown, calls) = MockExtension::new("shutdown");
        registry
            .register_runtime(Box::new(shutdown))
            .expect("shutdown");
        registry.init_all(&ExtensionContext { headless: false });
        assert!(calls.lock().expect("lock").is_empty());
    }

    #[test]
    fn init_failure_is_reported_and_other_extensions_continue() {
        let bus = EventBus::shared_default();
        let mut rx = bus.subscribe();
        let mut registry = ExtensionRegistry::new(false).with_event_bus(bus);
        registry.restore([("shutdown".to_string(), true)]);
        let (mut anti, calls_anti) = MockExtension::new("antistandby");
        anti.fail_init = true;
        registry.register_runtime(Box::new(anti)).expect("anti");
        let (shutdown, calls_shutdown) = MockExtension::new("shutdown");
        registry
            .register_runtime(Box::new(shutdown))
            .expect("shutdown");

        let failures = registry.init_all(&ExtensionContext { headless: false });
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0.as_str(), "antistandby");
        assert!(registry.last_error("antistandby").is_some());
        assert_eq!(calls_anti.lock().expect("lock").as_slice(), &["init"]);
        assert_eq!(
            calls_shutdown.lock().expect("lock").as_slice(),
            &["init", "start"]
        );
        let ev = rx.try_recv().expect("error event");
        assert_eq!(ev.topic, topics::ERROR);
    }

    #[test]
    fn init_all_rolls_back_enabled_when_start_fails() {
        let mut registry = ExtensionRegistry::new(false);
        let (mut anti, _calls) = MockExtension::new("antistandby");
        anti.fail_start = true;
        registry.register_runtime(Box::new(anti)).expect("anti");
        let failures = registry.init_all(&ExtensionContext { headless: false });
        assert_eq!(failures.len(), 1);
        assert!(matches!(failures[0].1, ExtensionError::StartFailed { .. }));
        assert!(!registry.is_enabled("antistandby"));
    }

    #[test]
    fn anti_standby_requirement_and_shutdown_lifecycle() {
        let mut registry = ExtensionRegistry::new(false);
        let (mut anti, calls) = MockExtension::new("antistandby");
        anti.anti_standby = true;
        registry.register_runtime(Box::new(anti)).expect("anti");
        assert!(registry.requires_anti_standby_active());
        assert!(
            registry
                .info("antistandby")
                .expect("info")
                .requires_anti_standby
        );
        registry.set_enabled("antistandby", false).expect("disable");
        assert!(!registry.requires_anti_standby_active());
        assert_eq!(calls.lock().expect("lock").as_slice(), &["stop"]);

        let (mut failing, _) = MockExtension::new("shutdown");
        failing.fail_stop = true;
        registry
            .register_runtime(Box::new(failing))
            .expect("shutdown");
        registry.set_enabled("shutdown", true).expect("enable");
        let failures = registry.shutdown();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0.as_str(), "shutdown");
        assert!(
            registry.is_enabled("shutdown"),
            "exit keeps persisted enabled flag"
        );
    }
}
