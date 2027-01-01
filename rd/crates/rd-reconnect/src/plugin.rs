//! Reconnect plugin traits and built-in descriptors (doc 14 §7.2).

use rd_core::Clock;

/// Plugin maturity tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PluginTier {
    P0,
    P1,
    P2,
}

/// How a reconnect plugin changes the external IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectMechanism {
    Dummy,
    ExternalScript,
    ExternalBatch,
    Upnp,
    LiveHeader,
    SpeedPortHybrid,
    EasyBox804,
}

/// Static metadata for a reconnect plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPluginDescriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub mechanism: ReconnectMechanism,
    pub tier: PluginTier,
    /// Legacy config keys for this plugin (namespace `reconnect.<name>` where applicable).
    pub config_keys: &'static [&'static str],
    pub config_namespace: Option<&'static str>,
}

/// Context passed to invokers and IP check providers.
pub struct ReconnectContext<'a> {
    pub clock: &'a dyn Clock,
    /// 1-based attempt number within the current reconnect invocation.
    pub attempt: u32,
}

/// Executes one reconnect mechanism (script, UPnP SOAP call, liveheader HTTP script).
pub trait ReconnectInvoker: Send + Sync {
    fn run(&self, ctx: &ReconnectContext<'_>) -> Result<(), crate::ReconnectError>;
    fn test_run(&self, ctx: &ReconnectContext<'_>) -> Result<(), crate::ReconnectError> {
        self.run(ctx)
    }
}

/// Fetches and validates the current external IP.
pub trait IpCheckProvider: Send + Sync {
    fn id(&self) -> &str;
    fn check(
        &self,
        ctx: &ReconnectContext<'_>,
    ) -> Result<std::net::Ipv4Addr, crate::ReconnectError>;
}

/// A reconnect plugin (legacy `RouterPlugin` / `ReconnectPlugin`).
pub trait ReconnectPlugin: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &str;
    fn invoker(&self) -> Option<&dyn ReconnectInvoker>;
    fn ip_check_provider(&self) -> Option<&dyn IpCheckProvider> {
        None
    }
    fn waittime_before_first_ip_check_s(&self) -> Option<u32> {
        None
    }
    fn ip_check_interval_s(&self) -> Option<u32> {
        None
    }
}

/// Placeholder plugin with no invoker; invoking it fails with "Invalid Plugin".
#[derive(Debug, Clone, Copy, Default)]
pub struct DummyRouterPlugin;

impl ReconnectPlugin for DummyRouterPlugin {
    fn id(&self) -> &'static str {
        "DummyRouterPlugin"
    }
    fn name(&self) -> &str {
        "Dummy"
    }
    fn invoker(&self) -> Option<&dyn ReconnectInvoker> {
        None
    }
}

/// Placeholder descriptor (P0 registry placeholder).
pub const DUMMY_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "DummyRouterPlugin",
    name: "Dummy",
    mechanism: ReconnectMechanism::Dummy,
    tier: PluginTier::P0,
    config_keys: &[],
    config_namespace: None,
};

/// External tool reconnect (`ExternReconnect`, P1).
pub const EXTERNAL_SCRIPT_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "ExternReconnect",
    name: "External tool",
    mechanism: ReconnectMechanism::ExternalScript,
    tier: PluginTier::P1,
    config_keys: &[
        "COMMAND",
        "PARAMETER",
        "WAIT_FOR_RETURN_SECONDS",
        "DUMMY_BATCH_ENABLED",
    ],
    config_namespace: Some("reconnect.extern"),
};

/// External batch reconnect (`ExternBatchReconnect`, P1).
pub const EXTERNAL_BATCH_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "ExternBatchReconnect",
    name: "External batch",
    mechanism: ReconnectMechanism::ExternalBatch,
    tier: PluginTier::P1,
    config_keys: &[
        "BATCH_COMMAND",
        "TERMINAL",
        "EXECUTE_IN",
        "WAIT_FOR_RETURN_SECONDS",
    ],
    config_namespace: Some("reconnect.batch"),
};

/// UPnP router reconnect (`SIMPLEUPNP`, P1).
pub const UPNP_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "SIMPLEUPNP",
    name: "UPNP",
    mechanism: ReconnectMechanism::Upnp,
    tier: PluginTier::P1,
    config_keys: &[
        "ServiceType",
        "ControlURL",
        "ModelName",
        "WANService",
        "IPCheckEnabled",
        "FirstReconnectWaitTimeout",
    ],
    config_namespace: Some("reconnect.upnp"),
};

/// LiveHeader router script (`httpliveheader`, P1).
pub const LIVEHEADER_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "httpliveheader",
    name: "LiveHeader",
    mechanism: ReconnectMechanism::LiveHeader,
    tier: PluginTier::P1,
    config_keys: &[
        "Script",
        "UserName",
        "Password",
        "RouterIP",
        "RouterData",
        "AutoSearchBestMatchFilterEnabled",
        "AutoReplaceIPEnabled",
        "HostWhiteList",
        "AlreadySendToCollectServer3",
    ],
    config_namespace: Some("reconnect.liveheader"),
};

/// SpeedPort Hybrid reconnect (P2).
pub const SPEEDPORT_HYBRID_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "SpeedPortHybrid",
    name: "SpeedPort Hybrid",
    mechanism: ReconnectMechanism::SpeedPortHybrid,
    tier: PluginTier::P2,
    config_keys: &["RouterIP", "Password"],
    config_namespace: Some("reconnect.speedporthybrid"),
};

/// EasyBox 804 reconnect (P2).
pub const EASYBOX_804_DESCRIPTOR: ReconnectPluginDescriptor = ReconnectPluginDescriptor {
    id: "EasyBox804",
    name: "EasyBox 804",
    mechanism: ReconnectMechanism::EasyBox804,
    tier: PluginTier::P2,
    config_keys: &["RouterIP", "Password"],
    config_namespace: Some("reconnect.easybox"),
};

/// All built-in plugin descriptors.
pub const BUILTIN_DESCRIPTORS: &[ReconnectPluginDescriptor] = &[
    DUMMY_DESCRIPTOR,
    EXTERNAL_SCRIPT_DESCRIPTOR,
    EXTERNAL_BATCH_DESCRIPTOR,
    UPNP_DESCRIPTOR,
    LIVEHEADER_DESCRIPTOR,
    SPEEDPORT_HYBRID_DESCRIPTOR,
    EASYBOX_804_DESCRIPTOR,
];

/// Descriptor lookup by plugin id.
pub fn descriptor(id: &str) -> Option<&'static ReconnectPluginDescriptor> {
    BUILTIN_DESCRIPTORS.iter().find(|desc| desc.id == id)
}

/// Resolve a persisted `ActivePluginID`; unknown ids fall back to `DummyRouterPlugin`.
pub fn resolve_active_plugin_id(requested: &str) -> &'static str {
    descriptor(requested).map_or(DUMMY_DESCRIPTOR.id, |desc| desc.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_descriptors_cover_required_plugins() {
        let extern_desc = descriptor("ExternReconnect").expect("extern descriptor");
        assert_eq!(extern_desc.mechanism, ReconnectMechanism::ExternalScript);
        assert!(extern_desc.config_keys.contains(&"COMMAND"));
        let upnp = descriptor("SIMPLEUPNP").expect("upnp descriptor");
        assert_eq!(upnp.mechanism, ReconnectMechanism::Upnp);
        assert!(upnp.config_keys.contains(&"FirstReconnectWaitTimeout"));
        let liveheader = descriptor("httpliveheader").expect("liveheader descriptor");
        assert_eq!(liveheader.mechanism, ReconnectMechanism::LiveHeader);
        assert!(liveheader.config_keys.contains(&"Script"));
    }

    #[test]
    fn unknown_plugin_id_falls_back_to_dummy() {
        assert_eq!(
            resolve_active_plugin_id("does-not-exist"),
            "DummyRouterPlugin"
        );
        assert_eq!(
            resolve_active_plugin_id("ExternReconnect"),
            "ExternReconnect"
        );
        let dummy = DummyRouterPlugin;
        assert!(dummy.invoker().is_none());
        assert_eq!(dummy.id(), "DummyRouterPlugin");
    }
}
