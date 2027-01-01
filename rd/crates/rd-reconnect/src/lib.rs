//! IP change / reconnect service: state machine, plugins, IP check validation and history
//! (doc 14 §7, doc 04 §5.7).

mod error;
mod ip;
mod plugin;
mod service;
mod settings;
mod state;

pub use error::ReconnectError;
pub use ip::{
    compile_ip_pattern, extract_ip, validate_ip, IpCheckError, IpHistory, IpObservation, IpState,
};
pub use plugin::{
    descriptor, resolve_active_plugin_id, DummyRouterPlugin, IpCheckProvider, PluginTier,
    ReconnectContext, ReconnectInvoker, ReconnectMechanism, ReconnectPlugin,
    ReconnectPluginDescriptor, BUILTIN_DESCRIPTORS, DUMMY_DESCRIPTOR, EASYBOX_804_DESCRIPTOR,
    EXTERNAL_BATCH_DESCRIPTOR, EXTERNAL_SCRIPT_DESCRIPTOR, LIVEHEADER_DESCRIPTOR,
    SPEEDPORT_HYBRID_DESCRIPTOR, UPNP_DESCRIPTOR,
};
pub use service::{topics as reconnect_topics, ActiveDownload, ReconnectService};
pub use settings::ReconnectSettings;
pub use state::{ReconnectResult, ReconnectState, ReconnectTrigger};
