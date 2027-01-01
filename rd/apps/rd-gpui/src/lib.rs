//! RDownloader desktop UI crate: pure view-models plus optional GPUI shell.
//!
//! The default build compiles the projection, search, shortcut, view-model and
//! bridge layers without any GUI dependency so they can be tested on headless
//! hosts. The `gpui-ui` feature adds the GPUI 0.3 application shell.

pub mod bridge;
pub mod host_backend;
pub mod i18n_keys;
pub mod icons;
pub mod search;
pub mod shortcuts;
pub mod state;
pub mod table;
pub mod theme;
pub mod views;

#[cfg(feature = "gpui-ui")]
pub mod gpui_app;
