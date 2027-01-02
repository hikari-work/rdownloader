//! Native hoster plugins for premium account logins.

pub mod common;
pub mod ddownload;
pub mod mediafire;
pub mod mega;
pub mod nitroflare;
pub mod onefichier;
pub mod rapidgator;
pub mod uploadgig;

use std::sync::Arc;

use rd_plugin_api::{HostPlugin, PluginManifest};

/// Native login-capable hoster plugins.
pub fn builtin_hosters() -> Vec<(PluginManifest, Arc<dyn HostPlugin>)> {
    vec![
        (
            rapidgator::rapidgator_manifest(),
            Arc::new(rapidgator::RapidgatorPlugin::new()),
        ),
        (
            ddownload::ddownload_manifest(),
            Arc::new(ddownload::DdownloadPlugin::new()),
        ),
        (
            nitroflare::nitroflare_manifest(),
            Arc::new(nitroflare::NitroflarePlugin::new()),
        ),
        (
            uploadgig::uploadgig_manifest(),
            Arc::new(uploadgig::UploadgigPlugin::new()),
        ),
        (
            mega::mega_nz_manifest(),
            Arc::new(mega::MegaNzHostPlugin::new()),
        ),
        (
            onefichier::onefichier_manifest(),
            Arc::new(onefichier::OnefichierPlugin::new()),
        ),
    ]
}
