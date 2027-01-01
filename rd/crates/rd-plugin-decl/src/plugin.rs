//! `HostPlugin` and `DecrypterPlugin` adapters over the declarative DSL.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use rd_core::{Availability, CrawledLink, DownloadLink, LinkId, PluginId};
use rd_http::BrowserProfile;
use rd_plugin_api::{
    AccountHandle, CrawlContext, CryptedLink, DecrypterPlugin, DownloadableSpec, HostPlugin,
    PluginContext, PluginError, PluginFeatures,
};

use crate::dsl::{DslEngine, DslOutput};
use crate::error::DeclError;
use crate::manifest::DeclarativePlugin;

fn decl_error(err: DeclError) -> PluginError {
    match err {
        DeclError::Cancelled => PluginError::stopped(),
        other => PluginError::defect(format!("declarative plugin: {other}")),
    }
}

fn base_vars(url: &str, name: &str, hoster: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert("url".to_string(), url.to_string());
    vars.insert("name".to_string(), name.to_string());
    vars.insert("hoster".to_string(), hoster.to_string());
    vars
}

fn apply_output(link: &mut DownloadLink, output: &DslOutput) {
    if let Some(name) = &output.filename {
        link.name = name.clone();
    }
    if let Some(size) = output.size {
        link.size = Some(size);
    }
    if let Some(availability) = output.availability {
        link.availability = availability;
    }
}

/// Declarative host plugin driven by a [`DslProgram`].
#[derive(Debug, Clone)]
pub struct DeclarativeHostPlugin {
    inner: Arc<DeclarativePlugin>,
}

impl DeclarativeHostPlugin {
    /// Wrap a loaded declarative plugin.
    pub fn new(inner: Arc<DeclarativePlugin>) -> Self {
        Self { inner }
    }

    /// Underlying loaded plugin.
    pub fn plugin(&self) -> &Arc<DeclarativePlugin> {
        &self.inner
    }

    async fn resolve(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        if cx.cancel.is_cancelled() {
            return Err(PluginError::stopped());
        }
        let vars = base_vars(&link.url, &link.name, &link.hoster);
        let mut profile = BrowserProfile::default();
        let output = DslEngine::execute(&self.inner.program, cx, &mut profile, &vars)
            .await
            .map_err(decl_error)?;
        apply_output(link, &output);
        if output.availability == Some(Availability::Offline) {
            return Err(PluginError::offline("link offline"));
        }
        let url = output
            .url
            .ok_or_else(|| PluginError::defect("declarative plugin produced no download url"))?;
        let mut spec = DownloadableSpec::new(url).with_headers(output.headers);
        if let Some(filename) = output.filename {
            spec = spec.with_filename(filename);
        }
        if let Some(size) = output.size {
            spec = spec.with_size(size);
        }
        Ok(spec)
    }
}

#[async_trait]
impl HostPlugin for DeclarativeHostPlugin {
    fn id(&self) -> &PluginId {
        self.inner.id()
    }

    fn features(&self) -> PluginFeatures {
        self.inner.validated.features
    }

    async fn check_link(
        &self,
        link: &mut DownloadLink,
        _account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError> {
        if cx.cancel.is_cancelled() {
            return Err(PluginError::stopped());
        }
        let vars = base_vars(&link.url, &link.name, &link.hoster);
        let mut profile = BrowserProfile::default();
        let output = DslEngine::execute(&self.inner.program, cx, &mut profile, &vars)
            .await
            .map_err(decl_error)?;
        apply_output(link, &output);
        Ok(output.availability.unwrap_or({
            if output.url.is_some() || output.filename.is_some() || output.size.is_some() {
                Availability::Online
            } else {
                Availability::Uncheckable
            }
        }))
    }

    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx).await
    }

    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        _account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        self.resolve(link, cx).await
    }
}

/// Declarative decrypter plugin driven by a [`DslProgram`].
#[derive(Debug, Clone)]
pub struct DeclarativeDecrypterPlugin {
    inner: Arc<DeclarativePlugin>,
}

impl DeclarativeDecrypterPlugin {
    /// Wrap a loaded declarative plugin.
    pub fn new(inner: Arc<DeclarativePlugin>) -> Self {
        Self { inner }
    }

    /// Underlying loaded plugin.
    pub fn plugin(&self) -> &Arc<DeclarativePlugin> {
        &self.inner
    }
}

#[async_trait]
impl DecrypterPlugin for DeclarativeDecrypterPlugin {
    fn id(&self) -> &PluginId {
        self.inner.id()
    }

    fn features(&self) -> PluginFeatures {
        self.inner.validated.features
    }

    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError> {
        if cx.cancel.is_cancelled() {
            return Err(PluginError::stopped());
        }
        let mut vars = BTreeMap::new();
        vars.insert("url".to_string(), input.url.clone());
        vars.insert("name".to_string(), input.name.clone().unwrap_or_default());
        let pctx = cx.plugin_context();
        let mut profile = cx.profile.clone();
        let output = DslEngine::execute(&self.inner.program, &pctx, &mut profile, &vars)
            .await
            .map_err(decl_error)?;
        if output.availability == Some(Availability::Offline) {
            return Err(PluginError::offline("link offline"));
        }
        let url = output
            .url
            .ok_or_else(|| PluginError::defect("declarative decrypter produced no url"))?;
        let mut crawled = CrawledLink::new(LinkId(0), url, self.id().clone(), cx.clock.now_ms());
        if let Some(name) = output.filename {
            crawled.name = name;
        }
        if let Some(size) = output.size {
            crawled.size = Some(size);
        }
        for (key, value) in output.properties {
            crawled.properties.insert(key, value);
        }
        cx.distribute(vec![crawled]);
        Ok(())
    }
}
