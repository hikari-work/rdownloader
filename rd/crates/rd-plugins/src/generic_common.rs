//! Shared helpers for the Tier 0 generic decrypter engines.

use rd_core::{CrawledLink, LinkId, PluginId};
use rd_plugin_api::{CrawlContext, PluginError};
use serde_json::{json, Value};
use url::Url;

/// Map a cancelled crawl context onto the plugin stop error.
pub(crate) fn check_cancel(cx: &CrawlContext) -> Result<(), PluginError> {
    if cx.cancel.is_cancelled() {
        Err(PluginError::stopped())
    } else {
        Ok(())
    }
}

/// Build a distributed link for `url` with an explicit plugin id.
pub(crate) fn crawled_link(
    index: usize,
    url: &str,
    plugin_id: PluginId,
    cx: &CrawlContext,
) -> Option<CrawledLink> {
    Some(CrawledLink::new(
        LinkId(index as u64 + 1),
        url,
        plugin_id,
        cx.clock.now_ms(),
    ))
}

/// Stream raw URLs as hoster links (host derived from the URL).
pub(crate) fn distribute_urls(cx: &CrawlContext, urls: Vec<String>) {
    if check_cancel(cx).is_err() {
        return;
    }
    let links: Vec<CrawledLink> = urls
        .into_iter()
        .enumerate()
        .filter_map(|(index, raw)| {
            let url = Url::parse(&raw).ok()?;
            let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
            crawled_link(index, &raw, PluginId::hoster(&host), cx)
        })
        .collect();
    cx.distribute(links);
}

/// Shared `auto_import_container` plugin config gate (legacy `LinkCrawlerConfig.isAutoImportContainer`).
pub(crate) fn auto_import_enabled(cx: &CrawlContext) -> bool {
    cx.config
        .get("auto_import_container")
        .or_else(|| cx.config.get("autoImportContainer"))
        .and_then(|value| value.as_bool())
        .unwrap_or(true)
}

/// Config schema shared by the container auto-import decrypters.
pub(crate) fn auto_import_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "auto_import_container": { "type": "boolean", "default": true }
        }
    })
}

/// Percent-encode a URI component for `nzb://` child links.
pub(crate) fn percent_encode_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}
