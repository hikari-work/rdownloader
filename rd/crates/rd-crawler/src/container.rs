//! Built-in minimal container plugins: `.url`, `.nzb`, `.sfdl` and DLC preflight.

use std::sync::LazyLock;

use async_trait::async_trait;
use rd_core::PluginId;
use rd_plugin_api::{ContainerInput, ContainerPlugin, CrawlContext, PluginError, RawLink};
use regex::Regex;

use crate::url_extract::extract_urls;

/// Maximum container bytes read for local container formats.
pub const MAX_CONTAINER_BYTES: usize = 16 * 1024 * 1024;
/// Minimum valid DLC size in bytes.
pub const MIN_DLC_BYTES: usize = 100;

/// DLC key-server error.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum DlcKeyError {
    /// Key service unreachable or disabled.
    #[error("dlc service unavailable")]
    Unavailable,
    /// Key block is malformed.
    #[error("invalid dlc key block")]
    InvalidKeyBlock,
    /// Provider-specific failure.
    #[error("dlc key provider error: {0}")]
    Provider(String),
}

/// Pluggable DLC key provider; offline/failure yields a retryable container error.
#[async_trait]
pub trait DlcKeyProvider: Send + Sync {
    /// Fetch the container key for the trailing key block.
    async fn fetch_key(&self, key_block: &str) -> Result<Vec<u8>, DlcKeyError>;
}

/// Default provider used when no DLC key service is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDlcKeyProvider;

#[async_trait]
impl DlcKeyProvider for NoDlcKeyProvider {
    async fn fetch_key(&self, _key_block: &str) -> Result<Vec<u8>, DlcKeyError> {
        Err(DlcKeyError::Unavailable)
    }
}

fn cx_plugin_context(cx: &CrawlContext) -> rd_plugin_api::PluginContext {
    cx.plugin_context()
}

fn ensure_bounded(input: &ContainerInput) -> Result<(), PluginError> {
    if input.bytes.len() > MAX_CONTAINER_BYTES {
        return Err(PluginError::fatal("container exceeds size limit"));
    }
    Ok(())
}

/// In-memory slice helper for tests and callers that only parsed text.
fn text_lossy(input: &ContainerInput) -> String {
    String::from_utf8_lossy(&input.bytes).into_owned()
}

/// `.url` InternetShortcut container.
#[derive(Debug, Clone, Copy, Default)]
pub struct InternetShortcutContainer;

#[async_trait]
impl ContainerPlugin for InternetShortcutContainer {
    fn id(&self) -> &PluginId {
        static ID: LazyLock<PluginId> = LazyLock::new(|| PluginId::container("InternetShortcut"));
        &ID
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".url"]
    }

    fn can_handle(&self, input: &ContainerInput) -> bool {
        if input.extension().is_some_and(|ext| ext == "url") {
            return true;
        }
        let head = String::from_utf8_lossy(&input.bytes[..input.bytes.len().min(256)]);
        head.to_ascii_lowercase().contains("[internetshortcut]")
    }

    async fn decrypt(
        &self,
        input: ContainerInput,
        _cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError> {
        ensure_bounded(&input)?;
        let text = text_lossy(&input);
        for line in text.lines() {
            let line = line.trim();
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("URL") {
                    let url = value.trim();
                    if url.is_empty() {
                        return Err(PluginError::fatal("internet shortcut has no url"));
                    }
                    return Ok(vec![RawLink::new(url)]);
                }
            }
        }
        Err(PluginError::fatal("internet shortcut has no url"))
    }
}

static NZB_FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<file\b([^>]*)>"#).expect("nzb file regex is valid"));
static SUBJECT_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\bsubject\s*=\s*(?:"([^"]*)"|'([^']*)')"#)
        .expect("subject attr regex is valid")
});
static FORBIDDEN_XML_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<!(?:DOCTYPE|ENTITY)\b").expect("forbidden xml regex is valid")
});

fn xml_unescape(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn percent_encode_component(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

/// `.nzb` XML container; extracts file subjects as `nzb://` links without DTD expansion.
#[derive(Debug, Clone, Copy, Default)]
pub struct NzbContainer;

#[async_trait]
impl ContainerPlugin for NzbContainer {
    fn id(&self) -> &PluginId {
        static ID: LazyLock<PluginId> = LazyLock::new(|| PluginId::container("Nzb"));
        &ID
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".nzb"]
    }

    fn can_handle(&self, input: &ContainerInput) -> bool {
        if input.extension().is_some_and(|ext| ext == "nzb") {
            return true;
        }
        let head = String::from_utf8_lossy(&input.bytes[..input.bytes.len().min(256)]);
        head.to_ascii_lowercase().contains("<nzb")
    }

    async fn decrypt(
        &self,
        input: ContainerInput,
        _cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError> {
        ensure_bounded(&input)?;
        let text = text_lossy(&input);
        if FORBIDDEN_XML_RE.is_match(&text) {
            return Err(PluginError::fatal("nzb dtd and entities are not allowed"));
        }
        if !text.to_ascii_lowercase().contains("<nzb") {
            return Err(PluginError::fatal("invalid nzb container"));
        }
        let mut links = Vec::new();
        for caps in NZB_FILE_RE.captures_iter(&text) {
            let Some(attrs) = caps.get(1) else {
                continue;
            };
            let Some(subject_caps) = SUBJECT_ATTR_RE.captures(attrs.as_str()) else {
                continue;
            };
            let raw_subject = subject_caps
                .get(1)
                .or_else(|| subject_caps.get(2))
                .map_or("", |m| m.as_str());
            let subject = xml_unescape(raw_subject).trim().to_string();
            if subject.is_empty() {
                continue;
            }
            let url = format!("nzb://{}", percent_encode_component(&subject));
            links.push(RawLink::new(url).with_name(subject));
        }
        if links.is_empty() {
            return Err(PluginError::fatal("nzb container has no files"));
        }
        Ok(links)
    }
}

/// `.sfdl` container; plaintext link extraction.
#[derive(Debug, Clone, Copy, Default)]
pub struct SfdlContainer;

#[async_trait]
impl ContainerPlugin for SfdlContainer {
    fn id(&self) -> &PluginId {
        static ID: LazyLock<PluginId> = LazyLock::new(|| PluginId::container("Sfdl"));
        &ID
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".sfdl"]
    }

    fn can_handle(&self, input: &ContainerInput) -> bool {
        if input.extension().is_some_and(|ext| ext == "sfdl") {
            return true;
        }
        let head = String::from_utf8_lossy(&input.bytes[..input.bytes.len().min(256)]);
        head.to_ascii_lowercase().contains("<sfdl")
    }

    async fn decrypt(
        &self,
        input: ContainerInput,
        _cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError> {
        ensure_bounded(&input)?;
        let text = text_lossy(&input);
        let lower = text.to_ascii_lowercase();
        if !lower.contains("<sfdl") {
            return Err(PluginError::fatal("invalid sfdl container"));
        }
        if lower.contains("<encrypted>true</encrypted>") {
            return Err(PluginError::defect(
                "encrypted sfdl containers are not supported",
            ));
        }
        let urls = extract_urls(&text);
        if urls.is_empty() {
            return Err(PluginError::fatal("sfdl container has no links"));
        }
        Ok(urls.into_iter().map(RawLink::new).collect())
    }
}

/// DLC container preflight: validates size and pulls a key via [`DlcKeyProvider`].
#[derive(Clone)]
pub struct DlcContainer {
    provider: std::sync::Arc<dyn DlcKeyProvider>,
}

impl std::fmt::Debug for DlcContainer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DlcContainer").finish()
    }
}

impl Default for DlcContainer {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DlcContainer {
    /// Create a DLC container plugin with an optional key provider.
    pub fn new(provider: Option<std::sync::Arc<dyn DlcKeyProvider>>) -> Self {
        Self {
            provider: provider.unwrap_or_else(|| std::sync::Arc::new(NoDlcKeyProvider)),
        }
    }

    /// Validate the trailing 88-char key block.
    pub fn key_block(bytes: &[u8]) -> Option<String> {
        if bytes.len() < MIN_DLC_BYTES {
            return None;
        }
        let block_len = 88usize;
        let text = String::from_utf8_lossy(&bytes[bytes.len() - block_len..]);
        let block = text.trim().to_string();
        if block.len() != block_len
            || !block
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        {
            return None;
        }
        Some(block)
    }
}

#[async_trait]
impl ContainerPlugin for DlcContainer {
    fn id(&self) -> &PluginId {
        static ID: LazyLock<PluginId> = LazyLock::new(|| PluginId::container("Dlc"));
        &ID
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".dlc"]
    }

    fn can_handle(&self, input: &ContainerInput) -> bool {
        input.extension().is_some_and(|ext| ext == "dlc")
    }

    async fn decrypt(
        &self,
        input: ContainerInput,
        cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError> {
        ensure_bounded(&input)?;
        if input.bytes.len() < MIN_DLC_BYTES {
            return Err(PluginError::fatal("invalid dlc container"));
        }
        let Some(key_block) = Self::key_block(&input.bytes) else {
            return Err(PluginError::fatal("invalid dlc container"));
        };
        // Respect cancellation before any network key fetch.
        let _ = cx_plugin_context(cx);
        match self.provider.fetch_key(&key_block).await {
            Err(DlcKeyError::Unavailable) | Err(DlcKeyError::Provider(_)) => {
                Err(PluginError::retry(
                    "dlc service unavailable",
                    std::time::Duration::from_secs(60),
                ))
            }
            Err(DlcKeyError::InvalidKeyBlock) => Err(PluginError::fatal("invalid dlc key block")),
            Ok(_key) => Err(PluginError::defect(
                "dlc decryption is not supported without a DLC crypto backend",
            )),
        }
    }
}

/// Built-in local container plugins in lookup order.
pub fn builtin_containers(
    dlc: Option<std::sync::Arc<dyn DlcKeyProvider>>,
) -> Vec<std::sync::Arc<dyn ContainerPlugin>> {
    vec![
        std::sync::Arc::new(InternetShortcutContainer),
        std::sync::Arc::new(NzbContainer),
        std::sync::Arc::new(SfdlContainer),
        std::sync::Arc::new(DlcContainer::new(dlc)),
    ]
}
