//! Plugin traits; all are object-safe and implemented by stateless prototypes.

use std::time::Duration;

use async_trait::async_trait;
use rd_core::{AccountInfo, Availability, CaptchaAnswer, CaptchaChallenge, DownloadLink, PluginId};
use url::Url;

use crate::config::PluginConfigSchema;
use crate::context::{
    AccountHandle, ContainerInput, CrawlContext, CryptedLink, DownloadableSpec, FileInfo,
    HostLimits, PluginContext, RawLink, UserInputRequest,
};
use crate::error::PluginError;
use crate::features::PluginFeatures;

/// Host plugin: availability check and download resolution for one host or multihost.
///
/// Deviation from the design-doc sketch: methods take `&mut DownloadLink` directly instead of a
/// borrowed `LinkCheckCtx`/`DownloadContext`; [`crate::context::LinkCheckCtx`] bundles the same
/// arguments for callers that prefer one handle.
#[async_trait]
pub trait HostPlugin: Send + Sync {
    /// Stable plugin identifier.
    fn id(&self) -> &PluginId;

    /// Capability flags advertised by this plugin.
    fn features(&self) -> PluginFeatures;

    /// Decided before URL work for multihost/assign/generic dispatch.
    fn can_handle(
        &self,
        _link: &DownloadLink,
        _account: Option<&AccountHandle>,
        _cx: &PluginContext,
    ) -> bool {
        true
    }

    /// Availability check; must never solve captchas or ask for user input.
    async fn check_link(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<Availability, PluginError>;

    /// File information request; defaults to mapping [`Self::check_link`] into a [`FileInfo`].
    async fn request_file_information(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<FileInfo, PluginError> {
        let availability = self.check_link(link, account, cx).await?;
        if availability == Availability::Offline {
            return Err(PluginError::offline("link offline"));
        }
        Ok(FileInfo {
            name: link.name.clone(),
            size: link.size,
            hash_info: link.hash_info.clone(),
            availability: Some(availability),
        })
    }

    /// Dispatch by account: multihost account → `handle_multihost`, plugin-host account →
    /// `handle_premium`, otherwise `handle_free`.
    async fn handle(
        &self,
        link: &mut DownloadLink,
        account: Option<&AccountHandle>,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        match account {
            Some(acc) if acc.host_matches(self.id().name()) => {
                self.handle_premium(link, acc, cx).await
            }
            Some(acc) if acc.multihost => self.handle_multihost(link, acc, cx).await,
            _ => self.handle_free(link, cx).await,
        }
    }

    /// Resolve a free download.
    async fn handle_free(
        &self,
        link: &mut DownloadLink,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError>;

    /// Resolve a premium download for an account of this host.
    async fn handle_premium(
        &self,
        link: &mut DownloadLink,
        account: &AccountHandle,
        cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError>;

    /// Resolve a multihost download; unsupported by default.
    async fn handle_multihost(
        &self,
        _link: &mut DownloadLink,
        _account: &AccountHandle,
        _cx: &PluginContext,
    ) -> Result<DownloadableSpec, PluginError> {
        Err(PluginError::defect(
            "multihost not supported by this plugin",
        ))
    }

    /// Maximum parallel chunks this plugin supports.
    fn max_chunks(&self) -> u32 {
        1
    }

    /// Whether downloads may be resumed with range requests.
    fn resumeable(&self, _link: &DownloadLink, _account: Option<&AccountHandle>) -> bool {
        false
    }

    /// Per-account slot and inter-start gap limits.
    fn limits(&self, _account: Option<&AccountHandle>) -> HostLimits {
        HostLimits::default()
    }

    /// Minimum gap between connection starts for this host.
    fn timegap_between_connections(&self) -> Duration {
        Duration::from_millis(50)
    }

    /// Billable bytes required for a download.
    fn traffic_required(&self, _account: &AccountHandle, bytes: u64) -> u64 {
        bytes
    }

    /// Hook called after traffic accounting finishes.
    fn on_traffic_done(&self, _account: &AccountHandle, _bytes: u64, _cx: &PluginContext) {}

    /// Refresh account information.
    async fn fetch_account_info(
        &self,
        _account: &mut AccountHandle,
        _cx: &PluginContext,
    ) -> Result<AccountInfo, PluginError> {
        Err(PluginError::defect(
            "account info not supported by this plugin",
        ))
    }

    /// Solve a captcha challenge for a download; unsupported by default.
    async fn solve_captcha(
        &self,
        _link: &mut DownloadLink,
        _challenge: &CaptchaChallenge,
        _cx: &PluginContext,
    ) -> Result<CaptchaAnswer, PluginError> {
        Err(PluginError::defect(
            "captcha solving not supported by this plugin",
        ))
    }

    /// Static config schema for this plugin.
    fn config_schema(&self) -> Option<&'static PluginConfigSchema> {
        None
    }

    /// Map an alias host to the canonical host handled by this plugin.
    fn rewrite_host(&self, _host: &str) -> Option<String> {
        None
    }
}

/// Decrypter plugin: turns crypted links into streamed crawl results.
#[async_trait]
pub trait DecrypterPlugin: Send + Sync {
    /// Stable plugin identifier.
    fn id(&self) -> &PluginId;

    /// Capability flags advertised by this plugin.
    fn features(&self) -> PluginFeatures;

    /// Narrowing check after manifest URL patterns matched.
    fn can_handle(&self, _url: &Url, _cx: &CrawlContext) -> bool {
        true
    }

    /// Per-plugin concurrent decrypt permits.
    fn max_concurrent(&self) -> usize {
        1
    }

    /// Optional recursion depth bound.
    fn max_decrypt_depth(&self) -> Option<u32> {
        None
    }

    /// Decrypt and stream results through [`CrawlContext::distribute`].
    async fn decrypt(&self, input: CryptedLink, cx: &mut CrawlContext) -> Result<(), PluginError>;

    /// Passwords known from the crawl job before prompting the user.
    fn pre_set_passwords(&self) -> Vec<String> {
        Vec::new()
    }

    /// Ask the user for input through the host dialog channel.
    async fn ask_user_input(
        &self,
        _req: &UserInputRequest,
        _cx: &CrawlContext,
    ) -> Result<String, PluginError> {
        Err(PluginError::defect(
            "user input not supported by this plugin",
        ))
    }
}

/// Container plugin: decrypts container files into raw links.
#[async_trait]
pub trait ContainerPlugin: Send + Sync {
    /// Stable plugin identifier.
    fn id(&self) -> &PluginId;

    /// File extensions handled by this plugin, including the leading dot.
    fn extensions(&self) -> &'static [&'static str];

    /// Match by extension and/or magic bytes.
    fn can_handle(&self, input: &ContainerInput) -> bool;

    /// Decrypt the container into raw links.
    async fn decrypt(
        &self,
        input: ContainerInput,
        cx: &CrawlContext,
    ) -> Result<Vec<RawLink>, PluginError>;

    /// Hide contained links from the UI (legacy `PluginsC.hideLinks`).
    fn hides_links(&self) -> bool {
        false
    }
}
