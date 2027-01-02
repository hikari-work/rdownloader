use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::*;
use crate::status::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashInfo {
    pub kind: HashKind,
    pub hex: String,
    #[serde(default)]
    pub trustworthy: bool,
    #[serde(default)]
    pub forced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArchiveInfo {
    #[serde(default)]
    pub id: Option<i64>,
    #[serde(default)]
    pub auto_extract: bool,
    #[serde(default)]
    pub passwords: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadLink {
    pub id: LinkId,
    pub package_id: PackageId,
    pub url: String,
    #[serde(default)]
    pub url_origin: Option<String>,
    #[serde(default)]
    pub url_container: Option<String>,
    #[serde(default)]
    pub url_content: Option<String>,
    #[serde(default)]
    pub url_referrer: Option<String>,
    #[serde(default)]
    pub url_custom: Option<String>,
    #[serde(default)]
    pub url_protection: UrlProtection,
    pub name: String,
    #[serde(default)]
    pub forced_filename: Option<String>,
    #[serde(default)]
    pub final_filename: Option<String>,
    #[serde(default)]
    pub hoster: String,
    pub plugin_id: PluginId,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub verified_size: Option<i64>,
    #[serde(default)]
    pub bytes_loaded: i64,
    #[serde(default)]
    pub status: LinkStatus,
    #[serde(default)]
    pub status_info: LinkStatusInfo,
    #[serde(default)]
    pub final_state: Option<FinalLinkState>,
    #[serde(default)]
    pub availability: Availability,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub resumeable: Option<bool>,
    #[serde(default)]
    pub chunks: u32,
    #[serde(default)]
    pub chunks_progress: Vec<i64>,
    #[serde(default = "default_speed_limit")]
    pub speed_limit: i64,
    #[serde(default)]
    pub hash_info: Option<HashInfo>,
    #[serde(default)]
    pub archive: Option<ArchiveInfo>,
    #[serde(default)]
    pub extraction_status: Option<ExtractionStatus>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub download_password: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
    #[serde(default)]
    pub finished_at: Option<i64>,
    #[serde(default)]
    pub skip_reason: Option<SkipReason>,
    #[serde(default)]
    pub conditional_skip: Option<ConditionalSkipReason>,
}

fn default_true() -> bool {
    true
}
fn default_speed_limit() -> i64 {
    -1
}

impl DownloadLink {
    #[must_use]
    pub fn new(
        id: LinkId,
        package_id: PackageId,
        url: impl Into<String>,
        plugin_id: PluginId,
        now_ms: i64,
    ) -> Self {
        let url = url.into();
        let name = url_file_name(&url).unwrap_or_else(|| "unknownFileName".to_string());
        let hoster = host_from_url(&url).unwrap_or_default();
        Self {
            id,
            package_id,
            url,
            url_origin: None,
            url_container: None,
            url_content: None,
            url_referrer: None,
            url_custom: None,
            url_protection: UrlProtection::Unset,
            name,
            forced_filename: None,
            final_filename: None,
            hoster,
            plugin_id,
            size: None,
            verified_size: None,
            bytes_loaded: 0,
            status: LinkStatus::empty(),
            status_info: LinkStatusInfo::default(),
            final_state: None,
            availability: Availability::Unchecked,
            priority: Priority::Normal,
            enabled: true,
            resumeable: None,
            chunks: 0,
            chunks_progress: Vec::new(),
            speed_limit: -1,
            hash_info: None,
            archive: None,
            extraction_status: None,
            comment: None,
            download_password: None,
            properties: BTreeMap::new(),
            created: now_ms,
            modified: now_ms,
            finished_at: None,
            skip_reason: None,
            conditional_skip: None,
        }
    }

    /// Effective capped byte total: `None` when unknown (-1).
    pub fn total_bytes(&self) -> Option<i64> {
        self.size.filter(|s| *s >= 0)
    }

    pub fn progress_percent(&self) -> Option<f32> {
        crate::units::percent_loaded(self.bytes_loaded, self.size.unwrap_or(-1))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadPackage {
    pub id: PackageId,
    pub name: String,
    #[serde(default)]
    pub download_folder: String,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default)]
    pub expanded: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
    #[serde(default)]
    pub order: u32,
    #[serde(default)]
    pub sorter_id: Option<String>,
}

impl DownloadPackage {
    #[must_use]
    pub fn new(
        id: PackageId,
        name: impl Into<String>,
        download_folder: impl Into<String>,
        order: u32,
        now_ms: i64,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            download_folder: download_folder.into(),
            comment: None,
            priority: Priority::Normal,
            expanded: true,
            enabled: true,
            created: now_ms,
            modified: now_ms,
            order,
            sorter_id: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackageInfo {
    #[serde(default)]
    pub package_key: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub download_folder: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub priority: Option<Priority>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub auto_extract: Option<bool>,
    #[serde(default)]
    pub ignore_various: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawledLink {
    pub id: LinkId,
    #[serde(default)]
    pub package_id: Option<PackageId>,
    pub url: String,
    #[serde(default)]
    pub url_origin: Option<String>,
    #[serde(default)]
    pub url_container: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hoster: String,
    pub plugin_id: PluginId,
    #[serde(default)]
    pub availability: Availability,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub origin: Option<LinkOrigin>,
    #[serde(default)]
    pub origin_details: Option<Value>,
    #[serde(default)]
    pub archive: Option<ArchiveInfo>,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
}

impl CrawledLink {
    #[must_use]
    pub fn new(id: LinkId, url: impl Into<String>, plugin_id: PluginId, now_ms: i64) -> Self {
        let url = url.into();
        let name = url_file_name(&url).unwrap_or_else(|| "unknownFileName".to_string());
        let hoster = host_from_url(&url).unwrap_or_default();
        Self {
            id,
            package_id: None,
            url,
            url_origin: None,
            url_container: None,
            name,
            hoster,
            plugin_id,
            availability: Availability::Unchecked,
            size: None,
            enabled: true,
            origin: None,
            origin_details: None,
            archive: None,
            properties: BTreeMap::new(),
            created: now_ms,
            modified: now_ms,
        }
    }

    pub fn to_download_link(&self, package_id: PackageId) -> DownloadLink {
        let mut link = DownloadLink::new(
            self.id,
            package_id,
            self.url.clone(),
            self.plugin_id.clone(),
            self.created,
        );
        link.name = self.name.clone();
        link.hoster = self.hoster.clone();
        link.availability = self.availability;
        link.size = self.size;
        link.enabled = self.enabled;
        link.url_origin = self.url_origin.clone();
        link.url_container = self.url_container.clone();
        link.properties = self.properties.clone();
        link.archive = self.archive.clone();
        link.modified = self.modified;
        link
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawledPackage {
    pub id: PackageId,
    pub name: String,
    #[serde(default)]
    pub kind: CrawledPackageKind,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub download_folder: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default)]
    pub expanded: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub order: u32,
    #[serde(default)]
    pub sorter_id: Option<String>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
}

impl CrawledPackage {
    #[must_use]
    pub fn new(
        id: PackageId,
        name: impl Into<String>,
        kind: CrawledPackageKind,
        order: u32,
        now_ms: i64,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            kind,
            comment: None,
            download_folder: None,
            priority: Priority::Normal,
            expanded: true,
            enabled: true,
            order,
            sorter_id: None,
            created: now_ms,
            modified: now_ms,
            properties: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCollectingJob {
    pub id: JobId,
    pub origin: LinkOrigin,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub custom_source_url: Option<String>,
    #[serde(default)]
    pub deep_analyse: bool,
    #[serde(default)]
    pub crawler_password: Option<String>,
    #[serde(default)]
    pub archive_passwords: Vec<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub destination_folder: Option<String>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub auto_confirm: Option<bool>,
    #[serde(default)]
    pub created: i64,
}

impl LinkCollectingJob {
    #[must_use]
    pub fn new(id: JobId, origin: LinkOrigin, text: impl Into<String>, now_ms: i64) -> Self {
        Self {
            id,
            origin,
            text: Some(text.into()),
            custom_source_url: None,
            deep_analyse: false,
            crawler_password: None,
            archive_passwords: Vec::new(),
            package_name: None,
            destination_folder: None,
            auto_start: None,
            auto_confirm: None,
            created: now_ms,
        }
    }
    /// Text is consumed exactly once.
    pub fn take_text(&mut self) -> Option<String> {
        self.text.take()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlRule {
    pub id: RuleId,
    pub pattern: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkCrawlerRule {
    pub id: RuleId,
    pub name: String,
    pub rule_type: String,
    pub pattern: String,
    #[serde(default)]
    pub package_name_pattern: Option<String>,
    #[serde(default)]
    pub password_pattern: Option<String>,
    #[serde(default)]
    pub form_pattern: Option<String>,
    #[serde(default)]
    pub cookies: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub property_patterns: BTreeMap<String, String>,
    #[serde(default = "default_minus_one")]
    pub max_decrypt_depth: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub logging: bool,
    #[serde(default)]
    pub update_cookies: bool,
    #[serde(default)]
    pub submit_form: bool,
}

fn default_minus_one() -> i32 {
    -1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountInfo {
    #[serde(default)]
    pub hoster: String,
    #[serde(default)]
    pub account_type: AccountType,
    #[serde(default)]
    pub valid: bool,
    #[serde(default)]
    pub error: AccountError,
    #[serde(default)]
    pub error_string: Option<String>,
    #[serde(default)]
    pub status_string: Option<String>,
    #[serde(default)]
    pub traffic_left: Option<i64>,
    #[serde(default)]
    pub traffic_max: Option<i64>,
    #[serde(default)]
    pub traffic_refill: bool,
    #[serde(default)]
    pub traffic_reset_time: Option<i64>,
    #[serde(default)]
    pub valid_until: Option<i64>,
    #[serde(default)]
    pub tmp_disabled_until: Option<i64>,
    #[serde(default)]
    pub max_simultaneous_downloads: Option<u32>,
    #[serde(default)]
    pub concurrent_use_possible: bool,
    #[serde(default)]
    pub account_balance: Option<f64>,
    #[serde(default)]
    pub balance_currency: Option<String>,
    #[serde(default)]
    pub supported_hosts: Vec<String>,
    #[serde(default)]
    pub last_checked: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountInfoPatch {
    #[serde(default)]
    pub account_type: Option<AccountType>,
    #[serde(default)]
    pub traffic_left: Option<Option<i64>>,
    #[serde(default)]
    pub traffic_max: Option<Option<i64>>,
    #[serde(default)]
    pub valid_until: Option<Option<i64>>,
    #[serde(default)]
    pub tmp_disabled_until: Option<Option<i64>>,
    #[serde(default)]
    pub status_string: Option<String>,
    #[serde(default)]
    pub supported_hosts: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: AccountId,
    pub hoster: String,
    pub username: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub info: AccountInfo,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountReference {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub account_id: Option<AccountId>,
    #[serde(default)]
    pub is_free: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountGroup {
    pub name: String,
    #[serde(default = "default_rule_mode")]
    pub mode: HosterRuleMode,
    #[serde(default)]
    pub refs: Vec<AccountReference>,
}

fn default_rule_mode() -> HosterRuleMode {
    HosterRuleMode::Random
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HosterRule {
    pub id: RuleId,
    pub hoster: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub groups: Vec<AccountGroup>,
    #[serde(default)]
    pub modified: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRule {
    pub id: RuleId,
    pub domain_pattern: String,
    #[serde(default)]
    pub account_pattern: Option<String>,
    #[serde(default)]
    pub plugin_pattern: Option<String>,
    #[serde(default)]
    pub filename_pattern: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub max_simultaneous_downloads: u32,
    #[serde(default)]
    pub max_chunks: Option<u32>,
    #[serde(default)]
    pub allow_exceed_global_limit: bool,
    #[serde(default)]
    pub position: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackagizerRule {
    pub id: RuleId,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub order: i32,
    #[serde(default)]
    pub conditions: Vec<Value>,
    #[serde(default)]
    pub actions: BTreeMap<String, Value>,
    #[serde(default)]
    pub stop_after_this_rule: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkFilterRule {
    pub id: RuleId,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub accept: bool,
    #[serde(default)]
    pub conditions: Vec<Value>,
    #[serde(default)]
    pub order: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScheduleEntry {
    pub id: RuleId,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub entry: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScriptEntry {
    pub id: RuleId,
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub trigger: String,
    #[serde(default)]
    pub trigger_settings: Value,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrawlJob {
    pub id: RuleId,
    pub url: String,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub download_folder: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub priority: Option<Priority>,
    #[serde(default)]
    pub auto_start: Option<bool>,
    #[serde(default)]
    pub auto_confirm: Option<bool>,
    #[serde(default)]
    pub deep_analyse: Option<bool>,
    #[serde(default)]
    pub crawler_password: Option<String>,
    #[serde(default)]
    pub archive_passwords: Vec<String>,
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptchaChallenge {
    pub id: CaptchaId,
    pub hoster: String,
    pub kind: CaptchaKind,
    #[serde(default)]
    pub site_url: Option<String>,
    #[serde(default)]
    pub image_png: Option<Vec<u8>>,
    #[serde(default)]
    pub timeout_ms: i64,
    #[serde(default)]
    pub login: bool,
    #[serde(default)]
    pub properties: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaptchaKind {
    Image,
    Click,
    MultiClick,
    Recaptcha,
    Hcaptcha,
    Turnstile,
    Geetest,
    Pow,
    Altcha,
    CutCaptcha,
    Oauth,
}

/// Transport-neutral cookie handed back with a captcha answer.
///
/// Carries the subset of `Set-Cookie` state needed to replay a clearance cookie
/// into the requesting profile. A cookie with value `"deleted"` or key `"deleted"`
/// is a deletion marker that clears matching cookies in the target jar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptchaCookie {
    /// Cookie name.
    pub key: String,
    /// Cookie value, or `"deleted"` for a deletion marker.
    pub value: String,
    /// Origin host the cookie was received from.
    pub host: String,
    /// Cookie domain, lowercase, no leading dot.
    pub domain: String,
    /// Cookie path.
    pub path: String,
    /// HTTPS-only flag.
    pub secure: bool,
    /// Host-only (no `Domain` attribute) vs domain matching.
    pub host_only: bool,
    /// Not exposed to scripts.
    pub http_only: bool,
    /// Absolute expiry in epoch ms; `None` means session cookie.
    pub expires_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CaptchaAnswer {
    Text(String),
    Point {
        x: u32,
        y: u32,
    },
    Points(Vec<(u32, u32)>),
    Token(String),
    /// Token plus cookies scoped to the requesting profile (e.g. `cf_clearance`).
    TokenWithCookies {
        token: String,
        cookies: Vec<CaptchaCookie>,
    },
    OauthAccount(String),
}

impl CaptchaChallenge {
    #[must_use]
    pub fn new(
        id: CaptchaId,
        hoster: impl Into<String>,
        kind: CaptchaKind,
        timeout_ms: i64,
    ) -> Self {
        Self {
            id,
            hoster: hoster.into(),
            kind,
            site_url: None,
            image_png: None,
            timeout_ms,
            login: false,
            properties: BTreeMap::new(),
        }
    }
}

/// Extract bare host (lowercase, no port) from a URL-ish string.
pub fn host_from_url(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    Some(host)
}

/// Extract last path segment as a best-effort filename.
pub fn url_file_name(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let seg = u.path_segments()?.next_back()?;
    let decoded = percent_decode(seg);
    if decoded.trim().is_empty() {
        None
    } else {
        Some(decoded)
    }
}

/// Name HLS output `.mp4`: replace `.ts`, keep `.mp4`, append otherwise.
pub fn hls_output_filename(name: &str) -> String {
    let base = name.trim();
    let base = if base.is_empty() { "video" } else { base };
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(".mp4") {
        base.to_string()
    } else if lower.ends_with(".ts") {
        format!("{}.mp4", &base[..base.len() - 3])
    } else {
        format!("{base}.mp4")
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Convenience for constructing an Arc-shared default plugin id placeholder.
pub fn unresolved_plugin_id() -> PluginId {
    PluginId::parse("hoster:unresolved").expect("static plugin id")
}

pub type SharedJson = Arc<Value>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_defaults_and_invariants() {
        let link = DownloadLink::new(
            LinkId(1),
            PackageId(2),
            "https://example.com/files/a%20b.zip?x=1",
            unresolved_plugin_id(),
            42,
        );
        assert_eq!(link.name, "a b.zip");
        assert_eq!(link.hoster, "example.com");
        assert_eq!(link.bytes_loaded, 0);
        assert_eq!(link.size, None);
        assert_eq!(link.priority, Priority::Normal);
        assert!(link.enabled);
        assert_eq!(link.created, 42);
        assert_eq!(link.progress_percent(), None);
    }

    #[test]
    fn collecting_job_text_consumed_once() {
        let mut job =
            LinkCollectingJob::new(JobId(1), LinkOrigin::AddLinksDialog, "https://a.test/x", 0);
        assert_eq!(job.take_text().as_deref(), Some("https://a.test/x"));
        assert!(job.take_text().is_none());
    }

    #[test]
    fn crawled_to_download_preserves_fields() {
        let mut c = CrawledLink::new(
            LinkId(7),
            "https://example.com/f.bin",
            PluginId::hoster("example.com"),
            10,
        );
        c.size = Some(100);
        c.availability = Availability::Online;
        let d = c.to_download_link(PackageId(9));
        assert_eq!(d.id, LinkId(7));
        assert_eq!(d.package_id, PackageId(9));
        assert_eq!(d.size, Some(100));
        assert_eq!(d.availability, Availability::Online);
    }
}
