//! `.crawljob` parser (docs 13 §6.2) and EventScripter trigger enum (domain 04 §3.11).

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use rd_core::{CrawledLink, PackagizerContext, Priority};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::packagizer::rule::{parse_priority_str, priority_serde, priority_to_legacy_str};
use crate::props;

/// Maximum accepted `.crawljob` input size (1 MiB).
pub const MAX_CRAWLJOB_BYTES: usize = 1_048_576;
/// Maximum accepted single field value length (characters).
pub const MAX_CRAWLJOB_FIELD_CHARS: usize = 65_536;
/// Maximum accepted crawl text length (characters).
pub const MAX_CRAWLJOB_TEXT_CHARS: usize = 524_288;

fn default_true() -> bool {
    true
}

/// Legacy tri-state boolean (`UNSET` / `TRUE` / `FALSE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum BooleanStatus {
    #[default]
    Unset,
    True,
    False,
}

impl BooleanStatus {
    /// Parses `TRUE`/`FALSE`/`UNSET`/`null` case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Some(Self::True),
            "false" => Some(Self::False),
            "unset" | "null" | "" => Some(Self::Unset),
            _ => None,
        }
    }

    /// Boolean value (`UNSET` -> `None`).
    #[must_use]
    pub fn as_bool(self) -> Option<bool> {
        match self {
            Self::Unset => None,
            Self::True => Some(true),
            Self::False => Some(false),
        }
    }

    /// True when the value is not `UNSET`.
    #[must_use]
    pub fn is_set(self) -> bool {
        self != Self::Unset
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "UNSET",
            Self::True => "TRUE",
            Self::False => "FALSE",
        }
    }
}

impl Serialize for BooleanStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for BooleanStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Option::<Value>::deserialize(deserializer)?;
        Ok(match value {
            None => Self::Unset,
            Some(Value::Bool(true)) => Self::True,
            Some(Value::Bool(false)) => Self::False,
            Some(Value::String(s)) => Self::parse(&s).unwrap_or(Self::Unset),
            _ => Self::Unset,
        })
    }
}

/// Crawl job type (only `NORMAL` exists in v1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrawlJobType {
    #[default]
    Normal,
}

/// Parsed `.crawljob` entry (legacy `CrawlJobStorable`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrawlJob {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub chunks: Option<i32>,
    #[serde(default)]
    pub auto_confirm: BooleanStatus,
    #[serde(default)]
    pub auto_start: BooleanStatus,
    #[serde(default)]
    pub forced_start: BooleanStatus,
    #[serde(default)]
    pub extract_after_download: BooleanStatus,
    #[serde(default)]
    pub enabled: BooleanStatus,
    #[serde(default = "default_true")]
    pub add_offline_link: bool,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub package_key: Option<String>,
    #[serde(
        default,
        serialize_with = "priority_serde::serialize",
        deserialize_with = "priority_serde::deserialize"
    )]
    pub priority: Option<Priority>,
    #[serde(default)]
    pub download_folder: Option<String>,
    #[serde(default)]
    pub extract_passwords: Vec<String>,
    #[serde(default)]
    pub download_password: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default = "default_true")]
    pub overwrite_packagizer_enabled: bool,
    #[serde(default)]
    pub set_before_packagizer_enabled: bool,
    #[serde(default)]
    pub deep_analyse_enabled: bool,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default, rename = "type", alias = "job_type")]
    pub job_type: CrawlJobType,
}

impl Default for CrawlJob {
    fn default() -> Self {
        Self {
            filename: None,
            chunks: None,
            auto_confirm: BooleanStatus::Unset,
            auto_start: BooleanStatus::Unset,
            forced_start: BooleanStatus::Unset,
            extract_after_download: BooleanStatus::Unset,
            enabled: BooleanStatus::Unset,
            add_offline_link: true,
            package_name: None,
            package_key: None,
            priority: None,
            download_folder: None,
            extract_passwords: Vec::new(),
            download_password: None,
            comment: None,
            overwrite_packagizer_enabled: true,
            set_before_packagizer_enabled: false,
            deep_analyse_enabled: false,
            text: None,
            job_type: CrawlJobType::Normal,
        }
    }
}

impl CrawlJob {
    /// Modifier runs before the packagizer.
    #[must_use]
    pub fn applies_before_packagizer(&self) -> bool {
        !self.overwrite_packagizer_enabled || self.set_before_packagizer_enabled
    }

    /// Modifier runs after the packagizer (post-packagizer).
    #[must_use]
    pub fn applies_after_packagizer(&self) -> bool {
        self.overwrite_packagizer_enabled
    }

    /// Applies job fields to a crawled link and packagizer context (modifier semantics).
    pub fn apply_to(&self, link: &mut CrawledLink, ctx: &mut PackagizerContext) {
        let mut dpi = props::desired_package_info(link);
        let mut dpi_changed = false;
        if let Some(filename) = &self.filename {
            link.name = filename.clone();
            link.properties.insert(
                props::FORCED_FILENAME.to_owned(),
                Value::String(filename.clone()),
            );
        }
        if let Some(name) = &self.package_name {
            dpi.name = Some(name.clone());
            ctx.package_name = Some(name.clone());
            dpi_changed = true;
        }
        if let Some(key) = &self.package_key {
            dpi.package_key = Some(key.clone());
            dpi_changed = true;
        }
        if let Some(folder) = &self.download_folder {
            dpi.download_folder = Some(folder.clone());
            ctx.download_folder = Some(folder.clone());
            dpi_changed = true;
        }
        if let Some(priority) = self.priority {
            dpi.priority = Some(priority);
            link.properties.insert(
                props::PRIORITY.to_owned(),
                Value::String(priority_to_legacy_str(priority).to_owned()),
            );
            dpi_changed = true;
        }
        if let Some(comment) = &self.comment {
            link.properties
                .insert(props::COMMENT.to_owned(), Value::String(comment.clone()));
        }
        if let Some(chunks) = self.chunks {
            if chunks > 0 {
                link.properties
                    .insert(props::CHUNKS.to_owned(), serde_json::json!(chunks));
            }
        }
        if let Some(enabled) = self.enabled.as_bool() {
            link.enabled = enabled;
        }
        if let Some(auto) = self.extract_after_download.as_bool() {
            link.properties
                .insert(props::AUTO_EXTRACT.to_owned(), Value::Bool(auto));
            let archive = link.archive.get_or_insert_with(Default::default);
            archive.auto_extract = auto;
        }
        if let Some(confirm) = self.auto_confirm.as_bool() {
            link.properties
                .insert(props::AUTO_CONFIRM.to_owned(), Value::Bool(confirm));
        }
        if let Some(start) = self.auto_start.as_bool() {
            link.properties
                .insert(props::AUTO_START.to_owned(), Value::Bool(start));
        }
        if let Some(forced) = self.forced_start.as_bool() {
            link.properties
                .insert(props::FORCED_AUTO_START.to_owned(), Value::Bool(forced));
        }
        if !self.extract_passwords.is_empty() {
            let archive = link.archive.get_or_insert_with(Default::default);
            for password in &self.extract_passwords {
                if !archive.passwords.contains(password) {
                    archive.passwords.push(password.clone());
                }
            }
        }
        if let Some(password) = &self.download_password {
            link.properties.insert(
                "downloadPassword".to_owned(),
                Value::String(password.clone()),
            );
        }
        if dpi_changed {
            props::set_desired_package_info(link, &dpi);
        }
    }
}

/// Parses the first entry of a `.crawljob` document; `None` for zero-length/invalid input.
#[must_use]
pub fn parse_crawljob(input: &str) -> Option<CrawlJob> {
    parse_crawljobs(input).into_iter().next()
}

/// Parses every entry in a `.crawljob` document (repeated keys delimit entries).
#[must_use]
pub fn parse_crawljobs(input: &str) -> Vec<CrawlJob> {
    if input.is_empty() {
        return Vec::new();
    }
    if input.len() > MAX_CRAWLJOB_BYTES {
        tracing::warn!(
            bytes = input.len(),
            limit = MAX_CRAWLJOB_BYTES,
            "crawljob ignored: file too large"
        );
        return Vec::new();
    }
    let mut results = Vec::new();
    let mut current: Option<CrawlJob> = None;
    let mut has_fields = false;
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut rest_lines: Option<Vec<String>> = None;
    let mut raw_lines: Vec<String> = Vec::new();

    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(lines) = &mut rest_lines {
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if is_url_line(trimmed) {
            raw_lines.push(trimmed.to_owned());
            continue;
        }
        let Some(eq) = trimmed.find('=') else {
            tracing::debug!("crawljob: skipping malformed line without '='");
            continue;
        };
        if eq == 0 {
            tracing::debug!("crawljob: skipping line with empty key");
            continue;
        }
        let key = trimmed[..eq].trim();
        let value = trimmed[eq + 1..].trim();
        let key_lower = key.to_ascii_lowercase();

        if key_lower == "resttext" || key_lower == "text" {
            let mut lines = Vec::new();
            if !value.is_empty() && value.chars().count() <= MAX_CRAWLJOB_TEXT_CHARS {
                lines.push(value.to_owned());
            }
            rest_lines = Some(lines);
            continue;
        }
        if !is_known_key(&key_lower) {
            tracing::debug!(key = %key, "crawljob: unknown key ignored");
            continue;
        }
        if seen_keys.contains(&key_lower) {
            if let Some(job) = current.take() {
                if has_fields {
                    results.push(job);
                }
            }
            has_fields = false;
            seen_keys.clear();
        }
        seen_keys.insert(key_lower.clone());
        if value.is_empty() {
            tracing::debug!(key = %key, "crawljob: empty value ignored");
            continue;
        }
        if value.chars().count() > MAX_CRAWLJOB_FIELD_CHARS {
            tracing::warn!(key = %key, "crawljob: field value too long, ignored");
            continue;
        }
        let job = current.get_or_insert_with(CrawlJob::default);
        if apply_key(job, &key_lower, value) {
            has_fields = true;
        }
    }

    let text_parts = rest_lines.unwrap_or_default();
    let mut combined_text: Vec<String> = Vec::new();
    combined_text.extend(raw_lines);
    combined_text.extend(text_parts);
    if !combined_text.is_empty() {
        let mut text = combined_text.join("\n");
        if text.chars().count() > MAX_CRAWLJOB_TEXT_CHARS {
            tracing::warn!("crawljob: text too long, truncated");
            text = text.chars().take(MAX_CRAWLJOB_TEXT_CHARS).collect();
        }
        let job = current.get_or_insert_with(CrawlJob::default);
        job.text = Some(match job.text.take() {
            Some(existing) if !existing.is_empty() => format!("{existing}\n{text}"),
            _ => text,
        });
        has_fields = true;
    }
    if let Some(job) = current {
        if has_fields {
            results.push(job);
        }
    }
    results
}

fn is_url_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("magnet:")
}

fn is_known_key(key: &str) -> bool {
    matches!(
        key,
        "filename"
            | "chunks"
            | "autoconfirm"
            | "autostart"
            | "forcedstart"
            | "extractafterdownload"
            | "enabled"
            | "addofflinelink"
            | "packagename"
            | "packagekey"
            | "priority"
            | "downloadfolder"
            | "extractpasswords"
            | "downloadpassword"
            | "comment"
            | "overwritepackagizerenabled"
            | "setbeforepackagizerenabled"
            | "deepanalyseenabled"
            | "type"
    )
}

fn apply_key(job: &mut CrawlJob, key: &str, value: &str) -> bool {
    match key {
        "filename" => {
            job.filename = Some(unquote(value));
            true
        }
        "chunks" => match value.trim().parse::<i32>() {
            Ok(v) => {
                job.chunks = Some(v);
                true
            }
            Err(_) => {
                tracing::debug!(value = %value, "crawljob: invalid chunks");
                false
            }
        },
        "autoconfirm" | "autostart" | "forcedstart" | "extractafterdownload" | "enabled" => {
            let Some(status) = BooleanStatus::parse(value) else {
                tracing::debug!(key = %key, value = %value, "crawljob: invalid boolean status");
                return false;
            };
            match key {
                "autoconfirm" => job.auto_confirm = status,
                "autostart" => job.auto_start = status,
                "forcedstart" => job.forced_start = status,
                "extractafterdownload" => job.extract_after_download = status,
                _ => job.enabled = status,
            }
            true
        }
        "addofflinelink" => match parse_bool_strict(value) {
            Some(v) => {
                job.add_offline_link = v;
                true
            }
            None => {
                tracing::debug!(value = %value, "crawljob: invalid addOfflineLink");
                false
            }
        },
        "packagename" => {
            job.package_name = Some(unquote(value));
            true
        }
        "packagekey" => {
            job.package_key = Some(unquote(value));
            true
        }
        "priority" => match parse_priority_str(value) {
            Some(p) => {
                job.priority = Some(p);
                true
            }
            None => {
                tracing::debug!(value = %value, "crawljob: invalid priority");
                false
            }
        },
        "downloadfolder" => {
            job.download_folder = Some(unquote(value));
            true
        }
        "extractpasswords" => {
            let passwords = parse_passwords(value);
            if passwords.is_empty() {
                false
            } else {
                job.extract_passwords = passwords;
                true
            }
        }
        "downloadpassword" => {
            job.download_password = Some(unquote(value));
            true
        }
        "comment" => {
            job.comment = Some(unquote(value));
            true
        }
        "overwritepackagizerenabled" => match parse_bool_strict(value) {
            Some(v) => {
                job.overwrite_packagizer_enabled = v;
                true
            }
            None => {
                tracing::debug!(value = %value, "crawljob: invalid overwritePackagizerEnabled");
                false
            }
        },
        "setbeforepackagizerenabled" => match parse_bool_strict(value) {
            Some(v) => {
                job.set_before_packagizer_enabled = v;
                true
            }
            None => {
                tracing::debug!(value = %value, "crawljob: invalid setBeforePackagizerEnabled");
                false
            }
        },
        "deepanalyseenabled" => match parse_bool_strict(value) {
            Some(v) => {
                job.deep_analyse_enabled = v;
                true
            }
            None => {
                tracing::debug!(value = %value, "crawljob: invalid deepAnalyseEnabled");
                false
            }
        },
        "type" => {
            if value.trim().eq_ignore_ascii_case("NORMAL") {
                job.job_type = CrawlJobType::Normal;
                true
            } else {
                tracing::debug!(value = %value, "crawljob: unknown type");
                false
            }
        }
        _ => false,
    }
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.starts_with('"') {
        if let Ok(parsed) = serde_json::from_str::<String>(trimmed) {
            return parsed;
        }
    }
    trimmed.to_owned()
}

fn parse_bool_strict(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_passwords(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    if value.trim().starts_with('[') {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(value.trim()) {
            for item in items {
                if !item.is_empty() && !out.contains(&item) {
                    out.push(item);
                }
            }
            return out;
        }
    }
    for part in value.split(',') {
        let part = unquote(part.trim());
        if !part.is_empty() && !out.contains(&part) {
            out.push(part);
        }
    }
    out
}

/// EventScripter triggers (domain 04 §3.11, docs 13 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventTrigger {
    OnDownloadControllerStart,
    OnDownloadControllerStopped,
    OnPackageFinished,
    OnGenericExtraction,
    OnArchiveExtracted,
    OnJdownloaderStarted,
    None,
    OnOutgoingRemoteApiEvent,
    OnNewFile,
    OnNewCrawlerJob,
    OnFinishedCrawlerJob,
    OnNewLink,
    OnPackagizer,
    OnDownloadsPause,
    OnDownloadsRunning,
    OnDownloadsStopped,
    ReconnectBefore,
    ReconnectAfter,
    CaptchaChallengeBefore,
    CaptchaChallengeAfter,
    Interval,
    ToolbarButton,
    MainMenuButton,
    DownloadTableContextMenuButton,
    LinkgrabberTableContextMenuButton,
    DownloadTableBottomBarButton,
    LinkgrabberBottomBarButton,
    TrayButton,
}

impl EventTrigger {
    /// All 28 triggers in legacy enum order.
    pub const ALL: [EventTrigger; 28] = [
        Self::OnDownloadControllerStart,
        Self::OnDownloadControllerStopped,
        Self::OnPackageFinished,
        Self::OnGenericExtraction,
        Self::OnArchiveExtracted,
        Self::OnJdownloaderStarted,
        Self::None,
        Self::OnOutgoingRemoteApiEvent,
        Self::OnNewFile,
        Self::OnNewCrawlerJob,
        Self::OnFinishedCrawlerJob,
        Self::OnNewLink,
        Self::OnPackagizer,
        Self::OnDownloadsPause,
        Self::OnDownloadsRunning,
        Self::OnDownloadsStopped,
        Self::ReconnectBefore,
        Self::ReconnectAfter,
        Self::CaptchaChallengeBefore,
        Self::CaptchaChallengeAfter,
        Self::Interval,
        Self::ToolbarButton,
        Self::MainMenuButton,
        Self::DownloadTableContextMenuButton,
        Self::LinkgrabberTableContextMenuButton,
        Self::DownloadTableBottomBarButton,
        Self::LinkgrabberBottomBarButton,
        Self::TrayButton,
    ];

    /// Parses the enum name case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_uppercase();
        Self::ALL.into_iter().find(|t| t.as_str() == s)
    }

    /// SCREAMING_SNAKE_CASE trigger name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnDownloadControllerStart => "ON_DOWNLOAD_CONTROLLER_START",
            Self::OnDownloadControllerStopped => "ON_DOWNLOAD_CONTROLLER_STOPPED",
            Self::OnPackageFinished => "ON_PACKAGE_FINISHED",
            Self::OnGenericExtraction => "ON_GENERIC_EXTRACTION",
            Self::OnArchiveExtracted => "ON_ARCHIVE_EXTRACTED",
            Self::OnJdownloaderStarted => "ON_JDOWNLOADER_STARTED",
            Self::None => "NONE",
            Self::OnOutgoingRemoteApiEvent => "ON_OUTGOING_REMOTE_API_EVENT",
            Self::OnNewFile => "ON_NEW_FILE",
            Self::OnNewCrawlerJob => "ON_NEW_CRAWLER_JOB",
            Self::OnFinishedCrawlerJob => "ON_FINISHED_CRAWLER_JOB",
            Self::OnNewLink => "ON_NEW_LINK",
            Self::OnPackagizer => "ON_PACKAGIZER",
            Self::OnDownloadsPause => "ON_DOWNLOADS_PAUSE",
            Self::OnDownloadsRunning => "ON_DOWNLOADS_RUNNING",
            Self::OnDownloadsStopped => "ON_DOWNLOADS_STOPPED",
            Self::ReconnectBefore => "RECONNECT_BEFORE",
            Self::ReconnectAfter => "RECONNECT_AFTER",
            Self::CaptchaChallengeBefore => "CAPTCHA_CHALLENGE_BEFORE",
            Self::CaptchaChallengeAfter => "CAPTCHA_CHALLENGE_AFTER",
            Self::Interval => "INTERVAL",
            Self::ToolbarButton => "TOOLBAR_BUTTON",
            Self::MainMenuButton => "MAIN_MENU_BUTTON",
            Self::DownloadTableContextMenuButton => "DOWNLOAD_TABLE_CONTEXT_MENU_BUTTON",
            Self::LinkgrabberTableContextMenuButton => "LINKGRABBER_TABLE_CONTEXT_MENU_BUTTON",
            Self::DownloadTableBottomBarButton => "DOWNLOAD_TABLE_BOTTOM_BAR_BUTTON",
            Self::LinkgrabberBottomBarButton => "LINKGRABBER_BOTTOM_BAR_BUTTON",
            Self::TrayButton => "TRAY_BUTTON",
        }
    }

    /// Whether synchronous execution is supported (docs 13 §7.1).
    #[must_use]
    pub fn is_synchronous_supported(self) -> bool {
        !matches!(
            self,
            Self::OnJdownloaderStarted
                | Self::None
                | Self::OnOutgoingRemoteApiEvent
                | Self::OnNewFile
                | Self::OnDownloadsPause
                | Self::OnDownloadsRunning
                | Self::OnDownloadsStopped
                | Self::ToolbarButton
                | Self::MainMenuButton
                | Self::DownloadTableContextMenuButton
                | Self::LinkgrabberTableContextMenuButton
                | Self::DownloadTableBottomBarButton
                | Self::LinkgrabberBottomBarButton
                | Self::TrayButton
        )
    }

    /// Whether synchronous execution is the default.
    #[must_use]
    pub fn is_default_synchronous(self) -> bool {
        matches!(
            self,
            Self::OnNewCrawlerJob
                | Self::OnNewLink
                | Self::OnPackagizer
                | Self::ReconnectBefore
                | Self::ReconnectAfter
                | Self::CaptchaChallengeBefore
                | Self::CaptchaChallengeAfter
        )
    }
}

impl fmt::Display for EventTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EventTrigger {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown event trigger: {s}"))
    }
}
