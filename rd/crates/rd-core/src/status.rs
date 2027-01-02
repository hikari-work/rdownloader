use serde::{Deserialize, Serialize};

use crate::ids::LinkId;

bitflags::bitflags! {
    /// Legacy LinkStatus bit values preserved 1:1 (contract §5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct LinkStatus: u32 {
        const FINISHED = 1 << 1;
        const ERROR_RETRY = 1 << 2;
        const ERROR_CAPTCHA = 1 << 3;
        const ERROR_IP_BLOCKED = 1 << 4;
        const ERROR_FILE_NOT_FOUND = 1 << 5;
        const ERROR_PREMIUM = 1 << 8;
        const ERROR_DOWNLOAD_INCOMPLETE = 1 << 9;
        const ERROR_TEMPORARILY_UNAVAILABLE = 1 << 11;
        const ERROR_HOSTER_TEMPORARILY_UNAVAILABLE = 1 << 12;
        const ERROR_ALREADYEXISTS = 1 << 13;
        const ERROR_DOWNLOAD_FAILED = 1 << 14;
        const ERROR_FATAL = 1 << 17;
        const ERROR_PLUGIN_DEFECT = 1 << 22;
    }
}

impl Default for LinkStatus {
    fn default() -> Self {
        Self::empty()
    }
}

pub const VALUE_NETWORK_IO_ERROR: i64 = 1;
pub const VALUE_LOCAL_IO_ERROR: i64 = 2;
pub const VALUE_PREMIUM_TEMP_DISABLE: i64 = 0;
pub const VALUE_PREMIUM_DISABLE: i64 = 1;
pub const VALUE_PREMIUM_ONLY: i64 = 2;

impl LinkStatus {
    pub fn is_error(self) -> bool {
        self.intersects(
            Self::ERROR_RETRY
                | Self::ERROR_CAPTCHA
                | Self::ERROR_IP_BLOCKED
                | Self::ERROR_FILE_NOT_FOUND
                | Self::ERROR_PREMIUM
                | Self::ERROR_DOWNLOAD_INCOMPLETE
                | Self::ERROR_TEMPORARILY_UNAVAILABLE
                | Self::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE
                | Self::ERROR_ALREADYEXISTS
                | Self::ERROR_DOWNLOAD_FAILED
                | Self::ERROR_FATAL
                | Self::ERROR_PLUGIN_DEFECT,
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkStatusInfo {
    pub value: i64,
    pub retry_count: u32,
    pub status_text: Option<String>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashKind {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Crc32,
    Crc32c,
    Whirlpool,
}

impl HashKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Crc32 => "crc32",
            Self::Crc32c => "crc32c",
            Self::Whirlpool => "whirlpool",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("md5") {
            Some(Self::Md5)
        } else if s.eq_ignore_ascii_case("sha1") || s.eq_ignore_ascii_case("sha-1") {
            Some(Self::Sha1)
        } else if s.eq_ignore_ascii_case("sha224") || s.eq_ignore_ascii_case("sha-224") {
            Some(Self::Sha224)
        } else if s.eq_ignore_ascii_case("sha256") || s.eq_ignore_ascii_case("sha-256") {
            Some(Self::Sha256)
        } else if s.eq_ignore_ascii_case("sha384") || s.eq_ignore_ascii_case("sha-384") {
            Some(Self::Sha384)
        } else if s.eq_ignore_ascii_case("sha512") || s.eq_ignore_ascii_case("sha-512") {
            Some(Self::Sha512)
        } else if s.eq_ignore_ascii_case("crc32") {
            Some(Self::Crc32)
        } else if s.eq_ignore_ascii_case("crc32c") {
            Some(Self::Crc32c)
        } else if s.eq_ignore_ascii_case("whirlpool") {
            Some(Self::Whirlpool)
        } else {
            None
        }
    }

    /// Legacy strength order index: higher is stronger.
    pub fn strength(self) -> u8 {
        match self {
            Self::Md5 => 1,
            Self::Crc32 => 2,
            Self::Crc32c => 3,
            Self::Sha1 => 4,
            Self::Sha224 => 5,
            Self::Sha256 => 6,
            Self::Sha384 => 7,
            Self::Sha512 => 8,
            Self::Whirlpool => 9,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FinalLinkState {
    Finished,
    FinishedMirror,
    FinishedChecksum(HashKind),
    Failed,
    FailedChecksum(HashKind),
    FailedExists,
    Offline,
    FailedFatal,
    PluginDefect,
}

impl FinalLinkState {
    pub fn is_finished(self) -> bool {
        matches!(
            self,
            Self::Finished | Self::FinishedMirror | Self::FinishedChecksum(_)
        )
    }
    pub fn is_failed(self) -> bool {
        !self.is_finished()
    }
    pub fn is_failed_hash(self) -> bool {
        matches!(self, Self::FailedChecksum(_))
    }
    pub fn finished_hash(&self) -> Option<HashKind> {
        match self {
            Self::FinishedChecksum(k) => Some(*k),
            _ => None,
        }
    }
    pub fn failed_hash(&self) -> Option<HashKind> {
        match self {
            Self::FailedChecksum(k) => Some(*k),
            _ => None,
        }
    }
}

impl std::fmt::Display for FinalLinkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Finished => f.write_str("finished"),
            Self::FinishedMirror => f.write_str("finished_mirror"),
            Self::FinishedChecksum(k) => write!(f, "finished_checksum:{}", k.as_str()),
            Self::Failed => f.write_str("failed"),
            Self::FailedChecksum(k) => write!(f, "failed_checksum:{}", k.as_str()),
            Self::FailedExists => f.write_str("failed_exists"),
            Self::Offline => f.write_str("offline"),
            Self::FailedFatal => f.write_str("failed_fatal"),
            Self::PluginDefect => f.write_str("plugin_defect"),
        }
    }
}

impl FinalLinkState {
    /// Storage/legacy-compatible name (contract §5 / persistence doc §4.5).
    pub fn as_storage_str(&self) -> String {
        match self {
            Self::Finished => "finished".into(),
            Self::FinishedMirror => "finished_mirror".into(),
            Self::FinishedChecksum(k) => format!("finished_checksum:{}", k.as_str()),
            Self::Failed => "failed".into(),
            Self::FailedChecksum(k) => format!("failed_checksum:{}", k.as_str()),
            Self::FailedExists => "failed_exists".into(),
            Self::Offline => "offline".into(),
            Self::FailedFatal => "failed_fatal".into(),
            Self::PluginDefect => "plugin_defect".into(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        if let Some(k) = s.strip_prefix("finished_checksum:") {
            return HashKind::parse(k).map(Self::FinishedChecksum);
        }
        if let Some(k) = s.strip_prefix("failed_checksum:") {
            return HashKind::parse(k).map(Self::FailedChecksum);
        }
        match s {
            "finished" => Some(Self::Finished),
            "finished_mirror" => Some(Self::FinishedMirror),
            "failed" => Some(Self::Failed),
            "failed_exists" => Some(Self::FailedExists),
            "offline" => Some(Self::Offline),
            "failed_fatal" => Some(Self::FailedFatal),
            "plugin_defect" => Some(Self::PluginDefect),
            _ => None,
        }
    }
}

impl Serialize for FinalLinkState {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.as_storage_str())
    }
}

impl<'de> Deserialize<'de> for FinalLinkState {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid final link state: {s}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    #[default]
    Unchecked,
    Online,
    Offline,
    Uncheckable,
}

impl Availability {
    pub fn as_i64(self) -> i64 {
        match self {
            Self::Unchecked => 0,
            Self::Online => 1,
            Self::Offline => 2,
            Self::Uncheckable => 3,
        }
    }
    pub fn from_i64(v: i64) -> Option<Self> {
        match v {
            0 => Some(Self::Unchecked),
            1 => Some(Self::Online),
            2 => Some(Self::Offline),
            3 => Some(Self::Uncheckable),
            _ => None,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Priority {
    Lowest = -3,
    Low = -2,
    Lower = -1,
    #[default]
    Normal = 0,
    Higher = 1,
    High = 2,
    Highest = 3,
}

impl Priority {
    pub fn from_i8(v: i8) -> Self {
        match v.clamp(-3, 3) {
            -3 => Self::Lowest,
            -2 => Self::Low,
            -1 => Self::Lower,
            0 => Self::Normal,
            1 => Self::Higher,
            2 => Self::High,
            _ => Self::Highest,
        }
    }
    pub fn as_i8(self) -> i8 {
        self as i8
    }
    pub fn is_default(self) -> bool {
        self == Self::Normal
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Lowest => "Lowest",
            Self::Low => "Low",
            Self::Lower => "Lower",
            Self::Normal => "Normal",
            Self::Higher => "Higher",
            Self::High => "High",
            Self::Highest => "Highest",
        }
    }
}

impl From<i8> for Priority {
    fn from(v: i8) -> Self {
        Self::from_i8(v)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SkipReason {
    ConnectionUnavailable,
    TooManyRetries,
    Captcha,
    Manual,
    DiskFull,
    NoAccount,
    InvalidDestination,
    InvalidDestinationPermissionIssue,
    InvalidDestinationTooLongFilename,
    InvalidDestinationTooLongPath,
    FileExists,
    UpdateRestartRequired,
    FfmpegMissing,
    FfprobeMissing,
    PhantomJsMissing,
    PluginDefect,
    MirrorLoading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccountType {
    Free,
    Premium,
    Lifetime,
    #[default]
    Unknown,
}

impl AccountType {
    pub fn is_premium(self) -> bool {
        matches!(self, Self::Premium | Self::Lifetime)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccountError {
    #[default]
    None,
    Invalid,
    Expired,
    TempDisabled,
    PluginError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UrlProtection {
    #[default]
    Unset,
    ProtectedContainer,
    ProtectedDecrypter,
}

impl UrlProtection {
    pub fn db_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::ProtectedContainer => "container",
            Self::ProtectedDecrypter => "decrypter",
        }
    }
    pub fn from_db_str(s: &str) -> Self {
        match s {
            "container" => Self::ProtectedContainer,
            "decrypter" => Self::ProtectedDecrypter,
            _ => Self::Unset,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HosterRuleMode {
    Random,
    Order,
    Disabled,
    Balanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CrawledPackageKind {
    #[default]
    Normal,
    Offline,
    POffline,
    Various,
}

impl CrawledPackageKind {
    pub fn db_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Offline => "offline",
            Self::POffline => "poffline",
            Self::Various => "various",
        }
    }
    pub fn from_db_str(s: &str) -> Self {
        match s {
            "offline" => Self::Offline,
            "poffline" => Self::POffline,
            "various" => Self::Various,
            _ => Self::Normal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LinkOrigin {
    AddLinksDialog,
    Clipboard,
    AddContainerAction,
    StartParameter,
    MacDock,
    MyJd,
    Cnl,
    FlashGot,
    Toolbar,
    DragDropAction,
    PasteLinksAction,
    DownloadedContainer,
    Extension,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IfFileExistsAction {
    OverwriteFile,
    SkipFile,
    AutoRename,
    AskForEachFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExtractionStatus {
    Na,
    Idle,
    Running,
    ErrorPw,
    Error,
    Successful,
    ErrorCrc,
    ErrorNotEnoughSpace,
    ErrorFileNotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SolverType {
    JdLocal,
    JdLocalDialog,
    JdLocalBrowser,
    JdRemoteMyJd,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cause", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WaitingCause {
    IpBlocked,
    FileTempUnavailable,
    ConnectionTempUnavailable,
    HostTempUnavailable,
    MultihostQueueDownloadPending,
    RetryIn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConditionalSkipReason {
    MirrorLoading {
        link_id: LinkId,
    },
    Waiting {
        cause: WaitingCause,
        timeout_ts: i64,
        message: Option<String>,
    },
    WaitForAccount {
        account_id: crate::ids::AccountId,
    },
    WaitForAccountTraffic {
        account_id: crate::ids::AccountId,
        traffic_required: i64,
    },
}

impl ConditionalSkipReason {
    pub fn release_ts(&self) -> Option<i64> {
        match self {
            Self::Waiting { timeout_ts, .. } => Some(*timeout_ts),
            _ => None,
        }
    }
}

/// Engine candidate outcome (legacy `DownloadLinkCandidateResult`; contract §6 mapping).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CandidateResult {
    Finished,
    FinishedExists,
    Failed,
    FailedExists,
    OfflineTrusted,
    PluginDefect,
    FatalError,
    Retry,
    Captcha,
    IpBlocked,
    FileUnavailable,
    HosterUnavailable,
    AccountRequired,
    AccountInvalid,
    AccountUnavailable,
    AccountError,
    ConnectionIssues,
    FailedIncomplete,
    Stopped,
    Skipped,
    ConditionalSkipped,
}

impl CandidateResult {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Finished
                | Self::FinishedExists
                | Self::Failed
                | Self::FailedExists
                | Self::OfflineTrusted
                | Self::PluginDefect
                | Self::FatalError
                | Self::Skipped
                | Self::Stopped
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_status_bits_match_contract() {
        assert_eq!(LinkStatus::FINISHED.bits(), 1 << 1);
        assert_eq!(LinkStatus::ERROR_RETRY.bits(), 1 << 2);
        assert_eq!(LinkStatus::ERROR_CAPTCHA.bits(), 1 << 3);
        assert_eq!(LinkStatus::ERROR_IP_BLOCKED.bits(), 1 << 4);
        assert_eq!(LinkStatus::ERROR_FILE_NOT_FOUND.bits(), 1 << 5);
        assert_eq!(LinkStatus::ERROR_PREMIUM.bits(), 1 << 8);
        assert_eq!(LinkStatus::ERROR_DOWNLOAD_INCOMPLETE.bits(), 1 << 9);
        assert_eq!(LinkStatus::ERROR_TEMPORARILY_UNAVAILABLE.bits(), 1 << 11);
        assert_eq!(
            LinkStatus::ERROR_HOSTER_TEMPORARILY_UNAVAILABLE.bits(),
            1 << 12
        );
        assert_eq!(LinkStatus::ERROR_ALREADYEXISTS.bits(), 1 << 13);
        assert_eq!(LinkStatus::ERROR_DOWNLOAD_FAILED.bits(), 1 << 14);
        assert_eq!(LinkStatus::ERROR_FATAL.bits(), 1 << 17);
        assert_eq!(LinkStatus::ERROR_PLUGIN_DEFECT.bits(), 1 << 22);
    }

    #[test]
    fn final_state_round_trips_storage_names() {
        let states = [
            FinalLinkState::Finished,
            FinalLinkState::FinishedMirror,
            FinalLinkState::FinishedChecksum(HashKind::Sha256),
            FinalLinkState::Failed,
            FinalLinkState::FailedChecksum(HashKind::Md5),
            FinalLinkState::FailedExists,
            FinalLinkState::Offline,
            FinalLinkState::FailedFatal,
            FinalLinkState::PluginDefect,
        ];
        for s in states {
            let text = s.as_storage_str();
            assert_eq!(FinalLinkState::parse(&text), Some(s), "{text}");
            let json = serde_json::to_string(&s).unwrap();
            let back: FinalLinkState = serde_json::from_str(&json).unwrap();
            assert_eq!(back, s);
        }
    }

    #[test]
    fn priority_clamps() {
        assert_eq!(Priority::from_i8(-9), Priority::Lowest);
        assert_eq!(Priority::from_i8(0), Priority::Normal);
        assert_eq!(Priority::from_i8(9), Priority::Highest);
    }

    #[test]
    fn availability_maps_db_values() {
        for v in 0..=3 {
            assert_eq!(Availability::from_i64(v).unwrap().as_i64(), v);
        }
        assert!(Availability::from_i64(9).is_none());
    }
}
