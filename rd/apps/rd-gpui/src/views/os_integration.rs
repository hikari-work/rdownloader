//! OS integration view-models: tray, bubbles, password lock and forwarded actions.
//!
//! Pure state and derivation from [`AppState`]; the GPUI host owns the actual
//! tray icon, bubble overlay windows, window visibility and single-instance IPC.

use rd_core::units::format_eta;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::{AppState, EngineState, Tab};

/// Default bubble timeout in milliseconds (doc 16 §7.6).
pub const DEFAULT_BUBBLE_TIMEOUT_MS: i64 = 15_000;
/// Default maximum simultaneously visible bubbles (doc 16 §7.6).
pub const DEFAULT_BUBBLE_STACK_LIMIT: usize = 3;
/// i18n key shown once when closing to a missing tray falls back to exit.
pub const NOTICE_TRAY_UNAVAILABLE_KEY: &str = "notice.tray_unavailable";

fn config_bool(state: &AppState, namespace: &str, key: &str, default: bool) -> bool {
    state
        .config_value(namespace, key)
        .and_then(Value::as_bool)
        .unwrap_or(default)
}

// Bubbles (doc 16 §7.6).

/// Bubble notification categories (doc 16 §7.6).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BubbleKind {
    /// New links arrived in the Linkgrabber.
    NewLinks,
    /// Reconnect sequence started.
    ReconnectStart,
    /// An application update is available.
    UpdateAvailable,
    /// External captcha solver credits are low.
    LowCaptchaCredits,
    /// A container file was loaded.
    ContainerLoaded,
    /// A download started.
    DownloadStarted,
    /// Downloads stopped.
    DownloadStopped,
    /// Start/pause/stop toggle feedback.
    StartPauseStop,
    /// A captcha challenge appeared in the background.
    CaptchaInBackground,
    /// External captcha solver state changed.
    CaptchaSolverState,
}

impl BubbleKind {
    /// Number of variants.
    pub const COUNT: usize = 10;
    /// All variants in documentation order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::NewLinks,
        Self::ReconnectStart,
        Self::UpdateAvailable,
        Self::LowCaptchaCredits,
        Self::ContainerLoaded,
        Self::DownloadStarted,
        Self::DownloadStopped,
        Self::StartPauseStop,
        Self::CaptchaInBackground,
        Self::CaptchaSolverState,
    ];

    /// Stable index in `0..COUNT`.
    pub const fn index(self) -> usize {
        match self {
            Self::NewLinks => 0,
            Self::ReconnectStart => 1,
            Self::UpdateAvailable => 2,
            Self::LowCaptchaCredits => 3,
            Self::ContainerLoaded => 4,
            Self::DownloadStarted => 5,
            Self::DownloadStopped => 6,
            Self::StartPauseStop => 7,
            Self::CaptchaInBackground => 8,
            Self::CaptchaSolverState => 9,
        }
    }

    /// Canonical `gui.bubble_notify` field name for this event flag.
    pub const fn config_key(self) -> &'static str {
        match self {
            Self::NewLinks => "new_links",
            Self::ReconnectStart => "reconnect_start",
            Self::UpdateAvailable => "update_available",
            Self::LowCaptchaCredits => "low_captcha_credits",
            Self::ContainerLoaded => "container_loaded",
            Self::DownloadStarted => "download_started",
            Self::DownloadStopped => "download_stopped",
            Self::StartPauseStop => "start_pause_stop",
            Self::CaptchaInBackground => "captcha_in_background",
            Self::CaptchaSolverState => "captcha_solver_state",
        }
    }

    /// Legacy `BubbleNotifyConfig` field names accepted in `gui.bubble_notify`.
    pub const fn legacy_config_keys(self) -> &'static [&'static str] {
        match self {
            Self::NewLinks => &["BubbleNotifyOnNewLinkgrabberLinksEnabled"],
            Self::ReconnectStart => &["BubbleNotifyOnReconnectStartEnabled"],
            Self::UpdateAvailable => &["BubbleNotifyOnUpdateAvailableEnabled"],
            Self::LowCaptchaCredits => &["BubbleNotifyOnLowCaptchaCreditsEnabled"],
            Self::ContainerLoaded => &["BubbleNotifyOnContainerLoadedEnabled"],
            Self::DownloadStarted | Self::DownloadStopped => {
                &["BubbleNotifyStartStopDownloadsEnabled"]
            }
            Self::StartPauseStop => &["BubbleNotifyStartPauseStopEnabled"],
            Self::CaptchaInBackground => &["BubbleNotifyOnCaptchaInBackgroundEnabled"],
            Self::CaptchaSolverState => &["RemoteCaptchaBubbleEnabled"],
        }
    }

    /// Legacy default enable state for this event.
    pub const fn default_enabled(self) -> bool {
        !matches!(self, Self::DownloadStarted | Self::DownloadStopped)
    }

    /// `rd-i18n` key for the default bubble message.
    pub const fn message_key(self) -> &'static str {
        match self {
            Self::NewLinks => "bubble.new_links",
            Self::ReconnectStart => "bubble.reconnect_start",
            Self::UpdateAvailable => "bubble.update_available",
            Self::LowCaptchaCredits => "bubble.low_captcha_credits",
            Self::ContainerLoaded => "bubble.container_loaded",
            Self::DownloadStarted => "bubble.download_started",
            Self::DownloadStopped => "bubble.download_stopped",
            Self::StartPauseStop => "bubble.start_pause_stop",
            Self::CaptchaInBackground => "bubble.captcha_in_background",
            Self::CaptchaSolverState => "bubble.captcha_solver_state",
        }
    }

    /// Tab focused when the bubble is clicked.
    pub const fn click_target(self) -> Tab {
        match self {
            Self::NewLinks | Self::ContainerLoaded => Tab::Linkgrabber,
            Self::UpdateAvailable | Self::LowCaptchaCredits => Tab::Settings,
            Self::ReconnectStart
            | Self::DownloadStarted
            | Self::DownloadStopped
            | Self::StartPauseStop
            | Self::CaptchaInBackground
            | Self::CaptchaSolverState => Tab::Downloads,
        }
    }
}

/// Screen anchor for the bubble stack.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum BubbleAnchor {
    /// Top-left corner.
    TopLeft,
    /// Top-right corner.
    TopRight,
    /// Bottom-left corner.
    BottomLeft,
    /// Bottom-right corner.
    BottomRight,
    /// Platform default; resolves to bottom-right per doc 16 §7.6.
    #[default]
    SystemDefault,
}

impl BubbleAnchor {
    /// Parses legacy enum names (`BOTTOM_RIGHT`) and snake/kebab forms.
    pub fn parse(value: &str) -> Option<Self> {
        let normalized: String = value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "topleft" => Some(Self::TopLeft),
            "topright" => Some(Self::TopRight),
            "bottomleft" => Some(Self::BottomLeft),
            "bottomright" => Some(Self::BottomRight),
            "systemdefault" => Some(Self::SystemDefault),
            _ => None,
        }
    }

    /// Concrete anchor after resolving the platform default.
    pub const fn resolved(self) -> Self {
        match self {
            Self::SystemDefault => Self::BottomRight,
            other => other,
        }
    }

    /// Legacy enum name for config serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TopLeft => "TOP_LEFT",
            Self::TopRight => "TOP_RIGHT",
            Self::BottomLeft => "BOTTOM_LEFT",
            Self::BottomRight => "BOTTOM_RIGHT",
            Self::SystemDefault => "SYSTEM_DEFAULT",
        }
    }
}

/// Bubble configuration parsed from the `gui.bubble_notify` JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BubbleConfig {
    enabled: [bool; BubbleKind::COUNT],
    /// Legacy `BubbleNotifyEnabledDuringSilentMode`.
    pub enabled_during_silent_mode: bool,
    /// Maximum simultaneously visible bubbles.
    pub stack_limit: usize,
    /// Auto-dismiss timeout in milliseconds; `0` disables expiry.
    pub timeout_ms: i64,
    /// Stack anchor.
    pub anchor: BubbleAnchor,
    /// Opacity percentage as legacy `Transparency` (1 = faint, 100 = opaque).
    pub transparency: u8,
}

impl Default for BubbleConfig {
    fn default() -> Self {
        Self {
            enabled: std::array::from_fn(|i| BubbleKind::ALL[i].default_enabled()),
            enabled_during_silent_mode: false,
            stack_limit: DEFAULT_BUBBLE_STACK_LIMIT,
            timeout_ms: DEFAULT_BUBBLE_TIMEOUT_MS,
            anchor: BubbleAnchor::SystemDefault,
            transparency: 100,
        }
    }
}

impl BubbleConfig {
    /// Reads `gui.bubble_notify` from the snapshot; missing values keep defaults.
    pub fn from_state(state: &AppState) -> Self {
        state
            .config_value("gui", "bubble_notify")
            .map(Self::from_value)
            .unwrap_or_default()
    }

    /// Parses a JSON object or JSON-encoded string; invalid input yields defaults.
    ///
    /// Accepted keys are the [`BubbleKind::config_key`] snake names or legacy
    /// `BubbleNotifyConfig` names, plus `enabled_during_silent_mode`,
    /// `stack_limit`, `timeout`/`timeout_ms`/`DefaultTimeout`,
    /// `FinalPositionAnchor`, and `transparency`/`Transparency`.
    pub fn from_value(value: &Value) -> Self {
        let parsed = value
            .as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok());
        let source = parsed.as_ref().unwrap_or(value);
        let Some(map) = source.as_object() else {
            return Self::default();
        };
        let mut config = Self::default();
        for kind in BubbleKind::ALL {
            let flag = map
                .get(kind.config_key())
                .and_then(Value::as_bool)
                .or_else(|| {
                    kind.legacy_config_keys()
                        .iter()
                        .find_map(|key| map.get(*key).and_then(Value::as_bool))
                })
                .unwrap_or_else(|| kind.default_enabled());
            config.enabled[kind.index()] = flag;
        }
        config.enabled_during_silent_mode = [
            "enabled_during_silent_mode",
            "BubbleNotifyEnabledDuringSilentMode",
        ]
        .iter()
        .find_map(|key| map.get(*key).and_then(Value::as_bool))
        .unwrap_or(false);
        config.stack_limit = map
            .get("stack_limit")
            .or_else(|| map.get("StackLimit"))
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_BUBBLE_STACK_LIMIT);
        config.timeout_ms = map
            .get("timeout")
            .or_else(|| map.get("timeout_ms"))
            .or_else(|| map.get("DefaultTimeout"))
            .and_then(Value::as_i64)
            .filter(|ms| *ms >= 0)
            .unwrap_or(DEFAULT_BUBBLE_TIMEOUT_MS);
        config.transparency = map
            .get("transparency")
            .or_else(|| map.get("Transparency"))
            .and_then(Value::as_i64)
            .map(|v| v.clamp(1, 100) as u8)
            .unwrap_or(100);
        config.anchor = map
            .get("anchor")
            .or_else(|| map.get("FinalPositionAnchor"))
            .and_then(Value::as_str)
            .and_then(BubbleAnchor::parse)
            .unwrap_or(BubbleAnchor::SystemDefault);
        config
    }

    /// True when the per-event flag allows `kind`.
    pub fn is_enabled(&self, kind: BubbleKind) -> bool {
        self.enabled[kind.index()]
    }

    /// True when `kind` may show, honoring silent-mode suppression.
    pub fn should_show(&self, kind: BubbleKind, silent_mode: bool) -> bool {
        self.is_enabled(kind) && (!silent_mode || self.enabled_during_silent_mode)
    }

    /// Concrete anchor after resolving `SystemDefault`.
    pub const fn resolved_anchor(&self) -> BubbleAnchor {
        self.anchor.resolved()
    }
}

/// One bubble notification event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bubble {
    /// Monotonic stack-assigned identifier.
    pub id: u64,
    /// Event category.
    pub kind: BubbleKind,
    /// `rd-i18n` message key.
    pub message_key: &'static str,
    /// Positional arguments for the message key.
    pub args: Vec<String>,
    /// Created timestamp in milliseconds.
    pub created_ms: i64,
    /// Auto-dismiss timeout in milliseconds; `0` never expires.
    pub timeout_ms: i64,
    /// Dismissed by the user or host.
    pub dismissed: bool,
}

impl Bubble {
    /// Builds a live bubble event.
    pub fn new(
        id: u64,
        kind: BubbleKind,
        message_key: &'static str,
        args: Vec<String>,
        created_ms: i64,
        timeout_ms: i64,
    ) -> Self {
        Self {
            id,
            kind,
            message_key,
            args,
            created_ms,
            timeout_ms,
            dismissed: false,
        }
    }

    /// True once the timeout elapsed at `now_ms`.
    pub fn is_expired(&self, now_ms: i64) -> bool {
        self.timeout_ms > 0 && now_ms.saturating_sub(self.created_ms) >= self.timeout_ms
    }

    /// Marks the bubble dismissed.
    pub fn dismiss(&mut self) {
        self.dismissed = true;
    }
}

/// Ordered bubble stack with per-event gating, expiry and silent suppression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BubbleStack {
    /// Active configuration.
    pub config: BubbleConfig,
    bubbles: Vec<Bubble>,
    next_id: u64,
    silent_mode: bool,
}

impl BubbleStack {
    /// Empty stack using `config`.
    pub fn new(config: BubbleConfig) -> Self {
        Self {
            config,
            bubbles: Vec::new(),
            next_id: 1,
            silent_mode: false,
        }
    }

    /// Builds the stack from `gui.bubble_notify` and `gui.silent_mode`
    /// (falling back to the host silent-mode status).
    pub fn from_state(state: &AppState) -> Self {
        let config = BubbleConfig::from_state(state);
        let silent_mode = state
            .config_value("gui", "silent_mode")
            .and_then(Value::as_bool)
            .unwrap_or(state.status.silent_mode);
        let mut stack = Self::new(config);
        stack.silent_mode = silent_mode;
        stack
    }

    /// Updates silent-mode suppression state.
    pub fn set_silent_mode(&mut self, silent_mode: bool) {
        self.silent_mode = silent_mode;
    }

    /// Pushes a bubble when the event flag and silent-mode policy allow it.
    ///
    /// Returns the new bubble id, or `None` when suppressed.
    pub fn push(
        &mut self,
        kind: BubbleKind,
        message_key: &'static str,
        args: Vec<String>,
        now_ms: i64,
    ) -> Option<u64> {
        if !self.config.should_show(kind, self.silent_mode) {
            return None;
        }
        self.prune(now_ms);
        let id = self.next_id;
        self.next_id += 1;
        self.bubbles.push(Bubble::new(
            id,
            kind,
            message_key,
            args,
            now_ms,
            self.config.timeout_ms,
        ));
        Some(id)
    }

    /// Pushes a bubble using the kind's default message key.
    pub fn push_bubble(&mut self, kind: BubbleKind, args: Vec<String>, now_ms: i64) -> Option<u64> {
        self.push(kind, kind.message_key(), args, now_ms)
    }

    /// Marks bubble `id` dismissed; returns false when unknown.
    pub fn dismiss(&mut self, id: u64) -> bool {
        match self.bubbles.iter_mut().find(|bubble| bubble.id == id) {
            Some(bubble) => {
                bubble.dismiss();
                true
            }
            None => false,
        }
    }

    /// Removes dismissed and expired bubbles; returns how many were removed.
    pub fn prune(&mut self, now_ms: i64) -> usize {
        let before = self.bubbles.len();
        self.bubbles
            .retain(|bubble| !bubble.dismissed && !bubble.is_expired(now_ms));
        before - self.bubbles.len()
    }

    /// Visible bubbles oldest first, capped to the most recent `stack_limit`.
    ///
    /// With the bottom-right anchor the oldest visible bubble sits at the
    /// anchor and newer bubbles stack upward, matching legacy Balloner order.
    pub fn visible(&self, now_ms: i64) -> Vec<&Bubble> {
        let mut live: Vec<&Bubble> = self
            .bubbles
            .iter()
            .filter(|bubble| !bubble.dismissed && !bubble.is_expired(now_ms))
            .collect();
        let excess = live.len().saturating_sub(self.config.stack_limit);
        if excess > 0 {
            live.drain(..excess);
        }
        live
    }

    /// Number of retained bubbles including dismissed/expired entries.
    pub fn len(&self) -> usize {
        self.bubbles.len()
    }

    /// True when no bubbles are retained.
    pub fn is_empty(&self) -> bool {
        self.bubbles.is_empty()
    }
}

// Tray (doc 16 §2.6, §6.3, §7.7).

/// Tray preferences read from `gui.tray_*` keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayConfig {
    /// Draw a greyed tray icon while no download is running.
    pub grey_icon_when_idle: bool,
    /// Show the hover tooltip.
    pub tooltip_enabled: bool,
    /// Single left click toggles the main window.
    pub single_click_toggle: bool,
    /// Overlay the clipboard-monitor indicator on the tray icon.
    pub clipboard_indicator: bool,
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            grey_icon_when_idle: false,
            tooltip_enabled: true,
            single_click_toggle: false,
            clipboard_indicator: false,
        }
    }
}

impl TrayConfig {
    /// Reads optional `gui.tray_*` keys, falling back to legacy defaults.
    pub fn from_state(state: &AppState) -> Self {
        Self {
            grey_icon_when_idle: config_bool(state, "gui", "tray_grey_icon", false),
            tooltip_enabled: config_bool(state, "gui", "tray_tooltip_enabled", true),
            single_click_toggle: config_bool(state, "gui", "tray_single_click_toggle", false),
            clipboard_indicator: config_bool(state, "gui", "tray_clipboard_indicator", false),
        }
    }
}

/// Tray menu actions (doc 16 §6.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TrayAction {
    /// Pause running downloads or start the queue.
    PauseStart,
    /// Trigger reconnect.
    Reconnect,
    /// Check for updates.
    Update,
    /// Global premium accounts toggle.
    GlobalPremium,
    /// Open the default download folder.
    OpenDownloadFolder,
    /// Clipboard monitoring toggle.
    ClipboardMonitor,
    /// Auto-reconnect toggle.
    AutoReconnect,
    /// Inline editor: chunks per file.
    EditorChunks,
    /// Inline editor: parallel downloads.
    EditorParallelDownloads,
    /// Inline editor: parallel downloads per host.
    EditorParallelDownloadsPerHost,
    /// Inline editor: speed limit.
    EditorSpeedLimit,
    /// Exit the application.
    Exit,
}

impl TrayAction {
    /// Stable action id used by menu structure JSON.
    pub const fn id(self) -> &'static str {
        match self {
            Self::PauseStart => "pause_start",
            Self::Reconnect => "reconnect",
            Self::Update => "update",
            Self::GlobalPremium => "global_premium",
            Self::OpenDownloadFolder => "open_download_folder",
            Self::ClipboardMonitor => "clipboard_monitor",
            Self::AutoReconnect => "auto_reconnect",
            Self::EditorChunks => "chunks",
            Self::EditorParallelDownloads => "parallel_downloads",
            Self::EditorParallelDownloadsPerHost => "parallel_downloads_per_host",
            Self::EditorSpeedLimit => "speed_limit",
            Self::Exit => "exit",
        }
    }
}

/// One rendered tray menu entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrayMenuEntry {
    /// Action identifier.
    pub action: TrayAction,
    /// Stable string id for menu structure persistence.
    pub action_id: &'static str,
    /// `rd-i18n` key for the label.
    pub label_key: &'static str,
    /// Whether the action can run now.
    pub enabled: bool,
    /// Toggle state for toggle entries; `None` for plain actions.
    pub active: Option<bool>,
}

/// Aggregated tray hover tooltip (doc 16 §2.6).
#[derive(Clone, Debug, PartialEq)]
pub struct TrayTooltip {
    /// Current total download speed in bytes per second.
    pub speed_bps: i64,
    /// Running download count.
    pub running_count: usize,
    /// Formatted ETA or `"-"` when indeterminate.
    pub eta_text: String,
    /// Overall active-download progress in `0.0..=1.0`.
    pub progress_fraction: f32,
}

impl TrayTooltip {
    /// Derives tooltip values from active links and engine speed.
    pub fn derive(state: &AppState) -> Self {
        let mut total_bytes = 0i64;
        let mut loaded_bytes = 0i64;
        for link in state.links.values() {
            if !AppState::is_link_active(link) {
                continue;
            }
            let size = link.size.unwrap_or(0);
            if size > 0 {
                total_bytes = total_bytes.saturating_add(size);
                loaded_bytes = loaded_bytes.saturating_add(link.bytes_loaded.clamp(0, size));
            }
        }
        let speed_bps = state.status.speed_bps.max(0);
        let remaining = total_bytes.saturating_sub(loaded_bytes).max(0);
        let eta_text = format_eta(remaining, speed_bps).unwrap_or_else(|| "-".to_owned());
        let progress_fraction = if total_bytes > 0 {
            (loaded_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        Self {
            speed_bps,
            running_count: state.running_count(),
            eta_text,
            progress_fraction,
        }
    }
}

/// Tray availability and degradation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayAvailability {
    /// OS tray is present.
    pub available: bool,
    /// Menu actions must be exposed from the main window / status bar.
    pub fallback_in_main_window: bool,
    /// Notice key for the missing-tray degradation, when unavailable.
    pub fallback_notice_key: Option<&'static str>,
    /// Icon should render greyed while idle.
    pub icon_greyed: bool,
    /// Clipboard-monitor indicator should overlay the tray icon.
    pub clipboard_indicator: bool,
}

impl TrayAvailability {
    /// Derives availability and icon flags from the snapshot and preferences.
    pub fn from_state(state: &AppState, config: &TrayConfig) -> Self {
        let available = state.has_tray;
        Self {
            available,
            fallback_in_main_window: !available,
            fallback_notice_key: (!available).then_some(NOTICE_TRAY_UNAVAILABLE_KEY),
            icon_greyed: config.grey_icon_when_idle && state.running_count() == 0,
            clipboard_indicator: config.clipboard_indicator && state.status.clipboard_monitor,
        }
    }
}

/// Complete tray projection: availability, menu entries and tooltip.
#[derive(Clone, Debug, PartialEq)]
pub struct TrayModel {
    /// Availability and fallback state.
    pub availability: TrayAvailability,
    /// Menu entries in legacy order, always populated for fallback use.
    pub entries: Vec<TrayMenuEntry>,
    /// Hover tooltip values.
    pub tooltip: TrayTooltip,
    /// Active tray preferences.
    pub config: TrayConfig,
}

impl TrayModel {
    /// Derives the tray model with preferences read from `gui.tray_*` keys.
    pub fn derive(state: &AppState) -> Self {
        Self::derive_with(state, &TrayConfig::from_state(state))
    }

    /// Derives the tray model with explicit preferences.
    pub fn derive_with(state: &AppState, config: &TrayConfig) -> Self {
        let availability = TrayAvailability::from_state(state, config);
        Self {
            availability,
            entries: tray_entries(state),
            tooltip: TrayTooltip::derive(state),
            config: config.clone(),
        }
    }
}

fn tray_entries(state: &AppState) -> Vec<TrayMenuEntry> {
    let running = state.running_count();
    let active = state.active_link_count();
    let engine = state.status.engine;
    let (pause_start_label, pause_start_enabled) = if engine == EngineState::Running || running > 0
    {
        ("action.pause", running > 0)
    } else {
        ("action.start", active > 0)
    };
    let auto_reconnect = state
        .config_value("reconnect", "AutoReconnectEnabled")
        .or_else(|| state.config_value("reconnect", "auto_reconnect"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let entry = |action: TrayAction,
                 label_key: &'static str,
                 enabled: bool,
                 active: Option<bool>| TrayMenuEntry {
        action,
        action_id: action.id(),
        label_key,
        enabled,
        active,
    };
    vec![
        entry(
            TrayAction::PauseStart,
            pause_start_label,
            pause_start_enabled,
            None,
        ),
        entry(
            TrayAction::Reconnect,
            "toolbar.reconnect",
            !state.status.reconnect_active,
            None,
        ),
        entry(
            TrayAction::Update,
            "toolbar.update_check",
            state.status.update_available,
            None,
        ),
        entry(
            TrayAction::GlobalPremium,
            "toolbar.global_premium",
            true,
            Some(state.status.global_premium),
        ),
        entry(
            TrayAction::OpenDownloadFolder,
            "toolbar.open_download_folder",
            true,
            None,
        ),
        entry(
            TrayAction::ClipboardMonitor,
            "toolbar.clipboard_monitor",
            true,
            Some(state.status.clipboard_monitor),
        ),
        entry(
            TrayAction::AutoReconnect,
            "toolbar.auto_reconnect",
            true,
            Some(auto_reconnect),
        ),
        entry(TrayAction::EditorChunks, "tray.chunks", true, None),
        entry(
            TrayAction::EditorParallelDownloads,
            "tray.parallel_downloads",
            true,
            None,
        ),
        entry(
            TrayAction::EditorParallelDownloadsPerHost,
            "tray.parallel_downloads_per_host",
            true,
            None,
        ),
        entry(TrayAction::EditorSpeedLimit, "tray.speed_limit", true, None),
        entry(TrayAction::Exit, "action.exit", true, None),
    ]
}

// Close and minimize actions (doc 16 §2.6).

/// Action taken when the main window closes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum OnCloseAction {
    /// Ask the user and remember the answer when requested.
    #[default]
    Ask,
    /// Exit the application.
    Exit,
    /// Hide to the tray.
    ToTray,
    /// Minimize to the taskbar.
    ToTaskbar,
}

impl OnCloseAction {
    /// Parses stored enum values (`ASK`, `TO_TRAY`, snake/kebab forms).
    pub fn parse(value: &str) -> Option<Self> {
        let normalized: String = value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "ask" => Some(Self::Ask),
            "exit" => Some(Self::Exit),
            "totray" => Some(Self::ToTray),
            "totaskbar" => Some(Self::ToTaskbar),
            _ => None,
        }
    }

    /// Legacy enum constant for config serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ASK",
            Self::Exit => "EXIT",
            Self::ToTray => "TO_TRAY",
            Self::ToTaskbar => "TO_TASKBAR",
        }
    }
}

/// Action taken when the main window minimizes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum OnMinimizeAction {
    /// Minimize to the taskbar.
    #[default]
    ToTaskbar,
    /// Hide to the tray.
    ToTray,
}

impl OnMinimizeAction {
    /// Parses stored enum values (`TO_TASKBAR`, `TO_TRAY`, snake/kebab forms).
    pub fn parse(value: &str) -> Option<Self> {
        let normalized: String = value
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "totaskbar" => Some(Self::ToTaskbar),
            "totray" => Some(Self::ToTray),
            _ => None,
        }
    }

    /// Legacy enum constant for config serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToTaskbar => "TO_TASKBAR",
            Self::ToTray => "TO_TRAY",
        }
    }
}

/// Resolved window-close behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseResolution {
    /// Prompt the user (ask dialog enabled and not suppressed by "don't ask again").
    Ask,
    /// Exit the process.
    Exit,
    /// Hide the window to the tray.
    ToTray,
    /// Minimize the window to the taskbar.
    ToTaskbar,
    /// Tray is unavailable: show the one-time notice, then exit.
    NoticeThenExit {
        /// `rd-i18n` notice key.
        notice_key: &'static str,
    },
}

impl CloseResolution {
    /// True when the process should exit.
    pub const fn exits(self) -> bool {
        matches!(self, Self::Exit | Self::NoticeThenExit { .. })
    }

    /// Notice key to show before applying the resolution, if any.
    pub const fn notice_key(self) -> Option<&'static str> {
        match self {
            Self::NoticeThenExit { notice_key } => Some(notice_key),
            _ => None,
        }
    }
}

/// Stateful close/minimize behavior model honoring tray fallback and
/// "don't ask again".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseModel {
    /// Configured close action (`gui.on_close_action`).
    pub on_close: OnCloseAction,
    /// Configured minimize action (`gui.on_minimize_action`).
    pub on_minimize: OnMinimizeAction,
    /// Remembered "don't ask again" flag for the close prompt
    /// (`gui.dont_show_again.on_close` or a boolean value).
    pub dont_ask_again: bool,
    /// One-time missing-tray notice already shown.
    pub tray_fallback_notice_shown: bool,
}

impl CloseModel {
    /// Reads close/minimize config from the snapshot.
    pub fn from_state(state: &AppState) -> Self {
        let on_close = state
            .config_value("gui", "on_close_action")
            .and_then(Value::as_str)
            .and_then(OnCloseAction::parse)
            .unwrap_or_default();
        let on_minimize = state
            .config_value("gui", "on_minimize_action")
            .and_then(Value::as_str)
            .and_then(OnMinimizeAction::parse)
            .unwrap_or_default();
        let dont_ask_again = match state.config_value("gui", "dont_show_again") {
            Some(Value::Bool(value)) => *value,
            Some(Value::Object(map)) => ["on_close", "window_close", "close"]
                .iter()
                .find_map(|key| map.get(*key).and_then(Value::as_bool))
                .unwrap_or(false),
            _ => false,
        };
        Self {
            on_close,
            on_minimize,
            dont_ask_again,
            tray_fallback_notice_shown: false,
        }
    }

    /// Resolves a close request for the current tray availability.
    ///
    /// `TO_TRAY` without a tray maps to exit after a one-time notice.
    /// `ASK` without `dont_ask_again` returns [`CloseResolution::Ask`];
    /// when "don't ask again" is set the prompt is skipped and exit is used.
    pub fn resolve_close(&mut self, has_tray: bool) -> CloseResolution {
        match self.on_close {
            OnCloseAction::Ask if !self.dont_ask_again => CloseResolution::Ask,
            OnCloseAction::Ask => CloseResolution::Exit,
            action => self.resolve_action(action, has_tray),
        }
    }

    /// Resolves an explicit action, applying tray fallback.
    pub fn resolve_action(&mut self, action: OnCloseAction, has_tray: bool) -> CloseResolution {
        match action {
            OnCloseAction::Ask => CloseResolution::Ask,
            OnCloseAction::Exit => CloseResolution::Exit,
            OnCloseAction::ToTaskbar => CloseResolution::ToTaskbar,
            OnCloseAction::ToTray => {
                if has_tray {
                    CloseResolution::ToTray
                } else if self.tray_fallback_notice_shown {
                    CloseResolution::Exit
                } else {
                    self.tray_fallback_notice_shown = true;
                    CloseResolution::NoticeThenExit {
                        notice_key: NOTICE_TRAY_UNAVAILABLE_KEY,
                    }
                }
            }
        }
    }

    /// Applies the user's answer from the ask dialog.
    ///
    /// `dont_ask_again` persists the effective choice into `on_close`.
    pub fn apply_ask_answer(
        &mut self,
        choice: OnCloseAction,
        dont_ask_again: bool,
        has_tray: bool,
    ) -> CloseResolution {
        if choice == OnCloseAction::Ask {
            return CloseResolution::Ask;
        }
        if dont_ask_again {
            let remembered = if choice == OnCloseAction::ToTray && !has_tray {
                OnCloseAction::Exit
            } else {
                choice
            };
            self.on_close = remembered;
            self.dont_ask_again = true;
        }
        self.resolve_action(choice, has_tray)
    }

    /// Effective minimize action; tray targets fall back to the taskbar.
    pub const fn resolve_minimize(&self, has_tray: bool) -> OnMinimizeAction {
        match self.on_minimize {
            OnMinimizeAction::ToTray if !has_tray => OnMinimizeAction::ToTaskbar,
            other => other,
        }
    }
}

// Password protection (doc 16 §2.6, doc 18).

/// Opaque password gate stored in config.
///
/// The model never accepts or stores plaintext. The config stores only an
/// opaque `rd-security` verifier string (`gui.password_protection_hash`); the
/// host supplies a constant-time verification closure backed by the
/// `rd-security` password hasher. This crate never reimplements password
/// hashing and never logs the candidate.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordProtection {
    enabled: bool,
    hash: Option<String>,
    locked: bool,
    failed_attempts: u32,
}

impl std::fmt::Debug for PasswordProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordProtection")
            .field("enabled", &self.enabled)
            .field("hash", &self.hash.as_ref().map(|_| "[redacted]"))
            .field("locked", &self.locked)
            .field("failed_attempts", &self.failed_attempts)
            .finish()
    }
}

impl PasswordProtection {
    /// Builds the gate from config values; empty hashes count as missing.
    pub fn from_config(enabled: bool, hash: Option<String>) -> Self {
        let hash = hash.filter(|value| !value.trim().is_empty());
        let locked = enabled && hash.is_some();
        Self {
            enabled,
            hash,
            locked,
            failed_attempts: 0,
        }
    }

    /// Reads `gui.password_protection_enabled` and `gui.password_protection_hash`.
    pub fn from_state(state: &AppState) -> Self {
        let enabled = config_bool(state, "gui", "password_protection_enabled", false);
        let hash = state
            .config_value("gui", "password_protection_hash")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Self::from_config(enabled, hash)
    }

    /// Config flag enabled, regardless of whether a secret exists.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// An opaque verifier hash is configured.
    pub fn has_secret(&self) -> bool {
        self.hash.is_some()
    }

    /// Protection is enabled but no secret was configured; host should repair
    /// config and not prompt with an unopenable window.
    pub fn secret_missing(&self) -> bool {
        self.enabled && self.hash.is_none()
    }

    /// Effective protection requires unlocking to show the window.
    pub fn is_protected(&self) -> bool {
        self.enabled && self.hash.is_some()
    }

    /// Window is currently locked behind the password prompt.
    pub fn is_locked(&self) -> bool {
        self.locked && self.is_protected()
    }

    /// Window is allowed to show without a prompt.
    pub fn is_unlocked(&self) -> bool {
        !self.is_locked()
    }

    /// Number of failed verification attempts since the last unlock.
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Locks the window (startup or hide-to-tray).
    pub fn lock(&mut self) {
        self.locked = self.is_protected();
    }

    /// Unlocks the window without verifying, for a trusted host path.
    pub fn unlock(&mut self) {
        if self.is_protected() {
            self.locked = false;
            self.failed_attempts = 0;
        }
    }

    /// Verifies `candidate` with `checker(candidate, stored_hash)`.
    ///
    /// Returns true and unlocks on success. A wrong candidate stays locked and
    /// increments the attempt count. Unprotected gates always return true.
    pub fn verify<F>(&mut self, candidate: &str, checker: F) -> bool
    where
        F: FnOnce(&str, &str) -> bool,
    {
        let Some(hash) = self.hash.as_deref() else {
            self.locked = false;
            return true;
        };
        if !self.enabled {
            self.locked = false;
            return true;
        }
        if checker(candidate, hash) {
            self.locked = false;
            self.failed_attempts = 0;
            true
        } else {
            self.locked = true;
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            false
        }
    }
}

// Single-instance forwarding (doc 16 §2.6, doc 17 §7).

/// Window action forwarded by a second instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedAction {
    /// Bring the main window to front.
    Focus,
    /// Minimize the main window.
    Minimize,
}

impl ForwardedAction {
    /// Extracts the last explicit window action flag from CLI arguments.
    ///
    /// Recognizes `--focus`/`-f`/`-focus`/`-afterupdate` and
    /// `--minimize`/`-m`/`-minimize`. Explicit flags win over other commands.
    /// A bare second launch with no other actionable CLI command defaults to
    /// [`ForwardedAction::Focus`]; returns `None` when other commands are present.
    pub fn from_args<I, S>(args: I) -> Option<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut action = None;
        let mut other_command = false;
        let mut skip_value = false;
        let mut first = true;
        for arg in args {
            let arg: &str = arg.as_ref();
            // Forwarded args keep argv0 first, like `rd-host::parse_from`.
            if first && !arg.starts_with('-') {
                first = false;
                continue;
            }
            first = false;
            if skip_value {
                skip_value = false;
                continue;
            }
            match arg {
                "--focus" | "-f" | "-focus" | "-afterupdate" => action = Some(Self::Focus),
                "--minimize" | "-m" | "-minimize" => action = Some(Self::Minimize),
                "-n" | "--new-instance" | "--console" | "-console" | "--dry-run" | "-dry-run"
                | "--headless" => {}
                "--home" | "--lang" | "-lang" => skip_value = true,
                _ => other_command = true,
            }
        }
        if action.is_some() {
            return action;
        }
        (!other_command).then_some(Self::Focus)
    }
}

/// Coalescing mailbox between the single-instance forwarder and the GUI thread.
///
/// Window-state actions collapse to the latest pending action, because only
/// the final window state is observable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardedQueue {
    pending: Option<ForwardedAction>,
}

impl ForwardedQueue {
    /// Empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues `action`, replacing any pending action.
    pub fn push(&mut self, action: ForwardedAction) {
        self.pending = Some(action);
    }

    /// Enqueues all actions in order with the same coalescing rule.
    pub fn push_all(&mut self, actions: impl IntoIterator<Item = ForwardedAction>) {
        for action in actions {
            self.push(action);
        }
    }

    /// Pending action without removing it.
    pub fn peek(&self) -> Option<ForwardedAction> {
        self.pending
    }

    /// Removes and returns the pending action for GUI application.
    pub fn take(&mut self) -> Option<ForwardedAction> {
        self.pending.take()
    }

    /// Drops the pending action.
    pub fn clear(&mut self) {
        self.pending = None;
    }

    /// True when no action waits.
    pub fn is_empty(&self) -> bool {
        self.pending.is_none()
    }

    /// Number of pending actions (`0` or `1`).
    pub fn len(&self) -> usize {
        usize::from(self.pending.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use serde_json::json;

    fn bubble_config(extra: Value) -> BubbleConfig {
        BubbleConfig::from_value(&extra)
    }

    #[test]
    fn bubble_config_parses_canonical_and_legacy_keys() {
        let config = bubble_config(json!({
            "new_links": false,
            "BubbleNotifyOnReconnectStartEnabled": true,
            "BubbleNotifyOnUpdateAvailableEnabled": false,
            "enabled_during_silent_mode": true,
            "stack_limit": 2,
            "DefaultTimeout": 5000,
            "FinalPositionAnchor": "TOP_LEFT",
            "Transparency": 80
        }));
        assert!(!config.is_enabled(BubbleKind::NewLinks));
        assert!(config.is_enabled(BubbleKind::ReconnectStart));
        assert!(!config.is_enabled(BubbleKind::UpdateAvailable));
        assert!(config.is_enabled(BubbleKind::ContainerLoaded));
        assert!(config.enabled_during_silent_mode);
        assert_eq!(config.stack_limit, 2);
        assert_eq!(config.timeout_ms, 5000);
        assert_eq!(config.anchor, BubbleAnchor::TopLeft);
        assert_eq!(config.resolved_anchor(), BubbleAnchor::TopLeft);
        assert_eq!(config.transparency, 80);
        assert_eq!(
            BubbleConfig::default().resolved_anchor(),
            BubbleAnchor::BottomRight
        );
        // JSON-encoded string form is also accepted.
        let encoded = BubbleConfig::from_value(&json!("{\"stack_limit\":4}"));
        assert_eq!(encoded.stack_limit, 4);
        // Invalid input falls back to defaults.
        assert_eq!(
            BubbleConfig::from_value(&json!(42)),
            BubbleConfig::default()
        );
    }

    #[test]
    fn bubble_expiry_stack_limit_and_dismiss() {
        let config = BubbleConfig {
            stack_limit: 3,
            ..BubbleConfig::default()
        };
        let mut stack = BubbleStack::new(config);
        for i in 0..5 {
            let id = stack
                .push_bubble(BubbleKind::NewLinks, vec![i.to_string()], 1_000)
                .expect("bubble allowed");
            assert_eq!(id, i + 1);
        }
        let visible = stack.visible(1_000);
        assert_eq!(visible.len(), 3);
        assert_eq!(visible[0].id, 3, "newest three kept, oldest first");
        assert_eq!(visible[2].id, 5);
        assert_eq!(visible[0].message_key, "bubble.new_links");
        assert_eq!(stack.visible(15_999).len(), 3);
        assert!(stack.visible(16_000).is_empty(), "15000ms timeout elapsed");
        assert_eq!(stack.prune(16_000), 5);
        assert!(stack.is_empty());

        let id = stack
            .push_bubble(BubbleKind::NewLinks, vec![], 20_000)
            .expect("bubble");
        assert_eq!(stack.visible(20_000).len(), 1);
        assert!(stack.dismiss(id));
        assert!(stack.visible(20_000).is_empty());
        assert!(!stack.dismiss(999));
        assert_eq!(stack.prune(20_000), 1);
    }

    #[test]
    fn bubble_silent_suppression_and_event_flags() {
        let mut config = BubbleConfig {
            enabled_during_silent_mode: false,
            ..BubbleConfig::default()
        };
        let mut stack = BubbleStack::new(config.clone());
        stack.set_silent_mode(true);
        assert!(stack
            .push_bubble(BubbleKind::NewLinks, vec!["3".into()], 100)
            .is_none());
        stack.set_silent_mode(false);
        assert!(stack
            .push_bubble(BubbleKind::NewLinks, vec!["3".into()], 100)
            .is_some());

        config.enabled_during_silent_mode = true;
        let mut stack = BubbleStack::new(config);
        stack.set_silent_mode(true);
        assert!(stack
            .push_bubble(BubbleKind::NewLinks, vec!["3".into()], 100)
            .is_some());

        config = BubbleConfig::default();
        config.enabled[BubbleKind::UpdateAvailable.index()] = false;
        let mut stack = BubbleStack::new(config);
        assert!(stack
            .push_bubble(BubbleKind::UpdateAvailable, vec![], 100)
            .is_none());

        let mut state = AppState::empty();
        state.config.insert("gui.silent_mode".into(), json!(true));
        let mut stack = BubbleStack::from_state(&state);
        assert!(stack
            .push_bubble(BubbleKind::NewLinks, vec!["1".into()], 100)
            .is_none());
        assert_eq!(BubbleKind::NewLinks.click_target(), Tab::Linkgrabber);
        assert_eq!(BubbleKind::DownloadStopped.click_target(), Tab::Downloads);
        assert_eq!(BubbleKind::LowCaptchaCredits.click_target(), Tab::Settings);
    }

    #[test]
    fn tray_model_fallback_tooltip_and_grey_icon() {
        let mut state = fixture_state();
        state.has_tray = false;
        state
            .config
            .insert("gui.tray_grey_icon".into(), json!(true));
        state
            .config
            .insert("gui.tray_clipboard_indicator".into(), json!(true));
        let config = TrayConfig::from_state(&state);
        assert!(config.grey_icon_when_idle);
        assert!(config.tooltip_enabled);
        let model = TrayModel::derive_with(&state, &config);
        assert!(!model.availability.available);
        assert!(model.availability.fallback_in_main_window);
        assert_eq!(
            model.availability.fallback_notice_key,
            Some(NOTICE_TRAY_UNAVAILABLE_KEY)
        );
        assert!(!model.availability.icon_greyed, "downloads are running");
        assert_eq!(model.entries.len(), 12);
        assert!(model
            .entries
            .iter()
            .any(|entry| entry.action == TrayAction::Exit && entry.enabled));
        assert!(model
            .entries
            .iter()
            .any(|entry| entry.action == TrayAction::EditorChunks));

        let tooltip = &model.tooltip;
        assert_eq!(tooltip.speed_bps, 2048);
        assert_eq!(tooltip.running_count, 2);
        assert!((tooltip.progress_fraction - 0.475).abs() < 1e-6);
        assert_eq!(tooltip.eta_text, "2s");

        state.status.engine = EngineState::Stopped;
        state.status.speed_bps = 0;
        let idle = TrayModel::derive_with(&state, &config);
        assert!(idle.availability.icon_greyed);
        assert_eq!(idle.tooltip.running_count, 0);
        assert_eq!(idle.tooltip.eta_text, "-");
    }

    #[test]
    fn tray_entries_reflect_toggle_and_engine_state() {
        let mut state = fixture_state();
        state.has_tray = true;
        state.status.global_premium = true;
        state.status.clipboard_monitor = true;
        state
            .config
            .insert("reconnect.AutoReconnectEnabled".into(), json!(true));
        let model = TrayModel::derive(&state);
        assert!(model.availability.available);
        let entry = |action: TrayAction| {
            model
                .entries
                .iter()
                .find(|entry| entry.action == action)
                .copied()
                .expect("entry present")
        };
        assert_eq!(entry(TrayAction::PauseStart).label_key, "action.pause");
        assert!(entry(TrayAction::PauseStart).enabled);
        assert_eq!(entry(TrayAction::GlobalPremium).active, Some(true));
        assert_eq!(entry(TrayAction::ClipboardMonitor).active, Some(true));
        assert_eq!(entry(TrayAction::AutoReconnect).active, Some(true));
        assert!(!entry(TrayAction::Update).enabled);
        assert_eq!(entry(TrayAction::Exit).action_id, "exit");
        assert_eq!(entry(TrayAction::Exit).label_key, "action.exit");
    }

    #[test]
    fn close_action_resolution_handles_ask_and_missing_tray() {
        let mut state = AppState::empty();
        state
            .config
            .insert("gui.on_close_action".into(), json!("TO_TRAY"));
        state
            .config
            .insert("gui.on_minimize_action".into(), json!("TO_TRAY"));
        let mut model = CloseModel::from_state(&state);
        assert_eq!(model.on_close, OnCloseAction::ToTray);
        assert_eq!(model.on_minimize, OnMinimizeAction::ToTray);
        assert_eq!(model.resolve_minimize(true), OnMinimizeAction::ToTray);
        assert_eq!(model.resolve_minimize(false), OnMinimizeAction::ToTaskbar);

        assert_eq!(model.resolve_close(true), CloseResolution::ToTray);
        assert_eq!(
            model.resolve_close(false),
            CloseResolution::NoticeThenExit {
                notice_key: NOTICE_TRAY_UNAVAILABLE_KEY
            }
        );
        assert!(model.tray_fallback_notice_shown);
        assert_eq!(model.resolve_close(false), CloseResolution::Exit);
        assert!(CloseResolution::Exit.exits());
        assert_eq!(
            CloseResolution::NoticeThenExit {
                notice_key: NOTICE_TRAY_UNAVAILABLE_KEY
            }
            .notice_key(),
            Some(NOTICE_TRAY_UNAVAILABLE_KEY)
        );

        let mut ask_state = AppState::empty();
        ask_state
            .config
            .insert("gui.on_close_action".into(), json!("ask"));
        let mut ask = CloseModel::from_state(&ask_state);
        assert_eq!(ask.on_close, OnCloseAction::Ask);
        assert_eq!(ask.resolve_close(true), CloseResolution::Ask);
        assert_eq!(
            ask.apply_ask_answer(OnCloseAction::ToTaskbar, true, true),
            CloseResolution::ToTaskbar
        );
        assert_eq!(ask.on_close, OnCloseAction::ToTaskbar);
        assert_eq!(ask.resolve_close(true), CloseResolution::ToTaskbar);

        let mut suppressed = CloseModel::from_state(&AppState::empty());
        suppressed.dont_ask_again = true;
        assert_eq!(suppressed.resolve_close(true), CloseResolution::Exit);

        let mut fallback = CloseModel::from_state(&AppState::empty());
        assert_eq!(
            fallback.apply_ask_answer(OnCloseAction::ToTray, true, false),
            CloseResolution::NoticeThenExit {
                notice_key: NOTICE_TRAY_UNAVAILABLE_KEY
            }
        );
        assert_eq!(fallback.on_close, OnCloseAction::Exit);
        assert_eq!(fallback.resolve_close(false), CloseResolution::Exit);

        assert_eq!(OnCloseAction::parse("to-tray"), Some(OnCloseAction::ToTray));
        assert_eq!(OnCloseAction::parse("bogus"), None);
        assert_eq!(
            OnMinimizeAction::parse("TO_TASKBAR"),
            Some(OnMinimizeAction::ToTaskbar)
        );
    }

    #[test]
    fn password_gate_locks_and_counts_failed_attempts() {
        let mut state = AppState::empty();
        state
            .config
            .insert("gui.password_protection_enabled".into(), json!(true));
        state.config.insert(
            "gui.password_protection_hash".into(),
            json!("argon2id$opaque$verifier"),
        );
        let mut gate = PasswordProtection::from_state(&state);
        assert!(gate.is_protected());
        assert!(gate.is_locked());
        assert!(!gate.secret_missing());
        let debug = format!("{gate:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("argon2id$opaque$verifier"));

        let checker = |candidate: &str, hash: &str| {
            hash == "argon2id$opaque$verifier" && candidate == "s3cret"
        };
        assert!(!gate.verify("wrong", checker));
        assert!(gate.is_locked());
        assert_eq!(gate.failed_attempts(), 1);
        assert!(!gate.verify("wrong-again", checker));
        assert_eq!(gate.failed_attempts(), 2);
        assert!(gate.is_locked());
        assert!(gate.verify("s3cret", checker));
        assert!(gate.is_unlocked());
        assert_eq!(gate.failed_attempts(), 0);
        gate.lock();
        assert!(gate.is_locked());

        let no_secret = PasswordProtection::from_config(true, None);
        assert!(no_secret.secret_missing());
        assert!(no_secret.is_unlocked());
        assert!(!no_secret.is_locked());
        let mut empty = PasswordProtection::from_config(true, Some("   ".into()));
        assert!(empty.secret_missing());
        assert!(empty.verify("anything", |_, _| false));

        let disabled = PasswordProtection::from_config(false, Some("hash".into()));
        assert!(!disabled.is_protected());
        assert!(disabled.is_unlocked());
    }

    #[test]
    fn forwarded_queue_coalesces_to_latest_action() {
        let mut queue = ForwardedQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.take(), None);
        queue.push(ForwardedAction::Focus);
        queue.push(ForwardedAction::Focus);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.peek(), Some(ForwardedAction::Focus));
        queue.push(ForwardedAction::Minimize);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.peek(), Some(ForwardedAction::Minimize));
        assert_eq!(queue.take(), Some(ForwardedAction::Minimize));
        assert!(queue.is_empty());
        queue.push_all([ForwardedAction::Minimize, ForwardedAction::Focus]);
        assert_eq!(queue.take(), Some(ForwardedAction::Focus));
        queue.push(ForwardedAction::Minimize);
        queue.clear();
        assert!(queue.is_empty());

        assert_eq!(
            ForwardedAction::from_args(["--focus", "-m"]),
            Some(ForwardedAction::Minimize)
        );
        assert_eq!(
            ForwardedAction::from_args(["-m", "--focus"]),
            Some(ForwardedAction::Focus)
        );
        assert_eq!(ForwardedAction::from_args(["--other"]), None);
    }

    #[test]
    fn forwarded_args_default_to_focus_only_for_bare_launch() {
        assert_eq!(
            ForwardedAction::from_args(std::iter::empty::<&str>()),
            Some(ForwardedAction::Focus)
        );
        assert_eq!(
            ForwardedAction::from_args(["/usr/bin/rdownloader"]),
            Some(ForwardedAction::Focus)
        );
        assert_eq!(
            ForwardedAction::from_args(["/usr/bin/rdownloader", "--add-links", "http://a.test/1"]),
            None
        );
        assert_eq!(
            ForwardedAction::from_args(["--minimize", "--add-links", "http://a.test/1"]),
            Some(ForwardedAction::Minimize)
        );
    }
}
