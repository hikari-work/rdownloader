//! Dialog view-models: Add Links, Captcha, File Exists, Confirm Delete and
//! the doc 16 §5 dialog inventory.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use rd_core::{
    AccountGroup, AccountId, AccountReference, CaptchaAnswer, CaptchaChallenge, CaptchaId,
    CaptchaKind, HosterRule, HosterRuleMode, IfFileExistsAction, LinkFilterRule, PackagizerRule,
    Priority, RuleId,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::bridge::{AddLinksRequest, CaptchaAction, UiCommand};
use crate::shortcuts::ShortcutAction;
use crate::state::AppState;
use crate::table::NodeId;

/// Default captcha dialog timeout in milliseconds (10 minutes).
pub const DEFAULT_CAPTCHA_TIMEOUT_MS: i64 = 600_000;
/// Maximum placed clicks accepted by a multi-click captcha dialog.
pub const MAX_CAPTCHA_CLICKS: usize = 32;
/// Dialog default action on timeout / default button (doc 16 §5).
pub const CAPTCHA_DEFAULT_ACTION: CaptchaAction = CaptchaAction::SkipSingle;

/// Generic dialog validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DialogError {
    /// No captcha answer entered or no clicks placed.
    #[error("captcha answer is empty")]
    EmptyAnswer,
    /// Captcha timed out.
    #[error("captcha has expired")]
    Expired,
    /// No file-exists choice selected.
    #[error("no file-exists choice selected")]
    NoChoice,
    /// Delete confirmation has no selected nodes.
    #[error("nothing selected")]
    EmptySelection,
}

impl DialogError {
    /// `rd-i18n` key explaining the error.
    pub fn message_key(self) -> &'static str {
        match self {
            Self::EmptyAnswer => "disabled.captcha_empty_answer",
            Self::Expired => "disabled.captcha_expired",
            Self::NoChoice => "disabled.nothing_selected",
            Self::EmptySelection => "disabled.delete_selection_empty",
        }
    }
}

/// Add Links dialog state (modeless 700x300 in legacy).
#[derive(Clone, PartialEq, Eq)]
pub struct AddLinksDialog {
    pub open: bool,
    /// Multiline URL/text input.
    pub text: String,
    /// Destination folder.
    pub destination: String,
    pub package_name: String,
    pub archive_password: String,
    pub download_password: String,
    pub priority: Priority,
    pub comment: String,
    /// Extract archives after download.
    pub extract: bool,
    /// Deep link analysis toggle.
    pub deep_analyse: bool,
    /// Overwrite Packagizer results.
    pub overwrite_packagizer: bool,
    /// Remembered dialog size; legacy default is 700x300.
    pub size: DialogSize,
    /// Recent destination folders, newest first.
    pub destination_history: Vec<String>,
    /// Recent package names, newest first.
    pub package_history: Vec<String>,
}

impl fmt::Debug for AddLinksDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddLinksDialog")
            .field("open", &self.open)
            .field("text", &self.text)
            .field("destination", &self.destination)
            .field("package_name", &self.package_name)
            .field("archive_password", &"[redacted]")
            .field("download_password", &"[redacted]")
            .field("priority", &self.priority)
            .field("comment", &self.comment)
            .field("extract", &self.extract)
            .field("deep_analyse", &self.deep_analyse)
            .field("overwrite_packagizer", &self.overwrite_packagizer)
            .field("size", &self.size)
            .field("destination_history", &self.destination_history)
            .field("package_history", &self.package_history)
            .finish()
    }
}

impl AddLinksDialog {
    /// Dialog id used by `gui.dialog_sizes` and `gui.dialog_state`.
    pub const DIALOG_ID: &'static str = "add_links";
    /// Legacy default dialog size (700x300).
    pub const DEFAULT_SIZE: DialogSize = DialogSize::ADD_LINKS;
}

impl Default for AddLinksDialog {
    fn default() -> Self {
        Self {
            open: false,
            text: String::new(),
            destination: String::new(),
            package_name: String::new(),
            archive_password: String::new(),
            download_password: String::new(),
            priority: Priority::Normal,
            comment: String::new(),
            extract: true,
            deep_analyse: false,
            overwrite_packagizer: false,
            size: Self::DEFAULT_SIZE,
            destination_history: Vec::new(),
            package_history: Vec::new(),
        }
    }
}

impl AddLinksDialog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Dialog id used by `gui.dialog_sizes` and `gui.dialog_state`.
    pub fn dialog_id() -> &'static str {
        Self::DIALOG_ID
    }

    /// Applies the remembered size from `gui.dialog_sizes`.
    pub fn apply_remembered_size(&mut self, state: &AppState) {
        self.size = remembered_dialog_size(state, Self::DIALOG_ID, Self::DEFAULT_SIZE);
    }

    /// Command persisting the current size under `gui.dialog_sizes`.
    pub fn persist_size_command(&self, state: &AppState) -> UiCommand {
        persist_dialog_size_command(state, Self::DIALOG_ID, self.size)
    }

    /// Records the current destination in the dialog history.
    pub fn remember_destination(&mut self) -> bool {
        record_history(
            &mut self.destination_history,
            &self.destination,
            DIALOG_HISTORY_MAX,
        )
    }

    /// Records the current package name in the dialog history.
    pub fn remember_package(&mut self) -> bool {
        record_history(
            &mut self.package_history,
            &self.package_name,
            DIALOG_HISTORY_MAX,
        )
    }

    pub fn open(&mut self, destination: impl Into<String>) {
        self.open = true;
        if self.destination.trim().is_empty() {
            self.destination = destination.into();
        }
    }

    /// Closes the dialog and clears transient input.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    pub fn validate(&self) -> Result<AddLinksRequest, Vec<&'static str>> {
        let mut errors = Vec::new();
        if self.text.trim().is_empty() {
            errors.push("dialog.add_links.validation_input");
        }
        let destination = self.destination.trim();
        if destination.is_empty() || destination.contains('\0') {
            errors.push("dialog.add_links.validation_destination");
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let opt = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        };
        Ok(AddLinksRequest {
            text: self.text.trim().to_owned(),
            destination: destination.to_owned(),
            package_name: opt(&self.package_name),
            archive_password: opt(&self.archive_password),
            download_password: opt(&self.download_password),
            priority: self.priority,
            comment: opt(&self.comment),
            extract: self.extract,
            deep_analyse: self.deep_analyse,
            overwrite_packagizer: self.overwrite_packagizer,
        })
    }

    /// Validated command submitted by the OK button.
    pub fn command(&self) -> Result<UiCommand, Vec<&'static str>> {
        self.validate().map(UiCommand::AddLinks)
    }
}

/// Captcha dialog flavour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptchaDialogKind {
    /// Text answer over an image.
    Image,
    /// Ordered click points over an image.
    MultiClick,
}

impl CaptchaDialogKind {
    /// Maps a core captcha kind.
    pub fn from_core(kind: CaptchaKind) -> Self {
        match kind {
            CaptchaKind::Click | CaptchaKind::MultiClick => Self::MultiClick,
            _ => Self::Image,
        }
    }
}

/// Captcha dialog state (image or multi-click).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptchaDialog {
    pub challenge_id: CaptchaId,
    pub hoster: String,
    pub kind: CaptchaDialogKind,
    /// PNG image bytes when loaded.
    pub image_png: Option<Vec<u8>>,
    /// Typed text answer.
    pub answer: String,
    /// Placed click points for multi-click challenges.
    pub clicks: Vec<(u32, u32)>,
    /// Timeout deadline in epoch milliseconds.
    pub deadline_ms: i64,
    /// Image rotation in degrees clockwise (0/90/180/270).
    pub rotation_deg: i32,
    /// Greyscale display toggle.
    pub greyscale: bool,
    /// Image bytes are available for rendering.
    pub image_loaded: bool,
}

impl CaptchaDialog {
    /// Creates a dialog for `challenge` with the default or challenge timeout.
    #[must_use]
    pub fn new(challenge: &CaptchaChallenge, now_ms: i64) -> Self {
        let timeout = if challenge.timeout_ms > 0 {
            challenge.timeout_ms
        } else {
            DEFAULT_CAPTCHA_TIMEOUT_MS
        };
        Self {
            challenge_id: challenge.id,
            hoster: challenge.hoster.clone(),
            kind: CaptchaDialogKind::from_core(challenge.kind),
            image_png: challenge.image_png.clone(),
            answer: String::new(),
            clicks: Vec::new(),
            deadline_ms: now_ms + timeout,
            rotation_deg: 0,
            greyscale: false,
            image_loaded: challenge.image_png.is_some(),
        }
    }

    pub fn set_image(&mut self, png: Vec<u8>) {
        self.image_png = Some(png);
        self.image_loaded = true;
    }

    /// Remaining milliseconds until timeout (never negative).
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        (self.deadline_ms - now_ms).max(0)
    }

    pub fn expired(&self, now_ms: i64) -> bool {
        now_ms >= self.deadline_ms
    }

    /// Countdown text as `MM:SS`.
    pub fn countdown_text(&self, now_ms: i64) -> String {
        let secs = (self.remaining_ms(now_ms) as u64).div_ceil(1000);
        format!("{:02}:{:02}", secs / 60, secs % 60)
    }

    /// Rotates the image 90 degrees clockwise.
    pub fn rotate_right(&mut self) {
        self.rotation_deg = (self.rotation_deg + 90) % 360;
    }

    /// Rotates the image 90 degrees counter-clockwise.
    pub fn rotate_left(&mut self) {
        self.rotation_deg = (self.rotation_deg - 90).rem_euclid(360);
    }

    pub fn toggle_greyscale(&mut self) {
        self.greyscale = !self.greyscale;
    }

    /// Places a click point for a multi-click challenge, rejecting invalid
    /// coordinates and the single-image flavour.
    pub fn add_click(&mut self, x: u32, y: u32, image_width: u32, image_height: u32) -> bool {
        if self.kind != CaptchaDialogKind::MultiClick
            || image_width == 0
            || image_height == 0
            || x >= image_width
            || y >= image_height
            || self.clicks.len() >= MAX_CAPTCHA_CLICKS
        {
            return false;
        }
        self.clicks.push((x, y));
        true
    }

    /// Removes the last placed click, returning true when one was removed.
    pub fn remove_last_click(&mut self) -> bool {
        self.clicks.pop().is_some()
    }

    /// Applies a resolved captcha shortcut action.
    pub fn apply_shortcut(&mut self, action: ShortcutAction) -> bool {
        match action {
            ShortcutAction::CaptchaRotateRight => {
                self.rotate_right();
                true
            }
            ShortcutAction::CaptchaRotateLeft => {
                self.rotate_left();
                true
            }
            ShortcutAction::CaptchaGreyscale => {
                self.toggle_greyscale();
                true
            }
            ShortcutAction::CaptchaRemoveClick => self.remove_last_click(),
            _ => false,
        }
    }

    /// Current answer payload; empty answers are rejected.
    pub fn answer(&self) -> Result<CaptchaAnswer, DialogError> {
        match self.kind {
            CaptchaDialogKind::Image => {
                let text = self.answer.trim();
                if text.is_empty() {
                    Err(DialogError::EmptyAnswer)
                } else {
                    Ok(CaptchaAnswer::Text(text.to_owned()))
                }
            }
            CaptchaDialogKind::MultiClick => {
                if self.clicks.is_empty() {
                    Err(DialogError::EmptyAnswer)
                } else {
                    Ok(CaptchaAnswer::Points(self.clicks.clone()))
                }
            }
        }
    }

    /// True when the Submit button can be pressed.
    pub fn submit_enabled(&self, now_ms: i64) -> bool {
        !self.expired(now_ms) && self.answer().is_ok()
    }

    pub fn submit_command(&self, now_ms: i64) -> Result<UiCommand, DialogError> {
        if self.expired(now_ms) {
            return Err(DialogError::Expired);
        }
        let answer = self.answer()?;
        Ok(UiCommand::CaptchaAnswer {
            id: self.challenge_id,
            answer,
        })
    }

    pub fn action_command(&self, action: CaptchaAction) -> UiCommand {
        UiCommand::CaptchaAction {
            id: self.challenge_id,
            action,
        }
    }

    /// Action the dialog applies automatically on timeout.
    pub fn timeout_action(&self, now_ms: i64) -> Option<CaptchaAction> {
        self.expired(now_ms).then_some(CAPTCHA_DEFAULT_ACTION)
    }

    /// Action button descriptors with enabled state.
    pub fn buttons(&self, now_ms: i64) -> Vec<CaptchaButton> {
        CaptchaAction::ALL
            .iter()
            .map(|action| CaptchaButton {
                action: *action,
                label_key: action.label_key(),
                enabled: match action {
                    CaptchaAction::Submit => self.submit_enabled(now_ms),
                    _ => true,
                },
                default_action: *action == CAPTCHA_DEFAULT_ACTION,
            })
            .collect()
    }
}

/// One captcha dialog action button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptchaButton {
    pub action: CaptchaAction,
    pub label_key: &'static str,
    pub enabled: bool,
    /// True for the default (skip single) action.
    pub default_action: bool,
}

/// Outcome chosen in the file-exists prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileExistsChoice {
    Overwrite,
    Rename,
    Skip,
}

impl FileExistsChoice {
    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Overwrite => "dialog.file_exists.overwrite",
            Self::Rename => "dialog.file_exists.rename",
            Self::Skip => "dialog.file_exists.skip",
        }
    }

    /// Maps to the core engine policy.
    pub fn to_core(self) -> IfFileExistsAction {
        match self {
            Self::Overwrite => IfFileExistsAction::OverwriteFile,
            Self::Rename => IfFileExistsAction::AutoRename,
            Self::Skip => IfFileExistsAction::SkipFile,
        }
    }
}

/// File-exists overwrite prompt state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileExistsDialog {
    pub open: bool,
    /// Conflicting filename.
    pub file_name: String,
    /// Destination folder.
    pub destination: String,
    /// Selected choice; `None` until the user picks one.
    pub choice: Option<FileExistsChoice>,
    /// Apply choice to every file in this job.
    pub apply_to_all: bool,
}

impl FileExistsDialog {
    /// Opens a prompt for one conflicting path.
    pub fn new(file_name: impl Into<String>, destination: impl Into<String>) -> Self {
        Self {
            open: true,
            file_name: file_name.into(),
            destination: destination.into(),
            choice: None,
            apply_to_all: false,
        }
    }

    pub fn command(&self) -> Result<UiCommand, DialogError> {
        let choice = self.choice.ok_or(DialogError::NoChoice)?;
        Ok(UiCommand::ResolveFileExists {
            choice: choice.to_core(),
            apply_to_all: self.apply_to_all,
        })
    }
}

/// Confirm-delete prompt state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmDeleteDialog {
    pub open: bool,
    pub link_count: usize,
    pub package_count: usize,
    /// OS trash is available; disables file deletion when false.
    pub trash_available: bool,
    /// Also move downloaded files to trash.
    pub delete_files: bool,
    /// Persist "do not ask again".
    pub dont_ask_again: bool,
    /// Final-selection delete (removes paths outside the list too).
    pub final_selection: bool,
}

impl ConfirmDeleteDialog {
    pub fn new(link_count: usize, package_count: usize, trash_available: bool) -> Self {
        Self {
            open: true,
            link_count,
            package_count,
            trash_available,
            delete_files: false,
            dont_ask_again: false,
            final_selection: false,
        }
    }

    /// Toggles file deletion; unavailable without an OS trash implementation.
    pub fn toggle_delete_files(&mut self) {
        if self.trash_available {
            self.delete_files = !self.delete_files;
        } else {
            self.delete_files = false;
        }
    }

    /// Dialog id used by `gui.dont_show_again`.
    pub const DIALOG_ID: &'static str = "confirm_delete";

    /// True when a previous "do not ask again" suppresses this prompt.
    pub fn suppressed(state: &AppState) -> bool {
        dont_show_again(state, Self::DIALOG_ID)
    }

    /// Command persisting "do not ask again" when checked.
    pub fn persist_command(&self, state: &AppState) -> Option<UiCommand> {
        self.dont_ask_again
            .then(|| persist_dont_show_again_command(state, Self::DIALOG_ID, true))
    }

    pub fn affects_files(&self) -> bool {
        self.delete_files && self.trash_available || self.final_selection
    }

    /// Validates and builds the delete command for `selection`.
    pub fn command(&self, selection: &[NodeId]) -> Result<UiCommand, DialogError> {
        if selection.is_empty() || (self.link_count == 0 && self.package_count == 0) {
            return Err(DialogError::EmptySelection);
        }
        Ok(UiCommand::DeleteSelection {
            nodes: selection.to_vec(),
            delete_files: self.delete_files && self.trash_available,
            final_selection: self.final_selection,
        })
    }
}

/// Builds a captcha dialog from the first pending challenge, when present.
pub fn captcha_dialog_from_state(state: &AppState, now_ms: i64) -> Option<CaptchaDialog> {
    state
        .captcha
        .first()
        .map(|challenge| CaptchaDialog::new(challenge, now_ms))
}

/// Dialog geometry persisted per dialog id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogSize {
    /// Width in logical pixels.
    pub width: u32,
    /// Height in logical pixels.
    pub height: u32,
}

impl DialogSize {
    /// Legacy Add Links size (700x300).
    pub const ADD_LINKS: Self = Self::new(700, 300);

    /// Creates a size, clamping zero dimensions to 1.
    pub const fn new(width: u32, height: u32) -> Self {
        Self {
            width: if width == 0 { 1 } else { width },
            height: if height == 0 { 1 } else { height },
        }
    }
}

/// Config namespace for GUI dialog persistence.
pub const GUI_NAMESPACE: &str = "gui";
/// JSON object keyed by dialog id for general dialog state.
pub const DIALOG_STATE_KEY: &str = "dialog_state";
/// JSON object keyed by dialog id for "do not ask again" flags.
pub const DONT_SHOW_AGAIN_KEY: &str = "dont_show_again";
/// JSON object keyed by dialog id for remembered dialog sizes.
pub const DIALOG_SIZES_KEY: &str = "dialog_sizes";
/// Maximum entries kept in dialog field histories.
pub const DIALOG_HISTORY_MAX: usize = 25;
/// Placeholder returned by [`mask_secret`] for any non-empty secret.
const SECRET_MASK: &str = "••••••••";
const SECRET_KEY_FRAGMENTS: &[&str] = &["password", "secret", "passphrase", "token"];

/// Masks a secret for display; the length is never revealed.
pub fn mask_secret(secret: &str) -> String {
    if secret.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

/// Recursively replaces secret-like object fields with masked values.
pub fn sanitize_persisted_state(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    let sanitized = if SECRET_KEY_FRAGMENTS
                        .iter()
                        .any(|fragment| lower.contains(fragment))
                    {
                        match v {
                            Value::String(s) => Value::String(mask_secret(s)),
                            _ => Value::Null,
                        }
                    } else {
                        sanitize_persisted_state(v)
                    };
                    (k.clone(), sanitized)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(sanitize_persisted_state).collect()),
        other => other.clone(),
    }
}

fn config_object(state: &AppState, key: &str) -> Map<String, Value> {
    state
        .config_value(GUI_NAMESPACE, key)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// Reads one entry from a persisted `gui.<key>` JSON object.
pub fn persisted_dialog_value(state: &AppState, key: &str, dialog_id: &str) -> Option<Value> {
    config_object(state, key).get(dialog_id).cloned()
}

/// Builds a `SetConfig` command merging one sanitized entry into `gui.<key>`.
pub fn persist_dialog_value(
    state: &AppState,
    key: &str,
    dialog_id: &str,
    value: Value,
) -> UiCommand {
    let mut object = config_object(state, key);
    object.insert(dialog_id.to_owned(), sanitize_persisted_state(&value));
    UiCommand::SetConfig {
        namespace: GUI_NAMESPACE.to_owned(),
        key: key.to_owned(),
        value: Value::Object(object),
    }
}

/// Remembered size for `dialog_id`, falling back to `default`.
pub fn remembered_dialog_size(
    state: &AppState,
    dialog_id: &str,
    default: DialogSize,
) -> DialogSize {
    let Some(entry) = persisted_dialog_value(state, DIALOG_SIZES_KEY, dialog_id) else {
        return default;
    };
    let width = entry.get("width").and_then(Value::as_u64);
    let height = entry.get("height").and_then(Value::as_u64);
    match (width, height) {
        (Some(w), Some(h)) if w > 0 && h > 0 => DialogSize::new(
            u32::try_from(w).unwrap_or(default.width),
            u32::try_from(h).unwrap_or(default.height),
        ),
        _ => default,
    }
}

/// Builds a `SetConfig` command storing `size` for `dialog_id`.
pub fn persist_dialog_size_command(
    state: &AppState,
    dialog_id: &str,
    size: DialogSize,
) -> UiCommand {
    let mut object = config_object(state, DIALOG_SIZES_KEY);
    object.insert(
        dialog_id.to_owned(),
        serde_json::json!({ "width": size.width.max(1), "height": size.height.max(1) }),
    );
    UiCommand::SetConfig {
        namespace: GUI_NAMESPACE.to_owned(),
        key: DIALOG_SIZES_KEY.to_owned(),
        value: Value::Object(object),
    }
}

/// True when `dialog_id` has "do not ask again" persisted.
pub fn dont_show_again(state: &AppState, dialog_id: &str) -> bool {
    persisted_dialog_value(state, DONT_SHOW_AGAIN_KEY, dialog_id)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Builds a `SetConfig` command persisting the "do not ask again" flag.
pub fn persist_dont_show_again_command(
    state: &AppState,
    dialog_id: &str,
    dont_show: bool,
) -> UiCommand {
    persist_dialog_value(
        state,
        DONT_SHOW_AGAIN_KEY,
        dialog_id,
        Value::Bool(dont_show),
    )
}

/// Records `entry` newest-first with case-insensitive dedupe and a cap.
pub fn record_history(history: &mut Vec<String>, entry: &str, max: usize) -> bool {
    let entry = entry.trim();
    if entry.is_empty() || max == 0 {
        return false;
    }
    if history
        .first()
        .is_some_and(|first| first.eq_ignore_ascii_case(entry))
    {
        return false;
    }
    history.retain(|item| !item.eq_ignore_ascii_case(entry));
    history.insert(0, entry.to_owned());
    history.truncate(max);
    true
}

/// Case-insensitive "contains" suggestions in newest-first order.
pub fn history_suggestions<'a>(history: &'a [String], query: &str) -> Vec<&'a str> {
    let query = query.trim().to_ascii_lowercase();
    history
        .iter()
        .filter(|entry| query.is_empty() || entry.to_ascii_lowercase().contains(&query))
        .map(String::as_str)
        .collect()
}

/// Keys handled by the shared dialog keyboard defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogKey {
    /// Default action.
    Enter,
    /// Cancel / close.
    Escape,
}

/// Result of applying a dialog key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogOutcome {
    /// Run the dialog's default action.
    Default,
    /// Cancel or close the dialog.
    Cancel,
    /// Key does nothing (default action disabled).
    Ignore,
}

/// Enter triggers the default action only when enabled; Esc always cancels.
pub fn dialog_key_outcome(key: DialogKey, default_enabled: bool) -> DialogOutcome {
    match key {
        DialogKey::Enter if default_enabled => DialogOutcome::Default,
        DialogKey::Enter => DialogOutcome::Ignore,
        DialogKey::Escape => DialogOutcome::Cancel,
    }
}

/// Keyboard focus trap over a dialog's enabled field list (Tab/Shift+Tab).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FocusOrder {
    enabled: Vec<bool>,
    current: Option<usize>,
}

impl FocusOrder {
    /// Creates a focus order from per-field enabled flags.
    pub fn new(enabled: impl IntoIterator<Item = bool>) -> Self {
        Self {
            enabled: enabled.into_iter().collect(),
            current: None,
        }
    }

    pub fn len(&self) -> usize {
        self.enabled.len()
    }

    pub fn is_empty(&self) -> bool {
        self.enabled.is_empty()
    }

    pub fn current(&self) -> Option<usize> {
        self.current
    }

    /// Focuses `index` when the field exists and is enabled.
    pub fn focus(&mut self, index: usize) -> bool {
        if self.enabled.get(index).copied().unwrap_or(false) {
            self.current = Some(index);
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.current = None;
    }

    /// Moves focus to the previous enabled field, wrapping.
    pub fn previous(&mut self) -> Option<usize> {
        self.step(false)
    }

    fn step(&mut self, forward: bool) -> Option<usize> {
        let len = self.enabled.len();
        if len == 0 || !self.enabled.iter().any(|enabled| *enabled) {
            self.current = None;
            return None;
        }
        let start = match self.current {
            Some(index) => index,
            None if forward => len - 1,
            None => 0,
        };
        for offset in 1..=len {
            let index = if forward {
                (start + offset) % len
            } else {
                (start + len - offset % len) % len
            };
            if self.enabled[index] {
                self.current = Some(index);
                return self.current;
            }
        }
        None
    }
}

impl Iterator for FocusOrder {
    type Item = usize;

    /// Moves focus to the next enabled field, wrapping.
    fn next(&mut self) -> Option<usize> {
        self.step(true)
    }
}

/// Container delete-after-import policy (doc 16 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContainerDeletePolicy {
    Delete,
    /// Move the container file to the OS trash.
    Recycle,
    Ask,
    DontDelete,
}

impl ContainerDeletePolicy {
    /// All policies in dialog order.
    pub const ALL: [Self; 4] = [Self::Delete, Self::Recycle, Self::Ask, Self::DontDelete];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "DELETE",
            Self::Recycle => "RECYCLE",
            Self::Ask => "ASK",
            Self::DontDelete => "DONT_DELETE",
        }
    }

    /// `rd-i18n` key for the choice label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Delete => "dialog.container_delete.delete",
            Self::Recycle => "dialog.container_delete.recycle",
            Self::Ask => "dialog.container_delete.ask",
            Self::DontDelete => "dialog.container_delete.dont_delete",
        }
    }

    /// Parses a storage string.
    pub fn from_key(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|policy| policy.as_str().eq_ignore_ascii_case(raw.trim()))
    }
}

/// Container extensions supported by the Add Container dialog.
pub const CONTAINER_EXTENSIONS: &[&str] = &["dlc", "rsdf", "ccf", "sfdl", "nzb", "jdc"];

/// True when `input` names a container with a supported extension.
pub fn is_supported_container(input: &str) -> bool {
    let without_query = input.trim().split(['?', '#']).next().unwrap_or("");
    let file = without_query.rsplit('/').next().unwrap_or("");
    file.rsplit_once('.')
        .map(|(_, ext)| CONTAINER_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Add Container dialog state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddContainerDialog {
    pub open: bool,
    /// Container file path or URL.
    pub input: String,
    /// Optional container password.
    pub password: String,
    /// Container appears to be encrypted and needs a password.
    pub encrypted: bool,
    pub delete_policy: ContainerDeletePolicy,
}

impl Default for AddContainerDialog {
    fn default() -> Self {
        Self {
            open: false,
            input: String::new(),
            password: String::new(),
            encrypted: false,
            delete_policy: ContainerDeletePolicy::DontDelete,
        }
    }
}

impl AddContainerDialog {
    /// Dialog id used by `gui.dialog_state`.
    pub const DIALOG_ID: &'static str = "add_container";

    /// Fresh closed dialog restored from persisted policy.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self, input: impl Into<String>) {
        self.open = true;
        self.input = input.into();
    }

    /// Closes the dialog and clears transient input.
    pub fn close(&mut self) {
        let policy = self.delete_policy;
        *self = Self::default();
        self.delete_policy = policy;
    }

    /// Restores the remembered delete policy from `gui.dialog_state`.
    pub fn restore(state: &AppState) -> Self {
        let mut dialog = Self::default();
        if let Some(policy) = persisted_dialog_value(state, DIALOG_STATE_KEY, Self::DIALOG_ID)
            .as_ref()
            .and_then(|v| v.get("delete_policy"))
            .and_then(Value::as_str)
            .and_then(ContainerDeletePolicy::from_key)
        {
            dialog.delete_policy = policy;
        }
        dialog
    }

    /// Command persisting the delete policy in `gui.dialog_state`.
    pub fn policy_command(&self, state: &AppState) -> UiCommand {
        persist_dialog_value(
            state,
            DIALOG_STATE_KEY,
            Self::DIALOG_ID,
            serde_json::json!({ "delete_policy": self.delete_policy.as_str() }),
        )
    }

    /// True when a password prompt should follow validation.
    pub fn needs_password(&self) -> bool {
        self.encrypted && self.password.trim().is_empty()
    }

    /// Validated command submitted by the OK button.
    pub fn command(&self) -> Result<UiCommand, Vec<&'static str>> {
        let mut errors = Vec::new();
        let input = self.input.trim();
        if input.is_empty() || input.chars().any(|c| c == '\0' || c.is_control()) {
            errors.push("dialog.add_container.validation_input");
        } else if !is_supported_container(input) {
            errors.push("dialog.add_container.validation_format");
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let password = self.password.trim();
        Ok(UiCommand::AddContainer {
            input: input.to_owned(),
            password: (!password.is_empty()).then(|| password.to_owned()),
        })
    }
}

/// Password prompt following an encrypted container import.
#[derive(Clone, PartialEq, Eq)]
pub struct ContainerPasswordDialog {
    pub open: bool,
    /// Container file path or URL.
    pub input: String,
    pub password: String,
    pub remember: bool,
    /// Number of rejected attempts.
    pub attempts: u32,
}

impl fmt::Debug for ContainerPasswordDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContainerPasswordDialog")
            .field("open", &self.open)
            .field("input", &self.input)
            .field("password", &"[redacted]")
            .field("remember", &self.remember)
            .field("attempts", &self.attempts)
            .finish()
    }
}

impl ContainerPasswordDialog {
    pub fn new(input: impl Into<String>) -> Self {
        Self {
            open: true,
            input: input.into(),
            password: String::new(),
            remember: false,
            attempts: 0,
        }
    }

    /// Masked password for display; never returns plaintext.
    pub fn masked_password(&self) -> String {
        mask_secret(&self.password)
    }

    /// Clears the password and re-prompts after a wrong entry.
    pub fn wrong_password(&mut self) {
        self.password.clear();
        self.open = true;
        self.attempts = self.attempts.saturating_add(1);
    }

    /// Cancels the prompt; the import is aborted.
    pub fn cancel(&mut self) {
        self.open = false;
        self.password.clear();
    }

    /// Validates the password and builds the retry command.
    pub fn command(&self) -> Result<UiCommand, Vec<&'static str>> {
        if self.input.trim().is_empty() {
            return Err(vec!["dialog.add_container.validation_input"]);
        }
        if self.password.trim().is_empty() {
            return Err(vec!["dialog.container_password.validation_password"]);
        }
        Ok(UiCommand::AddContainer {
            input: self.input.trim().to_owned(),
            password: Some(self.password.clone()),
        })
    }
}

/// Destination folder chooser state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderChooserDialog {
    pub open: bool,
    pub path: String,
    /// Recent folders, newest first.
    pub history: Vec<String>,
    /// User is creating a new folder inside `path`.
    pub creating_folder: bool,
    pub new_folder_name: String,
    /// Subdirectories of `listed_path` reported by the host.
    pub directories: Vec<String>,
    pub listed_path: Option<String>,
    pub listing: bool,
    pub listing_error: Option<&'static str>,
}

impl FolderChooserDialog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self, path: impl Into<String>) {
        self.open = true;
        self.path = path.into();
        self.creating_folder = false;
        self.new_folder_name.clear();
        self.reset_listing();
    }

    pub fn close(&mut self) {
        self.open = false;
        self.creating_folder = false;
        self.new_folder_name.clear();
        self.reset_listing();
    }

    fn reset_listing(&mut self) {
        self.directories.clear();
        self.listed_path = None;
        self.listing = false;
        self.listing_error = None;
    }

    /// Records the current path in history.
    pub fn remember_current(&mut self) -> bool {
        record_history(&mut self.history, &self.path, DIALOG_HISTORY_MAX)
    }

    /// Suggestions for the path field.
    pub fn suggestions(&self, query: &str) -> Vec<&str> {
        history_suggestions(&self.history, query)
    }

    /// Resulting folder path when creating a folder (or the plain path).
    pub fn resolved_path(&self) -> String {
        let base = self.path.trim();
        let name = self.new_folder_name.trim();
        if self.creating_folder && !name.is_empty() {
            Path::new(base).join(name).to_string_lossy().into_owned()
        } else {
            base.to_owned()
        }
    }

    /// Marks a host listing request as in flight.
    pub fn begin_listing(&mut self) {
        self.listing = true;
        self.listing_error = None;
    }

    /// Applies a completed directory listing for `path`.
    pub fn apply_listing(&mut self, path: String, directories: Vec<String>) {
        self.path = path.clone();
        self.listed_path = Some(path);
        self.directories = directories;
        self.listing = false;
        self.listing_error = None;
    }

    /// Marks the in-flight listing as failed.
    pub fn fail_listing(&mut self, error: &'static str) {
        self.listing = false;
        self.listing_error = Some(error);
    }

    /// Directories only when they belong to the current path.
    pub fn listed_directories(&self) -> &[String] {
        if self.listed_path.as_deref() == Some(self.path.trim()) {
            &self.directories
        } else {
            &[]
        }
    }

    /// Path of a subdirectory entry of the current path.
    pub fn child_path(&self, name: &str) -> String {
        Path::new(self.path.trim())
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    /// Parent of the current path; `None` at the filesystem root.
    pub fn parent_path(&self) -> Option<String> {
        let parent = Path::new(self.path.trim())
            .parent()?
            .to_string_lossy()
            .into_owned();
        if parent.is_empty() {
            None
        } else {
            Some(parent)
        }
    }

    /// Syntactic validation without filesystem checks.
    pub fn validate(&self) -> Result<String, Vec<&'static str>> {
        let mut errors = Vec::new();
        let path = self.path.trim();
        if path.is_empty() || path.chars().any(|c| c == '\0' || c.is_control()) {
            errors.push("dialog.folder_chooser.validation_path");
        }
        if self.creating_folder {
            let name = self.new_folder_name.trim();
            if name.is_empty()
                || name == "."
                || name == ".."
                || name
                    .chars()
                    .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
            {
                errors.push("dialog.folder_chooser.validation_folder_name");
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(self.resolved_path())
    }
}

/// New package name prompt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewPackageDialog {
    pub open: bool,
    pub name: String,
}

impl NewPackageDialog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self, name: impl Into<String>) {
        self.open = true;
        self.name = name.into();
    }

    /// Trims and validates the name.
    pub fn validate(&self) -> Result<String, Vec<&'static str>> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(vec!["dialog.new_package.validation_name"]);
        }
        Ok(name.to_owned())
    }

    /// True when the name matches an existing package (case-insensitive).
    pub fn is_duplicate(&self, existing: &[String]) -> bool {
        let name = self.name.trim();
        !name.is_empty()
            && existing
                .iter()
                .any(|item| item.trim().eq_ignore_ascii_case(name))
    }

    /// Non-blocking warning key for duplicate names.
    pub fn warning(&self, existing: &[String]) -> Option<&'static str> {
        (self.validate().is_ok() && self.is_duplicate(existing))
            .then_some("dialog.new_package.warning_duplicate")
    }
}

/// Merge target mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMode {
    Existing,
    /// Move links into a newly named package.
    New,
}

impl MergeMode {
    /// Both modes in dialog order.
    pub const ALL: [Self; 2] = [Self::Existing, Self::New];

    /// `rd-i18n` key for the mode label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Existing => "dialog.merge_package.mode.existing",
            Self::New => "dialog.merge_package.mode.new",
        }
    }
}

/// Resolved merge destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeTarget {
    Existing(String),
    New(String),
}

/// Merge-to-package dialog state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergePackageDialog {
    pub open: bool,
    /// Existing package names as merge targets.
    pub targets: Vec<String>,
    /// Selected target index when merging into an existing package.
    pub target_index: Option<usize>,
    pub mode: MergeMode,
    pub new_name: String,
}

impl MergePackageDialog {
    pub fn new(targets: Vec<String>) -> Self {
        let target_index = (!targets.is_empty()).then_some(0);
        Self {
            open: true,
            targets,
            target_index,
            mode: MergeMode::Existing,
            new_name: String::new(),
        }
    }

    pub fn validate(&self) -> Result<MergeTarget, Vec<&'static str>> {
        let mut errors = Vec::new();
        let target = match self.mode {
            MergeMode::Existing => {
                let target = self
                    .target_index
                    .and_then(|index| self.targets.get(index))
                    .map(|name| name.trim())
                    .filter(|name| !name.is_empty());
                if target.is_none() {
                    errors.push("dialog.merge_package.validation_target");
                }
                target.map(|name| MergeTarget::Existing(name.to_owned()))
            }
            MergeMode::New => {
                let name = self.new_name.trim();
                if name.is_empty() || name.chars().any(|c| c == '\0' || c.is_control()) {
                    errors.push("dialog.merge_package.validation_name");
                    None
                } else {
                    Some(MergeTarget::New(name.to_owned()))
                }
            }
        };
        match (errors.is_empty(), target) {
            (true, Some(target)) => Ok(target),
            _ => Err(errors),
        }
    }
}

/// Which kind of password/credential prompt to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskPasswordKind {
    /// Download password requested by a plugin.
    Download,
    /// Crawler/decrypter password.
    Crawler,
    /// Username plus password (login/connect).
    UserPassword,
    /// Crypted link with key.
    CryptedLink,
    /// Download link URL input.
    DownloadLink,
    /// Extraction password for an encrypted archive.
    Extraction,
}

impl AskPasswordKind {
    /// All prompt kinds in dialog order.
    pub const ALL: [Self; 6] = [
        Self::Download,
        Self::Crawler,
        Self::UserPassword,
        Self::CryptedLink,
        Self::DownloadLink,
        Self::Extraction,
    ];

    /// `rd-i18n` key for the prompt title.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Download => "dialog.ask_password.kind.download",
            Self::Crawler => "dialog.ask_password.kind.crawler",
            Self::UserPassword => "dialog.ask_password.kind.user_password",
            Self::CryptedLink => "dialog.ask_password.kind.crypted_link",
            Self::DownloadLink => "dialog.ask_password.kind.download_link",
            Self::Extraction => "dialog.ask_password.kind.extraction",
        }
    }

    /// True when the dialog shows a username field.
    pub fn needs_username(self) -> bool {
        self == Self::UserPassword
    }

    /// True when the dialog shows a password/key field.
    pub fn needs_password(self) -> bool {
        self != Self::DownloadLink
    }

    /// True when the dialog shows a link field.
    pub fn needs_link(self) -> bool {
        matches!(self, Self::CryptedLink | Self::DownloadLink)
    }

    /// Which remember checkboxes apply.
    pub fn remember_scope(self) -> RememberScope {
        match self {
            Self::Download => RememberScope::PackageHosterGlobal,
            Self::Extraction => RememberScope::ArchiveGlobal,
            Self::UserPassword | Self::Crawler | Self::CryptedLink | Self::DownloadLink => {
                RememberScope::Global
            }
        }
    }

    /// What cancelling the prompt does.
    pub fn cancel_behavior(self) -> PasswordCancel {
        match self {
            Self::Download => PasswordCancel::SkipLink,
            Self::Extraction => PasswordCancel::AbortExtraction,
            _ => PasswordCancel::AbortJob,
        }
    }
}

/// Scope of remember checkboxes in password prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RememberScope {
    PackageHosterGlobal,
    Global,
    ArchiveGlobal,
}

/// Effect of cancelling a password prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordCancel {
    SkipLink,
    /// Abort the crawl or job.
    AbortJob,
    AbortExtraction,
}

/// Remember checkboxes selected in a password prompt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberFlags {
    pub package: bool,
    pub hoster: bool,
    pub global: bool,
}

/// Timeout for the extraction password prompt (600 s).
pub const EXTRACTION_PASSWORD_TIMEOUT_MS: i64 = 600_000;

/// Credential/URL prompt state for the password dialog variants.
#[derive(Clone, PartialEq, Eq)]
pub struct AskPasswordDialog {
    pub open: bool,
    pub kind: AskPasswordKind,
    /// Hoster or service label.
    pub hoster: String,
    pub package: Option<String>,
    /// Username when [`AskPasswordKind::UserPassword`].
    pub username: String,
    /// Password or key; never displayed in clear.
    pub password: String,
    /// Link input for crypted/download link prompts.
    pub link: String,
    pub remember: RememberFlags,
    /// Timeout deadline in epoch milliseconds (extraction prompt only).
    pub deadline_ms: Option<i64>,
}

impl fmt::Debug for AskPasswordDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AskPasswordDialog")
            .field("open", &self.open)
            .field("kind", &self.kind)
            .field("hoster", &self.hoster)
            .field("package", &self.package)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("link", &self.link)
            .field("remember", &self.remember)
            .field("deadline_ms", &self.deadline_ms)
            .finish()
    }
}

impl AskPasswordDialog {
    /// Dialog id used by `gui.dialog_state`.
    pub const DIALOG_ID: &'static str = "ask_password";

    /// Opens a prompt of `kind`; extraction prompts arm the 600 s timeout.
    pub fn new(kind: AskPasswordKind, now_ms: i64) -> Self {
        Self {
            open: true,
            kind,
            hoster: String::new(),
            package: None,
            username: String::new(),
            password: String::new(),
            link: String::new(),
            remember: RememberFlags::default(),
            deadline_ms: (kind == AskPasswordKind::Extraction)
                .then(|| now_ms.saturating_add(EXTRACTION_PASSWORD_TIMEOUT_MS)),
        }
    }

    pub fn masked_password(&self) -> String {
        mask_secret(&self.password)
    }

    pub fn expired(&self, now_ms: i64) -> bool {
        self.deadline_ms.is_some_and(|deadline| now_ms >= deadline)
    }

    /// Remaining timeout in milliseconds, when a timeout applies.
    pub fn remaining_ms(&self, now_ms: i64) -> Option<i64> {
        self.deadline_ms.map(|deadline| (deadline - now_ms).max(0))
    }

    pub fn cancel_behavior(&self) -> PasswordCancel {
        self.kind.cancel_behavior()
    }

    pub fn validate(&self, now_ms: i64) -> Result<PasswordAnswer, Vec<&'static str>> {
        let mut errors = Vec::new();
        if self.expired(now_ms) {
            errors.push("dialog.ask_password.validation_timeout");
        }
        if self.kind.needs_username() && self.username.trim().is_empty() {
            errors.push("dialog.ask_password.validation_username");
        }
        if self.kind.needs_link() && !is_valid_web_url(&self.link) {
            errors.push("dialog.ask_password.validation_link");
        }
        if self.kind.needs_password() && self.password.trim().is_empty() {
            errors.push("dialog.ask_password.validation_password");
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(PasswordAnswer {
            kind: self.kind,
            hoster: self.hoster.trim().to_owned(),
            package: self.package.clone(),
            username: self
                .kind
                .needs_username()
                .then(|| self.username.trim().to_owned()),
            password: if self.kind.needs_password() {
                self.password.clone()
            } else {
                String::new()
            },
            link: self.kind.needs_link().then(|| self.link.trim().to_owned()),
            remember: self.remember,
        })
    }
}

/// Validated result of a password prompt; `Debug` never prints the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordAnswer {
    pub kind: AskPasswordKind,
    pub hoster: String,
    pub package: Option<String>,
    pub username: Option<String>,
    pub password: String,
    pub link: Option<String>,
    pub remember: RememberFlags,
}

impl fmt::Debug for PasswordAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordAnswer")
            .field("kind", &self.kind)
            .field("hoster", &self.hoster)
            .field("package", &self.package)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("link", &self.link)
            .field("remember", &self.remember)
            .finish()
    }
}

fn is_valid_web_url(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ftp"
    ) {
        return false;
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.starts_with('.')
}

/// Ask-to-use-premium decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PremiumChoice {
    UsePremium,
    ContinueFree,
}

impl PremiumChoice {
    /// Both choices in dialog order.
    pub const ALL: [Self; 2] = [Self::UsePremium, Self::ContinueFree];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UsePremium => "use_premium",
            Self::ContinueFree => "continue_free",
        }
    }

    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::UsePremium => "dialog.ask_premium.use_premium",
            Self::ContinueFree => "dialog.ask_premium.continue_free",
        }
    }
}

/// Ask-to-use-premium dialog state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskPremiumDialog {
    pub open: bool,
    /// Hoster text shown in the prompt.
    pub hoster: String,
    pub choice: Option<PremiumChoice>,
    /// Persist the decision for this hoster.
    pub dont_ask_again: bool,
}

impl AskPremiumDialog {
    pub fn new(hoster: impl Into<String>) -> Self {
        Self {
            open: true,
            hoster: hoster.into(),
            choice: None,
            dont_ask_again: false,
        }
    }

    fn persistence_key(hoster: &str) -> String {
        format!("premium:{}", hoster.trim().to_ascii_lowercase())
    }

    /// True unless a decision was persisted for `hoster`.
    pub fn should_ask(state: &AppState, hoster: &str) -> bool {
        persisted_dialog_value(state, DONT_SHOW_AGAIN_KEY, &Self::persistence_key(hoster)).is_none()
    }

    /// Validates the choice; builds a persistence command when requested.
    pub fn command(&self, state: &AppState) -> Result<Option<UiCommand>, Vec<&'static str>> {
        let mut errors = Vec::new();
        if self.hoster.trim().is_empty() {
            errors.push("dialog.ask_premium.validation_hoster");
        }
        let Some(choice) = self.choice else {
            errors.push("dialog.ask_premium.validation_choice");
            return Err(errors);
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(self.dont_ask_again.then(|| {
            persist_dialog_value(
                state,
                DONT_SHOW_AGAIN_KEY,
                &Self::persistence_key(&self.hoster),
                Value::String(choice.as_str().to_owned()),
            )
        }))
    }
}

/// CNL2 site confirmation choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cnl2Choice {
    /// Allow this request only.
    AllowOnce,
    /// Allow and add to the whitelist.
    AlwaysAllow,
    Deny,
}

impl Cnl2Choice {
    /// All choices in dialog order.
    pub const ALL: [Self; 3] = [Self::AllowOnce, Self::AlwaysAllow, Self::Deny];

    /// `rd-i18n` key for the button label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::AllowOnce => "dialog.cnl2_confirm.allow_once",
            Self::AlwaysAllow => "dialog.cnl2_confirm.always_allow",
            Self::Deny => "dialog.cnl2_confirm.deny",
        }
    }
}

/// CNL2 external request confirmation prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cnl2ConfirmDialog {
    pub open: bool,
    pub source_domain: String,
    /// Number of links in the request summary.
    pub link_count: usize,
    pub choice: Option<Cnl2Choice>,
}

impl Cnl2ConfirmDialog {
    pub fn new(source_domain: impl Into<String>, link_count: usize) -> Self {
        Self {
            open: true,
            source_domain: source_domain.into(),
            link_count,
            choice: None,
        }
    }

    /// Validates the domain and choice; `AlwaysAllow` writes the whitelist.
    pub fn command(&self, state: &AppState) -> Result<Option<UiCommand>, Vec<&'static str>> {
        let domain = self.source_domain.trim().to_ascii_lowercase();
        let mut errors = Vec::new();
        if domain.is_empty()
            || domain
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '\\' || c == ':')
        {
            errors.push("dialog.cnl2_confirm.validation_domain");
        }
        let Some(choice) = self.choice else {
            errors.push("dialog.cnl2_confirm.validation_choice");
            return Err(errors);
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        if choice != Cnl2Choice::AlwaysAllow {
            return Ok(None);
        }
        let mut whitelist: Vec<Value> = state
            .config_value("api", "CNL2Whitelist")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !whitelist
            .iter()
            .filter_map(Value::as_str)
            .any(|item| item.eq_ignore_ascii_case(&domain))
        {
            whitelist.push(Value::String(domain));
        }
        Ok(Some(UiCommand::SetConfig {
            namespace: "api".to_owned(),
            key: "CNL2Whitelist".to_owned(),
            value: Value::Array(whitelist),
        }))
    }
}

/// CNL2 request password prompt.
#[derive(Clone, PartialEq, Eq)]
pub struct Cnl2PasswordDialog {
    pub open: bool,
    pub source_domain: String,
    pub password: String,
}

impl fmt::Debug for Cnl2PasswordDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cnl2PasswordDialog")
            .field("open", &self.open)
            .field("source_domain", &self.source_domain)
            .field("password", &"[redacted]")
            .finish()
    }
}

impl Cnl2PasswordDialog {
    pub fn new(source_domain: impl Into<String>) -> Self {
        Self {
            open: true,
            source_domain: source_domain.into(),
            password: String::new(),
        }
    }

    pub fn masked_password(&self) -> String {
        mask_secret(&self.password)
    }

    /// Validates and returns the password for request verification.
    pub fn validate(&self) -> Result<String, Vec<&'static str>> {
        if self.password.trim().is_empty() {
            return Err(vec!["dialog.cnl2_password.validation_password"]);
        }
        Ok(self.password.clone())
    }
}

/// Account add/edit dialog state.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountEditDialog {
    pub open: bool,
    /// Hoster plugin id.
    pub hoster: String,
    pub username: String,
    /// Password or cookie payload; never displayed in clear.
    pub password: String,
    pub enabled: bool,
    /// Editing an existing account.
    pub editing: bool,
}

impl fmt::Debug for AccountEditDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountEditDialog")
            .field("open", &self.open)
            .field("hoster", &self.hoster)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("enabled", &self.enabled)
            .field("editing", &self.editing)
            .finish()
    }
}

impl Default for AccountEditDialog {
    fn default() -> Self {
        Self {
            open: false,
            hoster: String::new(),
            username: String::new(),
            password: String::new(),
            enabled: true,
            editing: false,
        }
    }
}

impl AccountEditDialog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the dialog in edit mode for an existing account.
    pub fn edit(hoster: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            open: true,
            hoster: hoster.into(),
            username: username.into(),
            password: String::new(),
            enabled: true,
            editing: true,
        }
    }

    pub fn masked_password(&self) -> String {
        mask_secret(&self.password)
    }

    /// Validates hoster support and credentials.
    pub fn validate(
        &self,
        supported_hosters: &[String],
    ) -> Result<AccountDraft, Vec<&'static str>> {
        let mut errors = Vec::new();
        let hoster = self.hoster.trim();
        if hoster.is_empty() {
            errors.push("dialog.account_edit.validation_hoster");
        } else if !supported_hosters.is_empty()
            && !supported_hosters
                .iter()
                .any(|item| item.eq_ignore_ascii_case(hoster))
        {
            errors.push("dialog.account_edit.validation_unsupported");
        }
        let username = self.username.trim();
        if username.is_empty() {
            errors.push("dialog.account_edit.validation_username");
        }
        if self.password.trim().is_empty() {
            errors.push("dialog.account_edit.validation_password");
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(AccountDraft {
            hoster: hoster.to_owned(),
            username: username.to_owned(),
            password: self.password.clone(),
            enabled: self.enabled,
        })
    }
}

/// Validated account payload; secret write goes through `rd-security`.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountDraft {
    pub hoster: String,
    pub username: String,
    /// Password or cookie payload.
    pub password: String,
    pub enabled: bool,
}

impl fmt::Debug for AccountDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountDraft")
            .field("hoster", &self.hoster)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// Hoster rule editor dialog state.
#[derive(Clone, Debug)]
pub struct HosterRuleDialog {
    pub open: bool,
    pub rule: HosterRule,
}

impl HosterRuleDialog {
    pub fn new(rule: HosterRule) -> Self {
        Self { open: true, rule }
    }

    /// Validates the rule, prunes dead account references and disables the
    /// free group when hoster accounts exist.
    pub fn validate(&self, known_accounts: &[AccountId]) -> Result<HosterRule, Vec<&'static str>> {
        let mut errors = Vec::new();
        if self.rule.hoster.trim().is_empty() {
            errors.push("dialog.hoster_rule.validation_hoster");
        }
        let mut groups = Vec::with_capacity(self.rule.groups.len());
        for group in &self.rule.groups {
            if group.name.trim().is_empty() {
                errors.push("dialog.hoster_rule.validation_group");
            }
            if group.mode == HosterRuleMode::Balanced {
                errors.push("dialog.hoster_rule.validation_balanced");
            }
            let mut refs: Vec<AccountReference> = group
                .refs
                .iter()
                .filter(|reference| match reference.account_id {
                    Some(id) => known_accounts.contains(&id),
                    None => reference.is_free,
                })
                .cloned()
                .collect();
            let has_accounts = refs.iter().any(|reference| reference.account_id.is_some());
            if has_accounts {
                for reference in &mut refs {
                    if reference.is_free || reference.account_id.is_none() {
                        reference.enabled = false;
                    }
                }
            }
            groups.push(AccountGroup {
                name: group.name.trim().to_owned(),
                mode: group.mode,
                refs,
            });
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut rule = self.rule.clone();
        rule.hoster = self.rule.hoster.trim().to_owned();
        rule.groups = groups;
        Ok(rule)
    }
}

/// Condition field of a Packagizer/link filter rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleConditionField {
    FileName,
    PackageName,
    Comment,
    HosterUrl,
    SourceUrl,
    FileSize,
    FileType,
    Origin,
    OnlineStatus,
    PluginStatus,
}

impl RuleConditionField {
    /// All condition fields in dialog order.
    pub const ALL: [Self; 10] = [
        Self::FileName,
        Self::PackageName,
        Self::Comment,
        Self::HosterUrl,
        Self::SourceUrl,
        Self::FileSize,
        Self::FileType,
        Self::Origin,
        Self::OnlineStatus,
        Self::PluginStatus,
    ];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FileName => "filename",
            Self::PackageName => "package_name",
            Self::Comment => "comment",
            Self::HosterUrl => "hoster_url",
            Self::SourceUrl => "source_url",
            Self::FileSize => "file_size",
            Self::FileType => "file_type",
            Self::Origin => "origin",
            Self::OnlineStatus => "online_status",
            Self::PluginStatus => "plugin_status",
        }
    }

    /// `rd-i18n` key for the field label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::FileName => "rule.condition_field.filename",
            Self::PackageName => "rule.condition_field.package_name",
            Self::Comment => "rule.condition_field.comment",
            Self::HosterUrl => "rule.condition_field.hoster_url",
            Self::SourceUrl => "rule.condition_field.source_url",
            Self::FileSize => "rule.condition_field.file_size",
            Self::FileType => "rule.condition_field.file_type",
            Self::Origin => "rule.condition_field.origin",
            Self::OnlineStatus => "rule.condition_field.online_status",
            Self::PluginStatus => "rule.condition_field.plugin_status",
        }
    }

    /// Parses a storage string.
    pub fn from_key(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|field| field.as_str() == raw)
    }
}

/// Match type applied to a rule condition pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchType {
    Contains,
    Equals,
    NotContains,
    Regex,
    /// Wildcard pattern (`*`, `?`).
    Wildcard,
}

impl RuleMatchType {
    /// All match types in dialog order.
    pub const ALL: [Self; 5] = [
        Self::Contains,
        Self::Equals,
        Self::NotContains,
        Self::Regex,
        Self::Wildcard,
    ];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Equals => "equals",
            Self::NotContains => "not_contains",
            Self::Regex => "regex",
            Self::Wildcard => "wildcard",
        }
    }

    /// `rd-i18n` key for the match type label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Contains => "rule.match_type.contains",
            Self::Equals => "rule.match_type.equals",
            Self::NotContains => "rule.match_type.not_contains",
            Self::Regex => "rule.match_type.regex",
            Self::Wildcard => "rule.match_type.wildcard",
        }
    }

    /// Parses a storage string.
    pub fn from_key(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|match_type| match_type.as_str() == raw)
    }
}

/// Translates a wildcard pattern into an anchored regular expression.
pub fn wildcard_to_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 2);
    out.push('^');
    for ch in pattern.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => {
                let mut buf = [0u8; 4];
                out.push_str(&regex::escape(other.encode_utf8(&mut buf)));
            }
        }
    }
    out.push('$');
    out
}

/// One rule condition row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleCondition {
    pub field: RuleConditionField,
    pub match_type: RuleMatchType,
    /// Pattern or value.
    pub pattern: String,
}

impl RuleCondition {
    /// Validates the pattern and compiles regex/wildcard patterns.
    pub fn validate(&self) -> Result<(), &'static str> {
        let pattern = self.pattern.trim();
        if pattern.is_empty() {
            return Err("dialog.rule.validation_pattern");
        }
        match self.match_type {
            RuleMatchType::Regex => Regex::new(pattern)
                .map(|_| ())
                .map_err(|_| "dialog.rule.validation_regex"),
            RuleMatchType::Wildcard => Regex::new(&wildcard_to_regex(pattern))
                .map(|_| ())
                .map_err(|_| "dialog.rule.validation_regex"),
            _ => Ok(()),
        }
    }

    /// Serializes the condition into the stored rule value.
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "field": self.field.as_str(),
            "match_type": self.match_type.as_str(),
            "pattern": self.pattern.trim(),
        })
    }

    /// Restores a condition from a stored rule value.
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        let field = RuleConditionField::from_key(object.get("field")?.as_str()?)?;
        let match_type = RuleMatchType::from_key(object.get("match_type")?.as_str()?)?;
        let pattern = object.get("pattern")?.as_str()?.to_owned();
        Some(Self {
            field,
            match_type,
            pattern,
        })
    }
}

/// Action applied by a Packagizer rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActionKind {
    DownloadDestination,
    FileName,
    PackageName,
    PackageKey,
    Comment,
    Priority,
    Chunks,
    Enabled,
    AutoExtract,
    MoveToDownloadlist,
}

impl RuleActionKind {
    /// All actions in dialog order.
    pub const ALL: [Self; 10] = [
        Self::DownloadDestination,
        Self::FileName,
        Self::PackageName,
        Self::PackageKey,
        Self::Comment,
        Self::Priority,
        Self::Chunks,
        Self::Enabled,
        Self::AutoExtract,
        Self::MoveToDownloadlist,
    ];

    /// Stable storage string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DownloadDestination => "download_destination",
            Self::FileName => "file_name",
            Self::PackageName => "package_name",
            Self::PackageKey => "package_key",
            Self::Comment => "comment",
            Self::Priority => "priority",
            Self::Chunks => "chunks",
            Self::Enabled => "enabled",
            Self::AutoExtract => "auto_extract",
            Self::MoveToDownloadlist => "move_to_downloadlist",
        }
    }

    /// `rd-i18n` key for the action label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::DownloadDestination => "rule.action.download_destination",
            Self::FileName => "rule.action.file_name",
            Self::PackageName => "rule.action.package_name",
            Self::PackageKey => "rule.action.package_key",
            Self::Comment => "rule.action.comment",
            Self::Priority => "rule.action.priority",
            Self::Chunks => "rule.action.chunks",
            Self::Enabled => "rule.action.enabled",
            Self::AutoExtract => "rule.action.auto_extract",
            Self::MoveToDownloadlist => "rule.action.move_to_downloadlist",
        }
    }

    /// Parses a storage string.
    pub fn from_key(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }
}

/// Parses a `Priority` storage name.
pub fn parse_priority(raw: &str) -> Option<Priority> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "LOWEST" => Some(Priority::Lowest),
        "LOW" => Some(Priority::Low),
        "LOWER" => Some(Priority::Lower),
        "NORMAL" => Some(Priority::Normal),
        "HIGHER" => Some(Priority::Higher),
        "HIGH" => Some(Priority::High),
        "HIGHEST" => Some(Priority::Highest),
        _ => None,
    }
}

/// One Packagizer action row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleAction {
    pub kind: RuleActionKind,
    /// Value encoded as text in the editor.
    pub value: String,
}

impl RuleAction {
    /// Validates the value for the action kind.
    pub fn validate(&self) -> Result<(), &'static str> {
        let value = self.value.trim();
        match self.kind {
            RuleActionKind::Priority => parse_priority(value)
                .map(|_| ())
                .ok_or("dialog.rule.validation_action"),
            RuleActionKind::Chunks => value
                .parse::<u32>()
                .ok()
                .filter(|chunks| (1..=100).contains(chunks))
                .map(|_| ())
                .ok_or("dialog.rule.validation_action"),
            RuleActionKind::Enabled | RuleActionKind::AutoExtract => value
                .parse::<bool>()
                .ok()
                .map(|_| ())
                .ok_or("dialog.rule.validation_action"),
            _ => {
                if value.is_empty() || value.chars().any(|c| c == '\0') {
                    Err("dialog.rule.validation_action")
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Typed value written into `PackagizerRule.actions`.
    pub fn to_value(&self) -> Value {
        let value = self.value.trim();
        match self.kind {
            RuleActionKind::Priority => Value::String(value.to_ascii_uppercase()),
            RuleActionKind::Chunks => value
                .parse::<u32>()
                .map(|chunks| Value::from(u64::from(chunks)))
                .unwrap_or(Value::Null),
            RuleActionKind::Enabled | RuleActionKind::AutoExtract => {
                Value::Bool(value.eq_ignore_ascii_case("true"))
            }
            _ => Value::String(value.to_owned()),
        }
    }
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn stored_rules<T: serde::de::DeserializeOwned>(
    state: &AppState,
    namespace: &str,
    key: &str,
) -> Vec<T> {
    state
        .config_value(namespace, key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn next_rule_id(prefix: &str, existing: &[String]) -> RuleId {
    let mut number = existing.len() + 1;
    loop {
        let id = format!("{prefix}-{number}");
        if !existing.iter().any(|item| item == &id) {
            return RuleId(id);
        }
        number += 1;
    }
}

/// Packagizer rule editor state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagizerRuleEditor {
    pub open: bool,
    /// Existing rule id when editing.
    pub id: Option<RuleId>,
    pub name: String,
    pub enabled: bool,
    /// Evaluation order.
    pub order: i32,
    pub conditions: Vec<RuleCondition>,
    pub actions: Vec<RuleAction>,
    /// Stop processing further rules after this one.
    pub stop_after_this_rule: bool,
}

impl Default for PackagizerRuleEditor {
    fn default() -> Self {
        Self {
            open: false,
            id: None,
            name: String::new(),
            enabled: true,
            order: 0,
            conditions: Vec::new(),
            actions: Vec::new(),
            stop_after_this_rule: false,
        }
    }
}

impl PackagizerRuleEditor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_rule(rule: &PackagizerRule) -> Self {
        let conditions = rule
            .conditions
            .iter()
            .filter_map(RuleCondition::from_value)
            .collect();
        let actions = rule
            .actions
            .iter()
            .filter_map(|(key, value)| {
                RuleActionKind::from_key(key).map(|kind| RuleAction {
                    kind,
                    value: value_to_string(value),
                })
            })
            .collect();
        Self {
            open: true,
            id: Some(rule.id.clone()),
            name: rule.name.clone(),
            enabled: rule.enabled,
            order: rule.order,
            conditions,
            actions,
            stop_after_this_rule: rule.stop_after_this_rule,
        }
    }

    /// Validates the rule, including regex compilation.
    pub fn validate(&self) -> Result<PackagizerRule, Vec<&'static str>> {
        let mut errors = Vec::new();
        let name = self.name.trim();
        if name.is_empty() {
            errors.push("dialog.rule.validation_name");
        }
        for condition in &self.conditions {
            if let Err(error) = condition.validate() {
                errors.push(error);
            }
        }
        for action in &self.actions {
            if let Err(error) = action.validate() {
                errors.push(error);
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let actions = self
            .actions
            .iter()
            .map(|action| (action.kind.as_str().to_owned(), action.to_value()))
            .collect::<BTreeMap<_, _>>();
        Ok(PackagizerRule {
            id: self.id.clone().unwrap_or_default(),
            name: name.to_owned(),
            enabled: self.enabled,
            order: self.order,
            conditions: self
                .conditions
                .iter()
                .map(RuleCondition::to_value)
                .collect(),
            actions,
            stop_after_this_rule: self.stop_after_this_rule,
        })
    }

    /// Validates and builds the `packagizer.RuleList` write command.
    pub fn persist_command(&self, state: &AppState) -> Result<UiCommand, Vec<&'static str>> {
        let mut rule = self.validate()?;
        let mut rules: Vec<PackagizerRule> = stored_rules(state, "packagizer", "RuleList");
        let id = match &self.id {
            Some(id) if !id.0.trim().is_empty() => id.clone(),
            _ => next_rule_id(
                "custom",
                &rules
                    .iter()
                    .map(|item| item.id.0.clone())
                    .collect::<Vec<_>>(),
            ),
        };
        rule.id = id;
        if let Some(existing) = rules.iter_mut().find(|item| item.id == rule.id) {
            *existing = rule;
        } else {
            rules.push(rule);
        }
        let value =
            serde_json::to_value(&rules).map_err(|_| vec!["settings.validation.invalid_value"])?;
        Ok(UiCommand::SetConfig {
            namespace: "packagizer".to_owned(),
            key: "RuleList".to_owned(),
            value,
        })
    }
}

/// Link filter rule editor state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFilterRuleEditor {
    pub open: bool,
    /// Existing rule id when editing.
    pub id: Option<RuleId>,
    pub name: String,
    pub enabled: bool,
    /// Accept (true) or deny (false) matching links.
    pub accept: bool,
    /// Evaluation order.
    pub order: i32,
    pub conditions: Vec<RuleCondition>,
}

impl Default for LinkFilterRuleEditor {
    fn default() -> Self {
        Self {
            open: false,
            id: None,
            name: String::new(),
            enabled: true,
            accept: true,
            order: 0,
            conditions: Vec::new(),
        }
    }
}

impl LinkFilterRuleEditor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn deny() -> Self {
        Self {
            accept: false,
            ..Self::default()
        }
    }

    pub fn from_rule(rule: &LinkFilterRule) -> Self {
        Self {
            open: true,
            id: Some(rule.id.clone()),
            name: rule.name.clone(),
            enabled: rule.enabled,
            accept: rule.accept,
            order: rule.order,
            conditions: rule
                .conditions
                .iter()
                .filter_map(RuleCondition::from_value)
                .collect(),
        }
    }

    /// Validates the rule, including regex compilation.
    pub fn validate(&self) -> Result<LinkFilterRule, Vec<&'static str>> {
        let mut errors = Vec::new();
        let name = self.name.trim();
        if name.is_empty() {
            errors.push("dialog.rule.validation_name");
        }
        for condition in &self.conditions {
            if let Err(error) = condition.validate() {
                errors.push(error);
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(LinkFilterRule {
            id: self.id.clone().unwrap_or_default(),
            name: name.to_owned(),
            enabled: self.enabled,
            accept: self.accept,
            conditions: self
                .conditions
                .iter()
                .map(RuleCondition::to_value)
                .collect(),
            order: self.order,
        })
    }

    /// Validates and builds the `linkfilter.FilterList` write command.
    pub fn persist_command(&self, state: &AppState) -> Result<UiCommand, Vec<&'static str>> {
        let mut rule = self.validate()?;
        let mut rules: Vec<LinkFilterRule> = stored_rules(state, "linkfilter", "FilterList");
        let id = match &self.id {
            Some(id) if !id.0.trim().is_empty() => id.clone(),
            _ => next_rule_id(
                "filter",
                &rules
                    .iter()
                    .map(|item| item.id.0.clone())
                    .collect::<Vec<_>>(),
            ),
        };
        rule.id = id;
        if let Some(existing) = rules.iter_mut().find(|item| item.id == rule.id) {
            *existing = rule;
        } else {
            rules.push(rule);
        }
        let value =
            serde_json::to_value(&rules).map_err(|_| vec!["settings.validation.invalid_value"])?;
        Ok(UiCommand::SetConfig {
            namespace: "linkfilter".to_owned(),
            key: "FilterList".to_owned(),
            value,
        })
    }
}

/// True when any stored condition cannot be decoded or fails regex compile.
pub fn conditions_broken(conditions: &[Value]) -> bool {
    for value in conditions {
        let Some(condition) = RuleCondition::from_value(value) else {
            return true;
        };
        if condition.validate().is_err() {
            return true;
        }
    }
    false
}

/// Captcha wizard steps (4-step state machine).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CaptchaWizardStep {
    /// Pre-check settings and fix checkboxes.
    PreCheck,
    /// Domains from history.
    Domains,
    /// Expected captcha types.
    CaptchaTypes,
    /// Solver comparison and selection.
    Solvers,
}

impl CaptchaWizardStep {
    /// All steps in order.
    pub const ALL: [Self; 4] = [
        Self::PreCheck,
        Self::Domains,
        Self::CaptchaTypes,
        Self::Solvers,
    ];

    /// Zero-based step index.
    pub fn index(self) -> usize {
        match self {
            Self::PreCheck => 0,
            Self::Domains => 1,
            Self::CaptchaTypes => 2,
            Self::Solvers => 3,
        }
    }

    /// `rd-i18n` key for the step title.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::PreCheck => "dialog.captcha_wizard.step.pre_check",
            Self::Domains => "dialog.captcha_wizard.step.domains",
            Self::CaptchaTypes => "dialog.captcha_wizard.step.captcha_types",
            Self::Solvers => "dialog.captcha_wizard.step.solvers",
        }
    }

    /// Next step, or `None` on the last step.
    pub fn next(self) -> Option<Self> {
        Self::ALL.get(self.index() + 1).copied()
    }

    /// Previous step, or `None` on the first step.
    pub fn previous(self) -> Option<Self> {
        self.index()
            .checked_sub(1)
            .and_then(|index| Self::ALL.get(index).copied())
    }
}

/// Captcha solver identifiers in default applied order.
pub const DEFAULT_SOLVER_ORDER: [&str; 4] = ["jac", "manual_dialog", "browser", "myjd"];
/// Known captcha solvers with their label keys.
pub const CAPTCHA_SOLVERS: [(&str, &str); 4] = [
    ("jac", "dialog.captcha_wizard.solver.jac"),
    (
        "manual_dialog",
        "dialog.captcha_wizard.solver.manual_dialog",
    ),
    ("browser", "dialog.captcha_wizard.solver.browser"),
    ("myjd", "dialog.captcha_wizard.solver.myjd"),
];
/// Captcha kinds offered in the expected-types step.
pub const CAPTCHA_KINDS: [CaptchaKind; 11] = [
    CaptchaKind::Image,
    CaptchaKind::Click,
    CaptchaKind::MultiClick,
    CaptchaKind::Recaptcha,
    CaptchaKind::Hcaptcha,
    CaptchaKind::Turnstile,
    CaptchaKind::Geetest,
    CaptchaKind::Pow,
    CaptchaKind::Altcha,
    CaptchaKind::CutCaptcha,
    CaptchaKind::Oauth,
];
/// Internal plugin hosters excluded from the captcha domain history.
const INTERNAL_PLUGIN_HOSTERS: &[&str] = &["directhttp", "ftp", "http", "https", "generichttp"];
/// Dialog state id for the wizard's persisted solver order.
pub const CAPTCHA_WIZARD_STATE_ID: &str = "captcha_wizard";
/// Dialog state id for the captcha domain history.
pub const CAPTCHA_DOMAIN_HISTORY_KEY: &str = "captcha_domains";

/// `rd-i18n` key for a captcha kind label.
pub fn captcha_kind_label_key(kind: CaptchaKind) -> &'static str {
    match kind {
        CaptchaKind::Image => "captcha.kind.image",
        CaptchaKind::Click => "captcha.kind.click",
        CaptchaKind::MultiClick => "captcha.kind.multi_click",
        CaptchaKind::Recaptcha => "captcha.kind.recaptcha",
        CaptchaKind::Hcaptcha => "captcha.kind.hcaptcha",
        CaptchaKind::Turnstile => "captcha.kind.turnstile",
        CaptchaKind::Geetest => "captcha.kind.geetest",
        CaptchaKind::Pow => "captcha.kind.pow",
        CaptchaKind::Altcha => "captcha.kind.altcha",
        CaptchaKind::CutCaptcha => "captcha.kind.cut_captcha",
        CaptchaKind::Oauth => "captcha.kind.oauth",
    }
}

/// True when `hoster` is an internal JDownloader plugin, not a captcha domain.
pub fn is_internal_plugin(hoster: &str) -> bool {
    INTERNAL_PLUGIN_HOSTERS.contains(&hoster.trim().to_ascii_lowercase().as_str())
}

/// Deduplicates solver ids and forces JAC-lite first (legacy sort order).
pub fn normalize_solver_order(solvers: &[String]) -> Vec<String> {
    let mut out = vec!["jac".to_owned()];
    for solver in solvers {
        let solver = solver.trim().to_ascii_lowercase();
        if solver.is_empty()
            || solver == "jac"
            || out.contains(&solver)
            || !CAPTCHA_SOLVERS.iter().any(|(id, _)| *id == solver)
        {
            continue;
        }
        out.push(solver);
    }
    out
}

/// Domain row in wizard step 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WizardDomain {
    pub domain: String,
    /// Selected for captcha handling.
    pub selected: bool,
}

/// Captcha type row in wizard step 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WizardCaptchaType {
    pub kind: CaptchaKind,
    /// Enabled for solving.
    pub selected: bool,
}

/// Pre-check row in wizard step 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WizardCheck {
    /// Stable check id.
    pub id: &'static str,
    /// `rd-i18n` key for the check label.
    pub label_key: &'static str,
    /// True when the current configuration satisfies the check.
    pub satisfied: bool,
}

/// 4-step captcha setup wizard state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptchaWizard {
    pub open: bool,
    pub step: CaptchaWizardStep,
    /// Proposed silent-mode setting.
    pub silent_mode: bool,
    /// Proposed use-available-accounts setting.
    pub use_available_accounts: bool,
    /// Proposed captcha mode.
    pub captcha_mode: String,
    /// Proposed MyJD auto-connect setting.
    pub myjd_auto_connect: bool,
    /// MyJD is currently connected.
    pub myjd_connected: bool,
    /// Selected solvers; always normalized with JAC first on finish.
    pub solver_order: Vec<String>,
    /// Domains from history/accounts.
    pub domains: Vec<WizardDomain>,
    /// Expected captcha types.
    pub captcha_types: Vec<WizardCaptchaType>,
    /// Finish was applied.
    pub finished: bool,
    /// Comparison table is open after finishing.
    pub compare_table_open: bool,
}

fn config_bool(state: &AppState, namespace: &str, key: &str) -> Option<bool> {
    state.config_value(namespace, key).and_then(Value::as_bool)
}

fn config_str<'a>(state: &'a AppState, namespace: &str, key: &str) -> Option<&'a str> {
    state.config_value(namespace, key).and_then(Value::as_str)
}

fn set_config(namespace: &str, key: &str, value: Value) -> UiCommand {
    UiCommand::SetConfig {
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        value,
    }
}

impl CaptchaWizard {
    /// Dialog id used by `gui.dialog_state`.
    pub const DIALOG_ID: &'static str = "captcha_wizard";

    /// Opens the wizard from current settings and persisted history.
    pub fn from_state(state: &AppState) -> Self {
        let persisted_solvers =
            persisted_dialog_value(state, DIALOG_STATE_KEY, CAPTCHA_WIZARD_STATE_ID).and_then(
                |value| {
                    value
                        .get("solver_order")
                        .and_then(Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                },
            );
        let solver_order = match persisted_solvers {
            Some(solvers) => normalize_solver_order(&solvers),
            None => DEFAULT_SOLVER_ORDER
                .iter()
                .map(|id| (*id).to_owned())
                .collect(),
        };
        let mut domains: Vec<String> =
            persisted_dialog_value(state, DIALOG_STATE_KEY, CAPTCHA_DOMAIN_HISTORY_KEY)
                .and_then(|value| {
                    value.as_array().map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                })
                .unwrap_or_default();
        for account in &state.accounts {
            let hoster = account.hoster.trim().to_ascii_lowercase();
            if hoster.is_empty()
                || is_internal_plugin(&hoster)
                || domains.iter().any(|item| item == &hoster)
            {
                continue;
            }
            domains.push(hoster);
        }
        Self {
            open: true,
            step: CaptchaWizardStep::PreCheck,
            silent_mode: config_bool(state, "gui", "silent_mode").unwrap_or(false),
            use_available_accounts: config_bool(state, "accounts", "use_available_accounts")
                .unwrap_or(true),
            captcha_mode: config_str(state, "captcha", "CaptchaMode")
                .unwrap_or("NORMAL")
                .to_owned(),
            myjd_auto_connect: config_bool(state, "myjdownloader", "AutoConnect").unwrap_or(false),
            myjd_connected: state.myjd.state == crate::state::MyJdState::Connected,
            solver_order,
            domains: domains
                .into_iter()
                .map(|domain| WizardDomain {
                    domain,
                    selected: true,
                })
                .collect(),
            captcha_types: CAPTCHA_KINDS
                .iter()
                .map(|kind| WizardCaptchaType {
                    kind: *kind,
                    selected: true,
                })
                .collect(),
            finished: false,
            compare_table_open: false,
        }
    }

    /// Advances to the next step; returns false on the last step.
    pub fn next_step(&mut self) -> bool {
        match self.step.next() {
            Some(step) => {
                self.step = step;
                true
            }
            None => false,
        }
    }

    /// Goes back one step; returns false on the first step.
    pub fn previous_step(&mut self) -> bool {
        match self.step.previous() {
            Some(step) => {
                self.step = step;
                true
            }
            None => false,
        }
    }

    /// Step 1 pre-check rows derived from current wizard state.
    pub fn checks(&self) -> Vec<WizardCheck> {
        let mode = self.captcha_mode.trim().to_ascii_uppercase();
        vec![
            WizardCheck {
                id: "silent_mode",
                label_key: "dialog.captcha_wizard.check.silent_mode",
                satisfied: !self.silent_mode,
            },
            WizardCheck {
                id: "use_available_accounts",
                label_key: "dialog.captcha_wizard.check.use_available_accounts",
                satisfied: self.use_available_accounts,
            },
            WizardCheck {
                id: "captcha_mode",
                label_key: "dialog.captcha_wizard.check.captcha_mode",
                satisfied: !matches!(mode.as_str(), "OFF" | "DISABLED"),
            },
            WizardCheck {
                id: "myjd",
                label_key: "dialog.captcha_wizard.check.myjd",
                satisfied: self.myjd_connected || self.myjd_auto_connect,
            },
            WizardCheck {
                id: "solvers",
                label_key: "dialog.captcha_wizard.check.solvers",
                satisfied: self
                    .solver_order
                    .first()
                    .is_some_and(|solver| solver == CAPTCHA_SOLVERS[0].0),
            },
        ]
    }

    /// Toggles a domain's selection.
    pub fn toggle_domain(&mut self, domain: &str) -> bool {
        let Some(entry) = self
            .domains
            .iter_mut()
            .find(|entry| entry.domain.eq_ignore_ascii_case(domain))
        else {
            return false;
        };
        entry.selected = !entry.selected;
        true
    }

    /// Toggles a captcha type's selection.
    pub fn toggle_captcha_type(&mut self, kind: CaptchaKind) -> bool {
        let Some(entry) = self
            .captcha_types
            .iter_mut()
            .find(|entry| entry.kind == kind)
        else {
            return false;
        };
        entry.selected = !entry.selected;
        true
    }

    /// Selects or deselects a solver, keeping JAC first in the order.
    pub fn set_solver(&mut self, solver: &str, selected: bool) {
        let solver = solver.trim().to_ascii_lowercase();
        if solver.is_empty() || solver == "jac" {
            return;
        }
        if selected {
            if !self.solver_order.iter().any(|item| item == &solver) {
                self.solver_order.push(solver);
            }
        } else {
            self.solver_order.retain(|item| item != &solver);
        }
        self.solver_order = normalize_solver_order(&self.solver_order);
    }

    /// Cancels the wizard without writing settings.
    pub fn cancel(&mut self) {
        self.open = false;
        self.finished = false;
        self.compare_table_open = false;
    }

    /// Writes settings and solver order, then opens the comparison table.
    pub fn finish(&mut self, state: &AppState) -> Vec<UiCommand> {
        self.solver_order = normalize_solver_order(&self.solver_order);
        self.open = false;
        self.finished = true;
        self.compare_table_open = true;
        vec![
            set_config("gui", "silent_mode", Value::Bool(self.silent_mode)),
            set_config(
                "accounts",
                "use_available_accounts",
                Value::Bool(self.use_available_accounts),
            ),
            set_config(
                "captcha",
                "CaptchaMode",
                Value::String(self.captcha_mode.trim().to_ascii_uppercase()),
            ),
            set_config(
                "myjdownloader",
                "AutoConnect",
                Value::Bool(self.myjd_auto_connect),
            ),
            persist_dialog_value(
                state,
                DIALOG_STATE_KEY,
                CAPTCHA_WIZARD_STATE_ID,
                serde_json::json!({ "solver_order": self.solver_order }),
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use rd_core::LinkId;

    #[test]
    fn add_links_validation_and_request() {
        let i18n = crate::i18n_keys::i18n();
        let mut dialog = AddLinksDialog::new();
        assert_eq!(
            dialog.validate(),
            Err(vec![
                "dialog.add_links.validation_input",
                "dialog.add_links.validation_destination"
            ])
        );
        for key in [
            "dialog.add_links.validation_input",
            "dialog.add_links.validation_destination",
        ] {
            assert_ne!(i18n.t(key), key);
        }
        dialog.open("/downloads");
        dialog.text = "  https://example.com/file.zip \nhttps://example.com/b ".into();
        dialog.package_name = " Pack ".into();
        dialog.priority = Priority::High;
        dialog.comment = " note ".into();
        dialog.deep_analyse = true;
        dialog.overwrite_packagizer = true;
        let request = dialog.validate().expect("valid");
        assert_eq!(
            request.text,
            "https://example.com/file.zip \nhttps://example.com/b"
        );
        assert_eq!(request.destination, "/downloads");
        assert_eq!(request.package_name.as_deref(), Some("Pack"));
        assert_eq!(request.comment.as_deref(), Some("note"));
        assert_eq!(request.priority, Priority::High);
        assert!(request.extract);
        assert!(request.deep_analyse);
        assert!(request.overwrite_packagizer);
        assert_eq!(dialog.command().unwrap(), UiCommand::AddLinks(request));

        dialog.text = "   ".into();
        assert_eq!(
            dialog.validate().unwrap_err(),
            vec!["dialog.add_links.validation_input"]
        );
        dialog.text = "x".into();
        dialog.destination = "bad\0path".into();
        assert_eq!(
            dialog.validate().unwrap_err(),
            vec!["dialog.add_links.validation_destination"]
        );
    }

    #[test]
    fn captcha_image_dialog_validation_countdown_and_shortcuts() {
        let state = fixture_state();
        let challenge = state.captcha.first().unwrap().clone();
        let mut dialog = CaptchaDialog::new(&challenge, 1_000);
        assert_eq!(dialog.kind, CaptchaDialogKind::Image);
        assert_eq!(dialog.deadline_ms, 1_000 + DEFAULT_CAPTCHA_TIMEOUT_MS);
        assert_eq!(dialog.countdown_text(1_000), "10:00");
        assert_eq!(dialog.remaining_ms(1_000), DEFAULT_CAPTCHA_TIMEOUT_MS);
        assert!(!dialog.expired(1_000));
        assert!(!dialog.submit_enabled(1_000));
        assert_eq!(dialog.answer(), Err(DialogError::EmptyAnswer));
        assert_eq!(dialog.submit_command(1_000), Err(DialogError::EmptyAnswer));
        dialog.answer = "abc123".into();
        assert!(dialog.submit_enabled(1_000));
        assert_eq!(
            dialog.submit_command(1_000).unwrap(),
            UiCommand::CaptchaAnswer {
                id: challenge.id,
                answer: CaptchaAnswer::Text("abc123".into())
            }
        );
        // Rotate and greyscale via resolved shortcut actions.
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaRotateRight));
        assert_eq!(dialog.rotation_deg, 90);
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaRotateRight));
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaRotateRight));
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaRotateRight));
        assert_eq!(dialog.rotation_deg, 0);
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaRotateLeft));
        assert_eq!(dialog.rotation_deg, 270);
        assert!(dialog.apply_shortcut(ShortcutAction::CaptchaGreyscale));
        assert!(dialog.greyscale);
        assert!(!dialog.apply_shortcut(ShortcutAction::CaptchaRemoveClick));
        // Timeout: submit rejected, default timeout action is skip single.
        let expired_at = dialog.deadline_ms;
        assert!(dialog.expired(expired_at));
        assert_eq!(dialog.submit_command(expired_at), Err(DialogError::Expired));
        assert_eq!(
            dialog.timeout_action(expired_at),
            Some(CaptchaAction::SkipSingle)
        );
        assert_eq!(dialog.timeout_action(expired_at - 1), None);
        let buttons = dialog.buttons(expired_at);
        let submit = buttons
            .iter()
            .find(|b| b.action == CaptchaAction::Submit)
            .unwrap();
        assert!(!submit.enabled);
        let skip = buttons
            .iter()
            .find(|b| b.action == CaptchaAction::SkipSingle)
            .unwrap();
        assert!(skip.enabled);
        assert!(skip.default_action);
        assert_eq!(
            dialog.action_command(CaptchaAction::BlockHoster),
            UiCommand::CaptchaAction {
                id: challenge.id,
                action: CaptchaAction::BlockHoster
            }
        );
    }

    #[test]
    fn captcha_multi_click_validates_coordinates_and_clicks() {
        let mut challenge = CaptchaChallenge::new(
            CaptchaId(9),
            "host.example",
            CaptchaKind::MultiClick,
            100_000,
        );
        challenge.image_png = Some(vec![1, 2, 3]);
        let mut dialog = CaptchaDialog::new(&challenge, 0);
        assert_eq!(dialog.kind, CaptchaDialogKind::MultiClick);
        assert!(dialog.image_loaded);
        assert!(!dialog.add_click(10, 10, 0, 100), "zero width rejected");
        assert!(!dialog.add_click(100, 10, 100, 100), "x out of bounds");
        assert!(!dialog.add_click(10, 100, 100, 100), "y out of bounds");
        assert!(dialog.add_click(10, 20, 100, 100));
        assert!(dialog.add_click(30, 40, 100, 100));
        assert_eq!(dialog.clicks, vec![(10, 20), (30, 40)]);
        assert_eq!(
            dialog.answer(),
            Ok(CaptchaAnswer::Points(vec![(10, 20), (30, 40)]))
        );
        assert_eq!(
            dialog.submit_command(0).unwrap(),
            UiCommand::CaptchaAnswer {
                id: CaptchaId(9),
                answer: CaptchaAnswer::Points(vec![(10, 20), (30, 40)])
            }
        );
        assert!(dialog.remove_last_click());
        assert!(dialog.remove_last_click());
        assert!(!dialog.remove_last_click());
        assert_eq!(dialog.answer(), Err(DialogError::EmptyAnswer));
        // Image flavour rejects clicks.
        let image = CaptchaChallenge::new(CaptchaId(10), "h", CaptchaKind::Image, 0);
        let mut image_dialog = CaptchaDialog::new(&image, 0);
        assert_eq!(image_dialog.deadline_ms, DEFAULT_CAPTCHA_TIMEOUT_MS);
        assert!(!image_dialog.add_click(1, 1, 10, 10));
        image_dialog.set_image(vec![9]);
        assert!(image_dialog.image_loaded);
    }

    #[test]
    fn captcha_dialog_from_state_uses_first_challenge() {
        let state = fixture_state();
        let dialog = captcha_dialog_from_state(&state, 500).expect("challenge present");
        assert_eq!(dialog.challenge_id, CaptchaId(7));
        assert_eq!(dialog.hoster, "host-b.example");
        assert_eq!(dialog.kind, CaptchaDialogKind::Image);
        let mut empty = AppState::empty();
        assert!(captcha_dialog_from_state(&empty, 0).is_none());
        empty.captcha = state.captcha.clone();
        assert!(captcha_dialog_from_state(&empty, 0).is_some());
    }

    #[test]
    fn file_exists_dialog_requires_choice() {
        let i18n = crate::i18n_keys::i18n();
        let mut dialog = FileExistsDialog::new("movie.mkv", "/downloads");
        assert_eq!(dialog.command(), Err(DialogError::NoChoice));
        dialog.choice = Some(FileExistsChoice::Overwrite);
        dialog.apply_to_all = true;
        assert_eq!(
            dialog.command().unwrap(),
            UiCommand::ResolveFileExists {
                choice: IfFileExistsAction::OverwriteFile,
                apply_to_all: true
            }
        );
        dialog.choice = Some(FileExistsChoice::Rename);
        assert_eq!(
            dialog.command().unwrap(),
            UiCommand::ResolveFileExists {
                choice: IfFileExistsAction::AutoRename,
                apply_to_all: true
            }
        );
        dialog.choice = Some(FileExistsChoice::Skip);
        assert_eq!(
            FileExistsChoice::Skip.to_core(),
            IfFileExistsAction::SkipFile
        );
        for choice in [
            FileExistsChoice::Overwrite,
            FileExistsChoice::Rename,
            FileExistsChoice::Skip,
        ] {
            assert_ne!(i18n.t(choice.label_key()), choice.label_key());
        }
        assert_eq!(
            DialogError::NoChoice.message_key(),
            "disabled.nothing_selected"
        );
    }

    #[test]
    fn confirm_delete_respects_trash_availability_and_selection() {
        let selection = vec![NodeId::Link(LinkId(1)), NodeId::Link(LinkId(2))];
        let mut dialog = ConfirmDeleteDialog::new(2, 0, true);
        assert!(!dialog.affects_files());
        assert_eq!(
            dialog.command(&selection).unwrap(),
            UiCommand::DeleteSelection {
                nodes: selection.clone(),
                delete_files: false,
                final_selection: false
            }
        );
        dialog.toggle_delete_files();
        assert!(dialog.delete_files);
        assert!(dialog.affects_files());
        assert_eq!(
            dialog.command(&selection).unwrap(),
            UiCommand::DeleteSelection {
                nodes: selection.clone(),
                delete_files: true,
                final_selection: false
            }
        );
        dialog.toggle_delete_files();
        assert!(!dialog.delete_files);
        assert!(!dialog.affects_files());
        assert_eq!(
            dialog.command(&selection).unwrap(),
            UiCommand::DeleteSelection {
                nodes: selection.clone(),
                delete_files: false,
                final_selection: false
            }
        );
        dialog.toggle_delete_files();
        assert!(dialog.delete_files);
        // Without OS trash, delete_files stays off.
        let mut no_trash = ConfirmDeleteDialog::new(1, 0, false);
        no_trash.toggle_delete_files();
        assert!(!no_trash.delete_files);
        assert!(!no_trash.affects_files());
        assert_eq!(
            no_trash.command(&selection[..1]).unwrap(),
            UiCommand::DeleteSelection {
                nodes: vec![NodeId::Link(LinkId(1))],
                delete_files: false,
                final_selection: false
            }
        );
        // Final-selection delete always affects files.
        let mut final_delete = ConfirmDeleteDialog::new(1, 0, false);
        final_delete.final_selection = true;
        assert!(final_delete.affects_files());
        // Empty selection rejected.
        assert_eq!(dialog.command(&[]), Err(DialogError::EmptySelection));
        assert_eq!(
            ConfirmDeleteDialog::new(0, 0, true).command(&selection),
            Err(DialogError::EmptySelection)
        );
        assert_eq!(
            DialogError::EmptySelection.message_key(),
            "disabled.delete_selection_empty"
        );
    }
}

#[cfg(test)]
mod parity_tests {
    use super::*;

    fn apply(state: &AppState, command: &UiCommand) -> AppState {
        let mut next = state.clone();
        if let UiCommand::SetConfig {
            namespace,
            key,
            value,
        } = command
        {
            next.config
                .insert(format!("{namespace}.{key}"), value.clone());
        }
        next
    }

    #[test]
    fn add_links_size_persistence_and_history() {
        let mut state = AppState::empty();
        let mut dialog = AddLinksDialog::new();
        assert_eq!(
            dialog.size,
            DialogSize {
                width: 700,
                height: 300
            }
        );
        assert_eq!(AddLinksDialog::dialog_id(), "add_links");
        dialog.size = DialogSize::new(820, 360);
        let command = dialog.persist_size_command(&state);
        assert!(matches!(
            &command,
            UiCommand::SetConfig { namespace, key, .. }
                if namespace == "gui" && key == "dialog_sizes"
        ));
        state = apply(&state, &command);
        let remembered = remembered_dialog_size(&state, "add_links", DialogSize::ADD_LINKS);
        assert_eq!(remembered, DialogSize::new(820, 360));
        assert_eq!(
            remembered_dialog_size(&state, "other", DialogSize::ADD_LINKS),
            DialogSize::ADD_LINKS
        );
        dialog.apply_remembered_size(&state);
        assert_eq!(dialog.size, DialogSize::new(820, 360));

        assert!(record_history(
            &mut dialog.destination_history,
            "/downloads",
            DIALOG_HISTORY_MAX
        ));
        assert!(!record_history(
            &mut dialog.destination_history,
            "/downloads",
            DIALOG_HISTORY_MAX
        ));
        assert!(record_history(
            &mut dialog.destination_history,
            "/media",
            DIALOG_HISTORY_MAX
        ));
        assert_eq!(dialog.destination_history, vec!["/media", "/downloads"]);
        assert!(record_history(
            &mut dialog.destination_history,
            "/DOWNLOADS",
            DIALOG_HISTORY_MAX
        ));
        assert_eq!(dialog.destination_history, vec!["/DOWNLOADS", "/media"]);
        assert_eq!(
            history_suggestions(&dialog.destination_history, "med"),
            vec!["/media"]
        );
        assert_eq!(
            history_suggestions(&dialog.destination_history, "").len(),
            2
        );
        let mut capped = Vec::new();
        for index in 0..30 {
            record_history(&mut capped, &format!("/dir{index}"), 5);
        }
        assert_eq!(capped.len(), 5);
        assert_eq!(capped[0], "/dir29");
        dialog.destination = "/movies".into();
        assert!(dialog.remember_destination());
        assert_eq!(dialog.destination_history[0], "/movies");
        dialog.package_name = "Pack".into();
        assert!(dialog.remember_package());
        assert_eq!(dialog.package_history, vec!["Pack"]);
    }

    #[test]
    fn secrets_are_masked_and_never_persisted_plaintext() {
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("hunter2"), "••••••••");
        assert_ne!(mask_secret("hunter2"), "hunter2");

        let value = serde_json::json!({
            "username": "u",
            "password": "p@ss",
            "nested": { "api_token": "tok", "keep": 1 },
            "list": [{ "secret": "x" }],
        });
        let sanitized = sanitize_persisted_state(&value);
        let text = sanitized.to_string();
        assert!(!text.contains("p@ss"));
        assert!(!text.contains("\"tok\""));
        assert!(!text.contains("\"x\""));
        assert_eq!(sanitized["password"], Value::String("••••••••".into()));
        assert_eq!(
            sanitized["nested"]["api_token"],
            Value::String("••••••••".into())
        );
        assert_eq!(
            sanitized["list"][0]["secret"],
            Value::String("••••••••".into())
        );
        assert_eq!(sanitized["nested"]["keep"], Value::from(1));

        let state = AppState::empty();
        let command = persist_dialog_value(
            &state,
            DIALOG_STATE_KEY,
            "login",
            serde_json::json!({ "user": "u", "password": "p@ss" }),
        );
        let UiCommand::SetConfig {
            namespace,
            key,
            value,
        } = &command
        else {
            panic!("expected SetConfig");
        };
        assert_eq!(namespace, "gui");
        assert_eq!(key, "dialog_state");
        assert!(!value.to_string().contains("p@ss"));
        let state = apply(&state, &command);
        let stored = persisted_dialog_value(&state, DIALOG_STATE_KEY, "login").expect("entry");
        assert_eq!(stored["password"], Value::String("••••••••".into()));
    }

    #[test]
    fn dialog_keys_and_focus_order() {
        assert_eq!(
            dialog_key_outcome(DialogKey::Enter, true),
            DialogOutcome::Default
        );
        assert_eq!(
            dialog_key_outcome(DialogKey::Enter, false),
            DialogOutcome::Ignore
        );
        assert_eq!(
            dialog_key_outcome(DialogKey::Escape, true),
            DialogOutcome::Cancel
        );

        let mut order = FocusOrder::new([true, false, true]);
        assert_eq!(order.len(), 3);
        assert!(!order.focus(1));
        assert!(order.focus(0));
        assert_eq!(order.next(), Some(2));
        assert_eq!(order.next(), Some(0));
        assert_eq!(order.previous(), Some(2));
        assert_eq!(order.previous(), Some(0));
        order.clear();
        assert_eq!(order.previous(), Some(2));

        let mut disabled = FocusOrder::new([false, false]);
        assert_eq!(disabled.next(), None);
        assert_eq!(disabled.current(), None);
        let mut empty = FocusOrder::default();
        assert!(empty.is_empty());
        assert_eq!(empty.previous(), None);
    }

    #[test]
    fn container_dialog_validation_policy_and_password_prompt() {
        assert!(is_supported_container("pack.dlc"));
        assert!(is_supported_container(
            "https://example.com/files/PACK.SFDL?x=1"
        ));
        assert!(!is_supported_container("archive.zip"));
        assert!(!is_supported_container("noext"));

        let mut state = AppState::empty();
        let mut dialog = AddContainerDialog::new();
        assert_eq!(
            dialog.command(),
            Err(vec!["dialog.add_container.validation_input"])
        );
        dialog.open("archive.zip");
        assert_eq!(
            dialog.command(),
            Err(vec!["dialog.add_container.validation_format"])
        );
        dialog.input = "pack.dlc".into();
        dialog.encrypted = true;
        assert!(dialog.needs_password());
        dialog.password = "secret".into();
        assert!(!dialog.needs_password());
        assert_eq!(
            dialog.command().unwrap(),
            UiCommand::AddContainer {
                input: "pack.dlc".into(),
                password: Some("secret".into())
            }
        );
        let labels: Vec<_> = ContainerDeletePolicy::ALL
            .iter()
            .map(|policy| policy.label_key())
            .collect();
        assert!(labels
            .iter()
            .all(|key| key.starts_with("dialog.container_delete.")));
        dialog.delete_policy = ContainerDeletePolicy::Recycle;
        let command = dialog.policy_command(&state);
        state = apply(&state, &command);
        let restored = AddContainerDialog::restore(&state);
        assert_eq!(restored.delete_policy, ContainerDeletePolicy::Recycle);

        let mut prompt = ContainerPasswordDialog::new("pack.dlc");
        assert_eq!(
            prompt.command(),
            Err(vec!["dialog.container_password.validation_password"])
        );
        prompt.password = "pw".into();
        assert_eq!(prompt.masked_password(), mask_secret("pw"));
        assert_eq!(
            prompt.command().unwrap(),
            UiCommand::AddContainer {
                input: "pack.dlc".into(),
                password: Some("pw".into())
            }
        );
        prompt.wrong_password();
        assert!(prompt.open);
        assert!(prompt.password.is_empty());
        assert_eq!(prompt.attempts, 1);
        prompt.cancel();
        assert!(!prompt.open);
    }

    #[test]
    fn folder_new_and_merge_package_validation() {
        let mut chooser = FolderChooserDialog::new();
        assert_eq!(
            chooser.validate(),
            Err(vec!["dialog.folder_chooser.validation_path"])
        );
        chooser.open("/downloads");
        assert_eq!(chooser.validate(), Ok("/downloads".into()));
        chooser.creating_folder = true;
        chooser.new_folder_name = "../escape".into();
        assert_eq!(
            chooser.validate(),
            Err(vec!["dialog.folder_chooser.validation_folder_name"])
        );
        chooser.new_folder_name = "2027".into();
        assert_eq!(chooser.validate(), Ok("/downloads/2027".into()));
        assert_eq!(chooser.resolved_path(), "/downloads/2027");
        assert!(chooser.remember_current());
        assert_eq!(chooser.suggestions("down"), vec!["/downloads"]);

        let mut package = NewPackageDialog::new();
        assert_eq!(
            package.validate(),
            Err(vec!["dialog.new_package.validation_name"])
        );
        package.open("Movies");
        assert_eq!(package.validate().unwrap(), "Movies");
        let existing = vec!["movies".to_owned(), "Music".to_owned()];
        assert!(package.is_duplicate(&existing));
        assert_eq!(
            package.warning(&existing),
            Some("dialog.new_package.warning_duplicate")
        );
        package.name = "Docs".into();
        assert_eq!(package.warning(&existing), None);

        let mut merge = MergePackageDialog::new(vec!["Movies".into(), "Music".into()]);
        assert_eq!(
            merge.validate().unwrap(),
            MergeTarget::Existing("Movies".into())
        );
        merge.target_index = Some(5);
        assert_eq!(
            merge.validate(),
            Err(vec!["dialog.merge_package.validation_target"])
        );
        merge.mode = MergeMode::New;
        assert_eq!(
            merge.validate(),
            Err(vec!["dialog.merge_package.validation_name"])
        );
        merge.new_name = "Series".into();
        assert_eq!(merge.validate().unwrap(), MergeTarget::New("Series".into()));
        assert!(MergeMode::Existing
            .label_key()
            .starts_with("dialog.merge_package.mode."));
    }

    #[test]
    fn folder_chooser_navigation_and_listing_state() {
        let mut chooser = FolderChooserDialog::new();
        chooser.open("/downloads");
        assert_eq!(chooser.child_path("Movies"), "/downloads/Movies");
        assert_eq!(chooser.parent_path().as_deref(), Some("/"));

        chooser.begin_listing();
        assert!(chooser.listing);
        assert_eq!(chooser.listing_error, None);

        chooser.fail_listing("dialog.folder_chooser.list_error");
        assert!(!chooser.listing);
        assert_eq!(
            chooser.listing_error,
            Some("dialog.folder_chooser.list_error")
        );

        chooser.apply_listing("/downloads".into(), vec!["A".into(), "B".into()]);
        assert_eq!(chooser.path, "/downloads");
        assert_eq!(chooser.listed_path.as_deref(), Some("/downloads"));
        assert_eq!(chooser.directories, vec!["A".to_string(), "B".to_string()]);
        assert!(!chooser.listing);
        assert_eq!(chooser.listing_error, None);
        assert_eq!(
            chooser.listed_directories(),
            &["A".to_string(), "B".to_string()]
        );

        chooser.path = "/tmp".into();
        assert!(chooser.listed_directories().is_empty());

        chooser.open("/");
        assert_eq!(chooser.parent_path(), None);
    }

    #[test]
    fn ask_password_variants_validation_masking_and_timeout() {
        let mut download = AskPasswordDialog::new(AskPasswordKind::Download, 0);
        assert!(download.deadline_ms.is_none());
        assert_eq!(
            download.validate(0),
            Err(vec!["dialog.ask_password.validation_password"])
        );
        download.hoster = "host.example".into();
        download.package = Some("Pack".into());
        download.password = "pw".into();
        download.remember = RememberFlags {
            package: true,
            hoster: false,
            global: false,
        };
        let answer = download.validate(0).unwrap();
        assert_eq!(answer.password, "pw");
        assert_eq!(answer.username, None);
        assert!(answer.remember.package);
        assert!(!format!("{answer:?}").contains("pw"));
        assert_eq!(download.masked_password(), mask_secret("pw"));
        assert_eq!(download.cancel_behavior(), PasswordCancel::SkipLink);

        let mut user = AskPasswordDialog::new(AskPasswordKind::UserPassword, 0);
        assert_eq!(
            user.validate(0),
            Err(vec![
                "dialog.ask_password.validation_username",
                "dialog.ask_password.validation_password"
            ])
        );
        user.username = " alice ".into();
        user.password = "pw".into();
        assert_eq!(user.validate(0).unwrap().username.as_deref(), Some("alice"));

        let mut crypted = AskPasswordDialog::new(AskPasswordKind::CryptedLink, 0);
        crypted.link = "not a url".into();
        crypted.password = "key".into();
        assert_eq!(
            crypted.validate(0),
            Err(vec!["dialog.ask_password.validation_link"])
        );
        crypted.link = "https://example.com/crypted".into();
        assert!(crypted.validate(0).is_ok());

        let mut link = AskPasswordDialog::new(AskPasswordKind::DownloadLink, 0);
        link.link = "ftp://example.com/file".into();
        let answer = link.validate(0).unwrap();
        assert_eq!(answer.password, "");
        assert_eq!(answer.link.as_deref(), Some("ftp://example.com/file"));
        assert_eq!(link.cancel_behavior(), PasswordCancel::AbortJob);

        let mut extraction = AskPasswordDialog::new(AskPasswordKind::Extraction, 1_000);
        assert_eq!(
            extraction.deadline_ms,
            Some(1_000 + EXTRACTION_PASSWORD_TIMEOUT_MS)
        );
        extraction.password = "pw".into();
        assert!(extraction.validate(1_000).is_ok());
        let expired_at = 1_000 + EXTRACTION_PASSWORD_TIMEOUT_MS;
        assert!(extraction.expired(expired_at));
        assert_eq!(
            extraction.validate(expired_at),
            Err(vec!["dialog.ask_password.validation_timeout"])
        );
        assert_eq!(
            extraction.cancel_behavior(),
            PasswordCancel::AbortExtraction
        );
        assert_eq!(
            extraction.remaining_ms(1_000),
            Some(EXTRACTION_PASSWORD_TIMEOUT_MS)
        );
        assert_eq!(
            AskPasswordKind::Crawler.label_key(),
            "dialog.ask_password.kind.crawler"
        );
        assert_eq!(
            AskPasswordKind::Download.remember_scope(),
            RememberScope::PackageHosterGlobal
        );
        assert_eq!(
            AskPasswordKind::Extraction.remember_scope(),
            RememberScope::ArchiveGlobal
        );
    }

    #[test]
    fn premium_cnl2_and_confirm_delete_persistence() {
        let state = AppState::empty();
        assert!(AskPremiumDialog::should_ask(&state, "Hoster.Example"));
        let mut premium = AskPremiumDialog::new("Hoster.Example");
        assert_eq!(
            premium.command(&state),
            Err(vec!["dialog.ask_premium.validation_choice"])
        );
        premium.choice = Some(PremiumChoice::UsePremium);
        premium.dont_ask_again = true;
        let command = premium.command(&state).unwrap().expect("persist command");
        let state = apply(&state, &command);
        assert!(!AskPremiumDialog::should_ask(&state, "hoster.example"));
        assert_eq!(
            persisted_dialog_value(&state, DONT_SHOW_AGAIN_KEY, "premium:hoster.example"),
            Some(Value::String("use_premium".into()))
        );
        premium.dont_ask_again = false;
        assert_eq!(premium.command(&state).unwrap(), None);

        let mut cnl = Cnl2ConfirmDialog::new("evil.example", 3);
        assert_eq!(
            cnl.command(&state),
            Err(vec!["dialog.cnl2_confirm.validation_choice"])
        );
        cnl.choice = Some(Cnl2Choice::AlwaysAllow);
        let command = cnl.command(&state).unwrap().expect("whitelist command");
        assert!(matches!(
            &command,
            UiCommand::SetConfig { namespace, key, .. }
                if namespace == "api" && key == "CNL2Whitelist"
        ));
        let state = apply(&state, &command);
        assert_eq!(
            state.config_value("api", "CNL2Whitelist"),
            Some(&serde_json::json!(["evil.example"]))
        );
        let repeated = cnl.command(&state).unwrap().expect("idempotent");
        assert_eq!(repeated, command);
        cnl.choice = Some(Cnl2Choice::Deny);
        assert_eq!(cnl.command(&state).unwrap(), None);

        let mut cnl_password = Cnl2PasswordDialog::new("evil.example");
        assert_eq!(
            cnl_password.validate(),
            Err(vec!["dialog.cnl2_password.validation_password"])
        );
        cnl_password.password = "s3cret".into();
        assert_eq!(cnl_password.validate().unwrap(), "s3cret");
        assert_eq!(cnl_password.masked_password(), mask_secret("s3cret"));

        let mut delete = ConfirmDeleteDialog::new(1, 0, true);
        assert!(!ConfirmDeleteDialog::suppressed(&state));
        assert_eq!(delete.persist_command(&state), None);
        delete.dont_ask_again = true;
        let command = delete.persist_command(&state).unwrap();
        let state = apply(&state, &command);
        assert!(ConfirmDeleteDialog::suppressed(&state));
    }

    #[test]
    fn account_edit_and_hoster_rule_normalization() {
        let mut account = AccountEditDialog::new();
        assert_eq!(
            account.validate(&[]),
            Err(vec![
                "dialog.account_edit.validation_hoster",
                "dialog.account_edit.validation_username",
                "dialog.account_edit.validation_password"
            ])
        );
        let supported = vec!["rapidgator.net".to_owned()];
        account.hoster = "example.com".into();
        account.username = "user".into();
        account.password = "pw".into();
        assert_eq!(
            account.validate(&supported),
            Err(vec!["dialog.account_edit.validation_unsupported"])
        );
        account.hoster = "Rapidgator.NET".into();
        let draft = account.validate(&supported).unwrap();
        assert_eq!(draft.hoster, "Rapidgator.NET");
        assert!(format!("{draft:?}").contains("[redacted]"));
        assert!(!format!("{draft:?}").contains("\"pw\""));
        assert_eq!(account.masked_password(), mask_secret("pw"));
        let editing = AccountEditDialog::edit("rapidgator.net", "bob");
        assert!(editing.editing && editing.open);

        let rule = HosterRule {
            id: RuleId("r1".into()),
            hoster: "hoster.example".into(),
            enabled: true,
            groups: vec![
                AccountGroup {
                    name: "paid".into(),
                    mode: HosterRuleMode::Order,
                    refs: vec![
                        AccountReference {
                            enabled: true,
                            account_id: Some(AccountId(1)),
                            is_free: false,
                        },
                        AccountReference {
                            enabled: true,
                            account_id: Some(AccountId(9)),
                            is_free: false,
                        },
                        AccountReference {
                            enabled: true,
                            account_id: None,
                            is_free: true,
                        },
                    ],
                },
                AccountGroup {
                    name: "free".into(),
                    mode: HosterRuleMode::Random,
                    refs: vec![AccountReference {
                        enabled: true,
                        account_id: None,
                        is_free: true,
                    }],
                },
            ],
            modified: 0,
        };
        let dialog = HosterRuleDialog::new(rule.clone());
        let normalized = dialog.validate(&[AccountId(1)]).unwrap();
        assert_eq!(normalized.groups[0].refs.len(), 2);
        assert_eq!(normalized.groups[0].refs[0].account_id, Some(AccountId(1)));
        assert!(!normalized.groups[0].refs[1].enabled);
        assert!(normalized.groups[1].refs[0].enabled);

        let mut free_only = rule.clone();
        free_only.groups.truncate(1);
        free_only.groups[0].refs = vec![AccountReference {
            enabled: true,
            account_id: None,
            is_free: true,
        }];
        assert!(
            HosterRuleDialog::new(free_only)
                .validate(&[AccountId(1)])
                .unwrap()
                .groups[0]
                .refs[0]
                .enabled
        );

        let mut balanced = rule.clone();
        balanced.groups[0].mode = HosterRuleMode::Balanced;
        assert_eq!(
            HosterRuleDialog::new(balanced)
                .validate(&[AccountId(1)])
                .unwrap_err(),
            vec!["dialog.hoster_rule.validation_balanced"]
        );
        let mut unnamed = rule;
        unnamed.groups[0].name = " ".into();
        assert_eq!(
            HosterRuleDialog::new(unnamed)
                .validate(&[AccountId(1)])
                .unwrap_err(),
            vec!["dialog.hoster_rule.validation_group"]
        );
    }

    #[test]
    fn rule_editors_validate_regex_and_persist_rule_lists() {
        let mut editor = PackagizerRuleEditor::new();
        assert_eq!(
            editor.validate().unwrap_err(),
            vec!["dialog.rule.validation_name"]
        );
        editor.name = "Pack".into();
        editor.conditions.push(RuleCondition {
            field: RuleConditionField::FileName,
            match_type: RuleMatchType::Regex,
            pattern: "([a-z".into(),
        });
        assert_eq!(
            editor.validate().unwrap_err(),
            vec!["dialog.rule.validation_regex"]
        );
        editor.conditions[0].pattern = r"\.(mp4|mkv)$".into();
        editor.conditions.push(RuleCondition {
            field: RuleConditionField::HosterUrl,
            match_type: RuleMatchType::Wildcard,
            pattern: "*.example.com/*".into(),
        });
        editor.actions.push(RuleAction {
            kind: RuleActionKind::Priority,
            value: "high".into(),
        });
        editor.actions.push(RuleAction {
            kind: RuleActionKind::Chunks,
            value: "4".into(),
        });
        editor.actions.push(RuleAction {
            kind: RuleActionKind::Enabled,
            value: "true".into(),
        });
        editor.order = 3;
        editor.stop_after_this_rule = true;
        let rule = editor.validate().unwrap();
        assert_eq!(rule.name, "Pack");
        assert_eq!(rule.order, 3);
        assert!(rule.stop_after_this_rule);
        assert_eq!(
            rule.actions.get("priority"),
            Some(&Value::String("HIGH".into()))
        );
        assert_eq!(rule.actions.get("chunks"), Some(&Value::from(4u64)));
        assert_eq!(rule.actions.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(rule.conditions.len(), 2);
        assert!(!conditions_broken(&rule.conditions));
        let mut broken_conditions = rule.conditions.clone();
        broken_conditions.push(serde_json::json!({
            "field": "filename",
            "match_type": "regex",
            "pattern": "([a-z"
        }));
        assert!(conditions_broken(&broken_conditions));
        let mut broken_decode = rule.conditions.clone();
        broken_decode.push(serde_json::json!({
            "field": "unknown",
            "match_type": "contains",
            "pattern": "x"
        }));
        assert!(conditions_broken(&broken_decode));

        let round = PackagizerRuleEditor::from_rule(&rule);
        assert_eq!(round.name, "Pack");
        assert_eq!(round.conditions.len(), 2);
        let priority_action = round
            .actions
            .iter()
            .find(|action| action.kind == RuleActionKind::Priority)
            .unwrap();
        assert_eq!(priority_action.value, "HIGH");

        editor.actions[0].value = "bogus".into();
        assert_eq!(
            editor.validate().unwrap_err(),
            vec!["dialog.rule.validation_action"]
        );
        editor.actions[0].value = "normal".into();
        editor.actions[1].value = "0".into();
        assert_eq!(
            editor.validate().unwrap_err(),
            vec!["dialog.rule.validation_action"]
        );
        editor.actions[1].value = "4".into();

        let state = AppState::empty();
        let command = editor.persist_command(&state).unwrap();
        let mut state = apply(&state, &command);
        let rules: Vec<PackagizerRule> = serde_json::from_value(
            state
                .config_value("packagizer", "RuleList")
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, RuleId("custom-1".into()));
        assert_eq!(rules[0].name, "Pack");

        let mut existing = PackagizerRuleEditor::from_rule(&rules[0]);
        existing.name = "Pack2".into();
        let command = existing.persist_command(&state).unwrap();
        state = apply(&state, &command);
        let rules: Vec<PackagizerRule> = serde_json::from_value(
            state
                .config_value("packagizer", "RuleList")
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "Pack2");

        let mut filter = LinkFilterRuleEditor::new();
        assert!(filter.accept);
        assert_eq!(
            filter.validate().unwrap_err(),
            vec!["dialog.rule.validation_name"]
        );
        filter.name = "Block ads".into();
        filter.conditions.push(RuleCondition {
            field: RuleConditionField::SourceUrl,
            match_type: RuleMatchType::Regex,
            pattern: "[".into(),
        });
        assert_eq!(
            filter.validate().unwrap_err(),
            vec!["dialog.rule.validation_regex"]
        );
        filter.conditions[0].pattern = r"ads\.".into();
        let rule = filter.validate().unwrap();
        assert!(rule.accept);
        assert_eq!(rule.conditions.len(), 1);
        assert!(!LinkFilterRuleEditor::deny().accept);
        let command = filter.persist_command(&state).unwrap();
        let command_state = apply(&state, &command);
        let rules: Vec<LinkFilterRule> = serde_json::from_value(
            command_state
                .config_value("linkfilter", "FilterList")
                .unwrap()
                .clone(),
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, RuleId("filter-1".into()));
        assert!(rules[0].accept);

        assert_eq!(
            RuleMatchType::Wildcard.label_key(),
            "rule.match_type.wildcard"
        );
        assert_eq!(
            RuleConditionField::PackageName.label_key(),
            "rule.condition_field.package_name"
        );
        assert_eq!(
            RuleActionKind::AutoExtract.label_key(),
            "rule.action.auto_extract"
        );
        assert_eq!(parse_priority("highest"), Some(Priority::Highest));
        assert!(Regex::new(&wildcard_to_regex("*.example.com/*"))
            .unwrap()
            .is_match("files.example.com/a"));
    }

    #[test]
    fn captcha_wizard_steps_finish_and_solver_order() {
        let mut state = AppState::empty();
        state
            .config
            .insert("gui.silent_mode".into(), Value::Bool(true));
        state
            .config
            .insert("accounts.use_available_accounts".into(), Value::Bool(true));
        let account: rd_core::AccountInfo =
            serde_json::from_value(serde_json::json!({ "hoster": "Host.Example" })).unwrap();
        state.accounts.push(account);
        let internal: rd_core::AccountInfo =
            serde_json::from_value(serde_json::json!({ "hoster": "ftp" })).unwrap();
        state.accounts.push(internal);

        let mut wizard = CaptchaWizard::from_state(&state);
        assert_eq!(wizard.step, CaptchaWizardStep::PreCheck);
        assert!(wizard.silent_mode);
        assert_eq!(
            wizard.solver_order,
            DEFAULT_SOLVER_ORDER
                .iter()
                .map(|solver| (*solver).to_owned())
                .collect::<Vec<_>>()
        );
        assert!(wizard.domains.iter().any(|d| d.domain == "host.example"));
        assert!(!wizard.domains.iter().any(|d| d.domain == "ftp"));
        assert_eq!(wizard.captcha_types.len(), CAPTCHA_KINDS.len());
        assert_eq!(wizard.captcha_types[0].kind, CaptchaKind::Image);

        let checks = wizard.checks();
        let silent = checks
            .iter()
            .find(|check| check.id == "silent_mode")
            .unwrap();
        assert!(!silent.satisfied);
        let solvers = checks.iter().find(|check| check.id == "solvers").unwrap();
        assert!(solvers.satisfied);
        assert_eq!(
            CaptchaWizardStep::PreCheck.label_key(),
            "dialog.captcha_wizard.step.pre_check"
        );
        assert_eq!(CaptchaWizardStep::PreCheck.previous(), None);
        assert_eq!(CaptchaWizardStep::Solvers.next(), None);

        assert!(wizard.next_step());
        assert_eq!(wizard.step, CaptchaWizardStep::Domains);
        assert!(wizard.toggle_domain("host.example"));
        assert!(wizard.next_step());
        assert_eq!(wizard.step, CaptchaWizardStep::CaptchaTypes);
        assert!(wizard.toggle_captcha_type(CaptchaKind::Image));
        assert!(wizard.next_step());
        assert_eq!(wizard.step, CaptchaWizardStep::Solvers);
        assert!(!wizard.next_step());
        assert!(wizard.previous_step());
        assert_eq!(wizard.step, CaptchaWizardStep::CaptchaTypes);

        wizard.solver_order = vec![
            "myjd".into(),
            "browser".into(),
            "myjd".into(),
            "bogus".into(),
        ];
        wizard.silent_mode = false;
        wizard.myjd_auto_connect = true;
        let commands = wizard.finish(&state);
        assert_eq!(commands.len(), 5);
        assert!(!wizard.open);
        assert!(wizard.finished);
        assert!(wizard.compare_table_open);
        assert_eq!(
            wizard.solver_order,
            vec!["jac".to_owned(), "myjd".to_owned(), "browser".to_owned()]
        );
        for command in &commands {
            state = apply(&state, command);
        }
        assert_eq!(
            state.config_value("gui", "silent_mode"),
            Some(&Value::Bool(false))
        );
        assert_eq!(
            state.config_value("accounts", "use_available_accounts"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            state.config_value("captcha", "CaptchaMode"),
            Some(&Value::String("NORMAL".into()))
        );
        assert_eq!(
            state.config_value("myjdownloader", "AutoConnect"),
            Some(&Value::Bool(true))
        );
        let persisted =
            persisted_dialog_value(&state, DIALOG_STATE_KEY, CAPTCHA_WIZARD_STATE_ID).unwrap();
        assert_eq!(
            persisted["solver_order"],
            serde_json::json!(["jac", "myjd", "browser"])
        );
        let reloaded = CaptchaWizard::from_state(&state);
        assert_eq!(
            reloaded.solver_order,
            vec!["jac".to_owned(), "myjd".to_owned(), "browser".to_owned()]
        );
        assert_eq!(normalize_solver_order(&[]), vec!["jac".to_owned()]);
        assert_eq!(
            normalize_solver_order(&[
                "JAC".into(),
                "jac".into(),
                "manual_dialog".into(),
                "MANUAL_DIALOG".into()
            ]),
            vec!["jac".to_owned(), "manual_dialog".to_owned()]
        );
        assert_eq!(
            captcha_kind_label_key(CaptchaKind::MultiClick),
            "captcha.kind.multi_click"
        );
        assert!(is_internal_plugin("FTP"));
        assert!(!is_internal_plugin("host.example"));
    }
}
