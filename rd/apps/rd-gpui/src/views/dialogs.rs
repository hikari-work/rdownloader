//! Dialog view-models: Add Links, Captcha, File Exists and Confirm Delete
//! (doc 16 §5).

use rd_core::{
    CaptchaAnswer, CaptchaChallenge, CaptchaId, CaptchaKind, IfFileExistsAction, Priority,
};
use serde::{Deserialize, Serialize};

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddLinksDialog {
    /// Dialog is open.
    pub open: bool,
    /// Multiline URL/text input.
    pub text: String,
    /// Destination folder.
    pub destination: String,
    /// Package name.
    pub package_name: String,
    /// Archive extraction password.
    pub archive_password: String,
    /// Download password.
    pub download_password: String,
    /// Link priority.
    pub priority: Priority,
    /// User comment.
    pub comment: String,
    /// Extract archives after download.
    pub extract: bool,
    /// Deep link analysis toggle.
    pub deep_analyse: bool,
    /// Overwrite Packagizer results.
    pub overwrite_packagizer: bool,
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
        }
    }
}

impl AddLinksDialog {
    /// Fresh closed dialog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the dialog, optionally prefilled with `destination`.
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

    /// Validates the input and builds the request.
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
    /// Challenge id.
    pub challenge_id: CaptchaId,
    /// Hoster label.
    pub hoster: String,
    /// Dialog flavour.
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

    /// Replaces the loaded captcha image.
    pub fn set_image(&mut self, png: Vec<u8>) {
        self.image_png = Some(png);
        self.image_loaded = true;
    }

    /// Remaining milliseconds until timeout (never negative).
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        (self.deadline_ms - now_ms).max(0)
    }

    /// True when the countdown elapsed.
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

    /// Toggles greyscale rendering.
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

    /// Validated submit command.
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

    /// Non-submit action command.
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
    /// Action id.
    pub action: CaptchaAction,
    /// Label i18n key.
    pub label_key: &'static str,
    /// Enabled state.
    pub enabled: bool,
    /// True for the default (skip single) action.
    pub default_action: bool,
}

/// Outcome chosen in the file-exists prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileExistsChoice {
    /// Overwrite the existing file.
    Overwrite,
    /// Auto-rename the new file.
    Rename,
    /// Skip the file.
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
    /// Dialog is open.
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

    /// Builds the validated command.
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
    /// Dialog is open.
    pub open: bool,
    /// Number of selected links.
    pub link_count: usize,
    /// Number of selected packages.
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
    /// Opens a prompt for the current selection.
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

    /// True when files on disk are affected.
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
