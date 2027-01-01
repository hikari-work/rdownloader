//! Keyboard shortcuts: default keymap (doc 16 §6.1), user overrides with
//! conflict validation and dispatch mapping to [`UiCommand`].

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bridge::{MoveDelta, UiCommand};
use crate::state::{AppState, Tab};
use crate::table::NodeId;

/// Logical keys used by the shortcut table.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Key {
    /// Letter key.
    A,
    /// Letter key.
    C,
    /// Letter key.
    D,
    /// Letter key.
    F,
    /// Letter key.
    G,
    /// Letter key.
    L,
    /// Letter key.
    O,
    /// Letter key.
    R,
    /// Letter key.
    S,
    /// Letter key.
    V,
    /// Letter key.
    W,
    /// Letter key.
    X,
    /// Digit key.
    Digit1,
    /// Digit key.
    Digit2,
    /// Digit key.
    Digit3,
    /// Digit key.
    Digit4,
    /// F2 key.
    F2,
    /// Delete key.
    Delete,
    /// Backspace key.
    Backspace,
    /// Enter / Return key.
    Enter,
    /// Escape key.
    Escape,
    /// Space key.
    Space,
    /// Tab key.
    Tab,
    /// Up arrow.
    Up,
    /// Down arrow.
    Down,
    /// Left arrow.
    Left,
    /// Right arrow.
    Right,
    /// Home key.
    Home,
    /// End key.
    End,
    /// Page Up key.
    PageUp,
    /// Page Down key.
    PageDown,
}

impl Key {
    /// Parses a single key token from an accelerator string.
    pub fn parse(token: &str) -> Result<Self, ShortcutError> {
        let t = token.trim();
        let key = match t.to_ascii_lowercase().as_str() {
            "a" => Self::A,
            "c" => Self::C,
            "d" => Self::D,
            "f" => Self::F,
            "g" => Self::G,
            "l" => Self::L,
            "o" => Self::O,
            "r" => Self::R,
            "s" => Self::S,
            "v" => Self::V,
            "w" => Self::W,
            "x" => Self::X,
            "1" => Self::Digit1,
            "2" => Self::Digit2,
            "3" => Self::Digit3,
            "4" => Self::Digit4,
            "f2" => Self::F2,
            "del" | "delete" => Self::Delete,
            "backspace" | "bksp" => Self::Backspace,
            "enter" | "return" => Self::Enter,
            "esc" | "escape" => Self::Escape,
            "space" => Self::Space,
            "tab" => Self::Tab,
            "up" => Self::Up,
            "down" => Self::Down,
            "left" => Self::Left,
            "right" => Self::Right,
            "home" => Self::Home,
            "end" => Self::End,
            "pageup" | "pgup" => Self::PageUp,
            "pagedown" | "pgdn" => Self::PageDown,
            _ => return Err(ShortcutError::InvalidAccelerator(token.to_owned())),
        };
        Ok(key)
    }

    /// Accelerator token for this key.
    pub fn token(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
            Self::G => "G",
            Self::L => "L",
            Self::O => "O",
            Self::R => "R",
            Self::S => "S",
            Self::V => "V",
            Self::W => "W",
            Self::X => "X",
            Self::Digit1 => "1",
            Self::Digit2 => "2",
            Self::Digit3 => "3",
            Self::Digit4 => "4",
            Self::F2 => "F2",
            Self::Delete => "Del",
            Self::Backspace => "Backspace",
            Self::Enter => "Enter",
            Self::Escape => "Esc",
            Self::Space => "Space",
            Self::Tab => "Tab",
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Left => "Left",
            Self::Right => "Right",
            Self::Home => "Home",
            Self::End => "End",
            Self::PageUp => "PageUp",
            Self::PageDown => "PageDown",
        }
    }
}

/// Modifier key state.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub struct Modifiers {
    /// Control key.
    pub ctrl: bool,
    /// Shift key.
    pub shift: bool,
    /// Alt/Option key.
    pub alt: bool,
    /// Cmd/Windows key.
    pub meta: bool,
}

impl Modifiers {
    /// No modifiers.
    pub const NONE: Self = Self {
        ctrl: false,
        shift: false,
        alt: false,
        meta: false,
    };
    /// Control only.
    pub const CTRL: Self = Self {
        ctrl: true,
        ..Self::NONE
    };
    /// Control and Shift.
    pub const CTRL_SHIFT: Self = Self {
        ctrl: true,
        shift: true,
        ..Self::NONE
    };
    /// Alt only.
    pub const ALT: Self = Self {
        alt: true,
        ..Self::NONE
    };
    /// Meta/Cmd only.
    pub const META: Self = Self {
        meta: true,
        ..Self::NONE
    };
    /// Meta and Shift.
    pub const META_SHIFT: Self = Self {
        meta: true,
        shift: true,
        ..Self::NONE
    };

    /// True when no modifier is held.
    pub fn is_empty(self) -> bool {
        !self.ctrl && !self.shift && !self.alt && !self.meta
    }
}

/// Key with modifiers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct KeyChord {
    /// Base key.
    pub key: Key,
    /// Held modifiers.
    pub mods: Modifiers,
}

impl KeyChord {
    /// Creates a chord.
    pub const fn new(key: Key, mods: Modifiers) -> Self {
        Self { key, mods }
    }

    /// Parses an accelerator string such as `Ctrl+Shift+V` or `Alt+Up`.
    pub fn parse(text: &str) -> Result<Self, ShortcutError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(ShortcutError::InvalidAccelerator(text.to_owned()));
        }
        let parts: Vec<&str> = trimmed.split('+').map(str::trim).collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err(ShortcutError::InvalidAccelerator(text.to_owned()));
        }
        let (key_token, mod_tokens) = parts.split_last().expect("non-empty parts");
        let key = Key::parse(key_token)?;
        let mut mods = Modifiers::NONE;
        for token in mod_tokens {
            match token.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => mods.ctrl = true,
                "shift" => mods.shift = true,
                "alt" | "option" => mods.alt = true,
                "cmd" | "command" | "meta" | "super" | "win" => mods.meta = true,
                _ => return Err(ShortcutError::InvalidAccelerator(text.to_owned())),
            }
        }
        Ok(Self { key, mods })
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mods.ctrl {
            f.write_str("Ctrl+")?;
        }
        if self.mods.shift {
            f.write_str("Shift+")?;
        }
        if self.mods.alt {
            f.write_str("Alt+")?;
        }
        if self.mods.meta {
            f.write_str("Meta+")?;
        }
        f.write_str(self.key.token())
    }
}

/// Action triggered by a shortcut or menu item.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutAction {
    /// Open the Add Links dialog.
    AddLinks,
    /// Open the Add Container dialog.
    AddContainer,
    /// Paste links from the clipboard.
    PasteLinks,
    /// Paste links with deep decrypt.
    PasteLinksDeep,
    /// Focus the table search field.
    FocusSearch,
    /// Inline rename of the selected node.
    Rename,
    /// Delete selected links.
    Delete,
    /// Delete final-selection paths.
    DeleteFinal,
    /// Delete final-selection paths (shift variant).
    DeleteFinalShift,
    /// Select all visible rows.
    SelectAll,
    /// Copy selected rows.
    Copy,
    /// Cut selected rows.
    Cut,
    /// Move rows up.
    MoveUp,
    /// Move rows down.
    MoveDown,
    /// Move rows to top.
    MoveTop,
    /// Move rows to bottom.
    MoveBottom,
    /// Next tab.
    NextTab,
    /// Previous tab.
    PrevTab,
    /// Close the tab or window per close action.
    CloseTab,
    /// Close popup or clear the search field.
    Escape,
    /// Toggle highlighted quick filter or enabled checkbox.
    Space,
    /// Reset main window geometry to 800x600 centered.
    ResetWindowGeometry,
    /// Accept dialog default or commit edit.
    Enter,
    /// Select the row above.
    SelectUp,
    /// Select the row below.
    SelectDown,
    /// Select one page up.
    SelectPageUp,
    /// Select one page down.
    SelectPageDown,
    /// Select the first row.
    SelectHome,
    /// Select the last row.
    SelectEnd,
    /// Switch to tab by one-based index.
    SelectTab(u8),
    /// Remove selected search history entry.
    DeleteHistoryEntry,
    /// Rotate captcha image right.
    CaptchaRotateRight,
    /// Rotate captcha image left.
    CaptchaRotateLeft,
    /// Toggle captcha greyscale.
    CaptchaGreyscale,
    /// Remove last placed captcha click.
    CaptchaRemoveClick,
}

impl ShortcutAction {
    /// Default keymap context for an action without an existing binding.
    pub fn default_context(self) -> ShortcutContext {
        match self {
            Self::Rename
            | Self::Delete
            | Self::DeleteFinal
            | Self::DeleteFinalShift
            | Self::SelectAll
            | Self::Copy
            | Self::Cut
            | Self::MoveUp
            | Self::MoveDown
            | Self::MoveTop
            | Self::MoveBottom
            | Self::Space
            | Self::SelectUp
            | Self::SelectDown
            | Self::SelectPageUp
            | Self::SelectPageDown
            | Self::SelectHome
            | Self::SelectEnd => ShortcutContext::Table,
            Self::DeleteHistoryEntry => ShortcutContext::Search,
            Self::CaptchaRotateRight | Self::CaptchaRotateLeft | Self::CaptchaGreyscale => {
                ShortcutContext::CaptchaImage
            }
            Self::CaptchaRemoveClick => ShortcutContext::CaptchaMultiClick,
            _ => ShortcutContext::Global,
        }
    }

    /// `rd-i18n` key describing the action in menus.
    pub fn description_key(self) -> &'static str {
        match self {
            Self::AddLinks => "action.add_links",
            Self::AddContainer => "action.add_container",
            Self::PasteLinks | Self::PasteLinksDeep => "action.paste_links",
            Self::FocusSearch => "action.search",
            Self::Rename => "action.rename",
            Self::Delete | Self::DeleteFinal | Self::DeleteFinalShift => "action.delete",
            Self::SelectAll => "action.select_all",
            Self::Copy => "action.copy",
            Self::Cut => "action.cut",
            Self::MoveUp => "action.move_up",
            Self::MoveDown => "action.move_down",
            Self::MoveTop => "action.move_top",
            Self::MoveBottom => "action.move_bottom",
            Self::NextTab => "action.next_tab",
            Self::PrevTab => "action.prev_tab",
            Self::CloseTab => "action.close_tab",
            Self::Escape => "action.escape",
            Self::Space => "action.toggle_enabled",
            Self::ResetWindowGeometry => "action.reset_window",
            Self::Enter => "action.accept",
            Self::SelectUp => "action.select_up",
            Self::SelectDown => "action.select_down",
            Self::SelectPageUp => "action.select_page_up",
            Self::SelectPageDown => "action.select_page_down",
            Self::SelectHome => "action.select_home",
            Self::SelectEnd => "action.select_end",
            Self::SelectTab(_) => "action.select_tab",
            Self::DeleteHistoryEntry => "action.delete_history_entry",
            Self::CaptchaRotateRight => "action.rotate_right",
            Self::CaptchaRotateLeft => "action.rotate_left",
            Self::CaptchaGreyscale => "action.greyscale",
            Self::CaptchaRemoveClick => "action.remove_click",
        }
    }
}

/// Context in which a binding is valid.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortcutContext {
    /// Applies whenever no text field is focused.
    Global,
    /// Download/linkgrabber table focused.
    Table,
    /// Search field focused.
    Search,
    /// Captcha image dialog with image focus.
    CaptchaImage,
    /// Multi-click captcha dialog with image focus.
    CaptchaMultiClick,
}

/// Keyboard focus owner; shortcuts are inert while text input is focused,
/// except the captcha image contexts.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum FocusTarget {
    /// No focusable view focused.
    #[default]
    None,
    /// A table or list has focus.
    Table,
    /// Search field has focus (only search-specific keys active).
    SearchField,
    /// Free-form text input has focus; all shortcuts inert.
    TextInput,
    /// Captcha image dialog has focus on the image.
    CaptchaImage,
    /// Multi-click captcha dialog has focus on the image.
    CaptchaMultiClick,
}

fn focus_allows(context: ShortcutContext, focus: FocusTarget) -> bool {
    match focus {
        FocusTarget::TextInput => false,
        FocusTarget::SearchField => context == ShortcutContext::Search,
        FocusTarget::CaptchaImage => {
            matches!(
                context,
                ShortcutContext::Global | ShortcutContext::CaptchaImage
            )
        }
        FocusTarget::CaptchaMultiClick => {
            matches!(
                context,
                ShortcutContext::Global | ShortcutContext::CaptchaMultiClick
            )
        }
        FocusTarget::Table => {
            matches!(context, ShortcutContext::Global | ShortcutContext::Table)
        }
        FocusTarget::None => context == ShortcutContext::Global,
    }
}

/// One keymap row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutBinding {
    /// Action bound to the chord.
    pub action: ShortcutAction,
    /// Chord that triggers the action.
    pub chord: KeyChord,
    /// Context in which the binding is active.
    pub context: ShortcutContext,
    /// `rd-i18n` description key.
    pub description_key: &'static str,
    /// False when the user disabled the shortcut.
    pub enabled: bool,
}

/// Platform family for default accelerators.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Platform {
    /// Windows and Linux defaults.
    #[default]
    WindowsLinux,
    /// macOS defaults with Cmd variants.
    MacOs,
}

impl Platform {
    /// Compile-time host platform.
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::WindowsLinux
        }
    }
}

/// User override for one action; `None` disables the shortcut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortcutOverride {
    /// Overridden action.
    pub action: ShortcutAction,
    /// New chord; `None` disables the action.
    pub chord: Option<KeyChord>,
}

/// Shortcut validation errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShortcutError {
    /// Two enabled bindings in the same context use the same chord.
    #[error(
        "shortcut {chord} is already bound to {first:?} in {context:?}; cannot bind {second:?}"
    )]
    Duplicate {
        /// Conflicting chord.
        chord: KeyChord,
        /// Context of the conflict.
        context: ShortcutContext,
        /// Existing action.
        first: ShortcutAction,
        /// Rejected action.
        second: ShortcutAction,
    },
    /// Accelerator string could not be parsed.
    #[error("invalid accelerator: {0}")]
    InvalidAccelerator(String),
}

/// Cross-context conflict (allowed, reported as a warning).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictWarning {
    /// Shared chord.
    pub chord: KeyChord,
    /// First action.
    pub first: ShortcutAction,
    /// First context.
    pub first_context: ShortcutContext,
    /// Second action.
    pub second: ShortcutAction,
    /// Second context.
    pub second_context: ShortcutContext,
}

/// Keymap table with default bindings and user overrides.
#[derive(Clone, Debug)]
pub struct ShortcutTable {
    platform: Platform,
    bindings: Vec<ShortcutBinding>,
}

impl ShortcutTable {
    /// Builds the documented default shortcuts for `platform`.
    pub fn default_for(platform: Platform) -> Self {
        use Key::*;
        use Modifiers as M;
        let mut bindings = Vec::new();
        let mut add =
            |action: ShortcutAction, key: Key, mods: Modifiers, context: ShortcutContext| {
                bindings.push(ShortcutBinding {
                    action,
                    chord: KeyChord::new(key, mods),
                    context,
                    description_key: action.description_key(),
                    enabled: true,
                });
            };
        // Global shortcuts.
        add(
            ShortcutAction::AddLinks,
            L,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::AddContainer,
            O,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::PasteLinks,
            V,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::PasteLinksDeep,
            V,
            M::CTRL_SHIFT,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::FocusSearch,
            F,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::NextTab,
            Tab,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::PrevTab,
            Tab,
            M::CTRL_SHIFT,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::CloseTab,
            W,
            M::CTRL,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::Escape,
            Escape,
            M::NONE,
            ShortcutContext::Global,
        );
        add(
            ShortcutAction::Enter,
            Enter,
            M::NONE,
            ShortcutContext::Global,
        );
        for (index, key) in [(1u8, Digit1), (2, Digit2), (3, Digit3), (4, Digit4)] {
            add(
                ShortcutAction::SelectTab(index),
                key,
                M::CTRL,
                ShortcutContext::Global,
            );
        }
        // Table shortcuts.
        add(ShortcutAction::Rename, F2, M::NONE, ShortcutContext::Table);
        add(
            ShortcutAction::Delete,
            Delete,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::DeleteFinal,
            Delete,
            M::CTRL,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::DeleteFinalShift,
            Delete,
            M::CTRL_SHIFT,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectAll,
            A,
            M::CTRL,
            ShortcutContext::Table,
        );
        add(ShortcutAction::Copy, C, M::CTRL, ShortcutContext::Table);
        add(ShortcutAction::Cut, X, M::CTRL, ShortcutContext::Table);
        add(ShortcutAction::MoveUp, Up, M::ALT, ShortcutContext::Table);
        add(
            ShortcutAction::MoveDown,
            Down,
            M::ALT,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::MoveTop,
            Home,
            M::ALT,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::MoveBottom,
            End,
            M::ALT,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::Space,
            Space,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectUp,
            Up,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectDown,
            Down,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectHome,
            Home,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectEnd,
            End,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectPageUp,
            PageUp,
            M::NONE,
            ShortcutContext::Table,
        );
        add(
            ShortcutAction::SelectPageDown,
            PageDown,
            M::NONE,
            ShortcutContext::Table,
        );
        // Search field.
        add(
            ShortcutAction::DeleteHistoryEntry,
            Delete,
            M::NONE,
            ShortcutContext::Search,
        );
        // Captcha image dialog.
        add(
            ShortcutAction::CaptchaRotateRight,
            R,
            M::NONE,
            ShortcutContext::CaptchaImage,
        );
        add(
            ShortcutAction::CaptchaRotateRight,
            Right,
            M::NONE,
            ShortcutContext::CaptchaImage,
        );
        add(
            ShortcutAction::CaptchaRotateLeft,
            L,
            M::NONE,
            ShortcutContext::CaptchaImage,
        );
        add(
            ShortcutAction::CaptchaRotateLeft,
            Left,
            M::NONE,
            ShortcutContext::CaptchaImage,
        );
        add(
            ShortcutAction::CaptchaGreyscale,
            G,
            M::NONE,
            ShortcutContext::CaptchaImage,
        );
        // Multi-click captcha dialog shares rotate/greyscale and adds Del.
        add(
            ShortcutAction::CaptchaRotateRight,
            R,
            M::NONE,
            ShortcutContext::CaptchaMultiClick,
        );
        add(
            ShortcutAction::CaptchaRotateLeft,
            L,
            M::NONE,
            ShortcutContext::CaptchaMultiClick,
        );
        add(
            ShortcutAction::CaptchaGreyscale,
            G,
            M::NONE,
            ShortcutContext::CaptchaMultiClick,
        );
        add(
            ShortcutAction::CaptchaRemoveClick,
            Delete,
            M::NONE,
            ShortcutContext::CaptchaMultiClick,
        );
        if platform == Platform::MacOs {
            add(
                ShortcutAction::Delete,
                Backspace,
                M::META,
                ShortcutContext::Table,
            );
            add(
                ShortcutAction::ResetWindowGeometry,
                S,
                M::META_SHIFT,
                ShortcutContext::Global,
            );
        }
        Self { platform, bindings }
    }

    /// Host platform default table.
    pub fn host_default() -> Self {
        Self::default_for(Platform::current())
    }

    /// Platform this table was built for.
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// All bindings including disabled ones.
    pub fn bindings(&self) -> &[ShortcutBinding] {
        &self.bindings
    }

    /// Resolves a chord for the given focus. Text inputs are inert; captcha
    /// image dialogs keep their captcha keys active.
    pub fn resolve(&self, chord: KeyChord, focus: FocusTarget) -> Option<ShortcutAction> {
        self.bindings
            .iter()
            .find(|b| b.enabled && b.chord == chord && focus_allows(b.context, focus))
            .map(|b| b.action)
    }

    /// First enabled chord bound to `action`.
    pub fn chord_for(&self, action: ShortcutAction) -> Option<KeyChord> {
        self.bindings
            .iter()
            .find(|b| b.enabled && b.action == action)
            .map(|b| b.chord)
    }

    /// Rendered accelerator text for menus, e.g. `Ctrl+Shift+V`.
    pub fn display_for(&self, action: ShortcutAction) -> Option<String> {
        self.chord_for(action).map(|c| c.to_string())
    }

    /// Applies a user override, refusing duplicates within the same context.
    /// `chord: None` disables every binding of the action.
    pub fn set_binding(
        &mut self,
        action: ShortcutAction,
        chord: Option<KeyChord>,
    ) -> Result<(), ShortcutError> {
        let Some(chord) = chord else {
            for binding in &mut self.bindings {
                if binding.action == action {
                    binding.enabled = false;
                }
            }
            return Ok(());
        };
        let mut contexts: Vec<ShortcutContext> = self
            .bindings
            .iter()
            .filter(|b| b.action == action)
            .map(|b| b.context)
            .collect();
        if contexts.is_empty() {
            contexts.push(action.default_context());
        }
        for context in &contexts {
            if let Some(existing) = self.bindings.iter().find(|b| {
                b.enabled && b.action != action && b.context == *context && b.chord == chord
            }) {
                return Err(ShortcutError::Duplicate {
                    chord,
                    context: *context,
                    first: existing.action,
                    second: action,
                });
            }
        }
        let mut updated = false;
        for binding in &mut self.bindings {
            if binding.action == action {
                binding.chord = chord;
                binding.enabled = true;
                updated = true;
            }
        }
        if !updated {
            self.bindings.push(ShortcutBinding {
                action,
                chord,
                context: action.default_context(),
                description_key: action.description_key(),
                enabled: true,
            });
        }
        Ok(())
    }

    /// Cross-context duplicate chords (allowed, reported as warnings).
    pub fn warnings(&self) -> Vec<ConflictWarning> {
        let mut out = Vec::new();
        let active: Vec<&ShortcutBinding> = self.bindings.iter().filter(|b| b.enabled).collect();
        for (i, a) in active.iter().enumerate() {
            for b in active.iter().skip(i + 1) {
                if a.chord == b.chord && a.context != b.context && a.action != b.action {
                    out.push(ConflictWarning {
                        chord: a.chord,
                        first: a.action,
                        first_context: a.context,
                        second: b.action,
                        second_context: b.context,
                    });
                }
            }
        }
        out
    }
}

/// Applies overrides to `base`, validating conflicts.
pub fn validate_overrides(
    base: &ShortcutTable,
    overrides: &[ShortcutOverride],
) -> Result<ShortcutTable, ShortcutError> {
    let mut table = base.clone();
    for ov in overrides {
        table.set_binding(ov.action, ov.chord)?;
    }
    Ok(table)
}

/// Local UI actions not sent to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalAction {
    /// Open the Add Links dialog.
    OpenAddLinksDialog,
    /// Open the Add Container dialog.
    OpenAddContainerDialog,
    /// Focus the table search field.
    FocusSearch,
    /// Close popup first, clear search second.
    ClosePopupOrClearSearch,
    /// Switch active tab.
    SwitchTab(Tab),
    /// Close the window per configured close action.
    CloseWindow,
    /// Move table selection by rows.
    MoveSelection {
        /// Row delta.
        delta: isize,
        /// Extend selection (Shift).
        extend: bool,
    },
    /// Select all visible rows.
    SelectAll,
    /// Copy selection to clipboard.
    CopySelection,
    /// Cut selection to clipboard.
    CutSelection,
    /// Accept dialog default.
    AcceptDefault,
    /// Toggle enabled checkbox / quick filter row.
    ToggleEnabled,
    /// Begin inline rename on the selected node.
    BeginRename,
    /// Reset window geometry.
    ResetWindowGeometry,
}

/// Selection movement produced by a navigation shortcut when a viewport row
/// count is needed by the view (PageUp/PageDown) or an absolute edge is
/// requested (Home/End).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SelectionStep {
    /// Move the lead one page up.
    PageUp,
    /// Move the lead one page down.
    PageDown,
    /// Move the lead to the first visible row.
    First,
    /// Move the lead to the last visible row.
    Last,
}

/// Context used to map an action to a command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DispatchContext {
    /// Active tab.
    pub tab: Tab,
    /// Selected nodes.
    pub selection: Vec<NodeId>,
    /// Clipboard text for paste actions.
    pub clipboard_text: Option<String>,
    /// True when every selected node is currently enabled.
    pub selection_all_enabled: bool,
}

/// Result of dispatching a shortcut action.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DispatchOutput {
    /// Backend mutation, when the action has one.
    pub command: Option<UiCommand>,
    /// Local UI behavior.
    pub local: Option<LocalAction>,
    /// Viewport-dependent selection movement (PageUp/PageDown/Home/End).
    pub selection_step: Option<SelectionStep>,
}

impl DispatchOutput {
    fn local(local: LocalAction) -> Self {
        Self {
            command: None,
            local: Some(local),
            selection_step: None,
        }
    }

    fn command(command: UiCommand) -> Self {
        Self {
            command: Some(command),
            local: None,
            selection_step: None,
        }
    }

    fn selection_step(selection_step: SelectionStep) -> Self {
        Self {
            command: None,
            local: None,
            selection_step: Some(selection_step),
        }
    }
}

/// Maps a resolved shortcut action to a [`UiCommand`] and/or local UI action.
pub fn dispatch_action(action: ShortcutAction, ctx: &DispatchContext) -> DispatchOutput {
    let nodes = ctx.selection.clone();
    let has_selection = !nodes.is_empty();
    match action {
        ShortcutAction::AddLinks => DispatchOutput::local(LocalAction::OpenAddLinksDialog),
        ShortcutAction::AddContainer => DispatchOutput::local(LocalAction::OpenAddContainerDialog),
        ShortcutAction::PasteLinks | ShortcutAction::PasteLinksDeep => {
            match ctx
                .clipboard_text
                .as_deref()
                .filter(|t| !t.trim().is_empty())
            {
                Some(text) => DispatchOutput::command(UiCommand::PasteLinks {
                    text: text.to_owned(),
                    deep_decrypt: action == ShortcutAction::PasteLinksDeep,
                }),
                None => DispatchOutput::default(),
            }
        }
        ShortcutAction::FocusSearch => DispatchOutput::local(LocalAction::FocusSearch),
        ShortcutAction::Rename => {
            if has_selection {
                DispatchOutput::local(LocalAction::BeginRename)
            } else {
                DispatchOutput::default()
            }
        }
        ShortcutAction::Delete => {
            if has_selection {
                DispatchOutput::command(UiCommand::DeleteSelection {
                    nodes,
                    delete_files: false,
                    final_selection: false,
                })
            } else {
                DispatchOutput::default()
            }
        }
        ShortcutAction::DeleteFinal | ShortcutAction::DeleteFinalShift => {
            if has_selection {
                DispatchOutput::command(UiCommand::DeleteSelection {
                    nodes,
                    delete_files: true,
                    final_selection: true,
                })
            } else {
                DispatchOutput::default()
            }
        }
        ShortcutAction::SelectAll => DispatchOutput::local(LocalAction::SelectAll),
        ShortcutAction::Copy => DispatchOutput::local(LocalAction::CopySelection),
        ShortcutAction::Cut => DispatchOutput::local(LocalAction::CutSelection),
        ShortcutAction::MoveUp
        | ShortcutAction::MoveDown
        | ShortcutAction::MoveTop
        | ShortcutAction::MoveBottom => {
            if !has_selection {
                return DispatchOutput::default();
            }
            let delta = match action {
                ShortcutAction::MoveUp => MoveDelta::Up,
                ShortcutAction::MoveDown => MoveDelta::Down,
                ShortcutAction::MoveTop => MoveDelta::Top,
                _ => MoveDelta::Bottom,
            };
            DispatchOutput::command(UiCommand::MoveRows { nodes, delta })
        }
        ShortcutAction::NextTab => DispatchOutput::local(LocalAction::SwitchTab(ctx.tab.next())),
        ShortcutAction::PrevTab => {
            DispatchOutput::local(LocalAction::SwitchTab(ctx.tab.previous()))
        }
        ShortcutAction::CloseTab => DispatchOutput::local(LocalAction::CloseWindow),
        ShortcutAction::Escape => DispatchOutput::local(LocalAction::ClosePopupOrClearSearch),
        ShortcutAction::Space => {
            if has_selection {
                DispatchOutput::command(UiCommand::SetEnabled {
                    nodes,
                    enabled: !ctx.selection_all_enabled,
                })
            } else {
                DispatchOutput::local(LocalAction::ToggleEnabled)
            }
        }
        ShortcutAction::ResetWindowGeometry => {
            DispatchOutput::local(LocalAction::ResetWindowGeometry)
        }
        ShortcutAction::Enter => DispatchOutput::local(LocalAction::AcceptDefault),
        ShortcutAction::SelectUp => DispatchOutput::local(LocalAction::MoveSelection {
            delta: -1,
            extend: false,
        }),
        ShortcutAction::SelectDown => DispatchOutput::local(LocalAction::MoveSelection {
            delta: 1,
            extend: false,
        }),
        ShortcutAction::SelectPageUp => DispatchOutput::selection_step(SelectionStep::PageUp),
        ShortcutAction::SelectPageDown => DispatchOutput::selection_step(SelectionStep::PageDown),
        ShortcutAction::SelectHome => DispatchOutput::selection_step(SelectionStep::First),
        ShortcutAction::SelectEnd => DispatchOutput::selection_step(SelectionStep::Last),
        ShortcutAction::SelectTab(index) => {
            if (1..=4).contains(&index) {
                DispatchOutput::local(LocalAction::SwitchTab(Tab::from_index(index as usize - 1)))
            } else {
                DispatchOutput::default()
            }
        }
        ShortcutAction::DeleteHistoryEntry
        | ShortcutAction::CaptchaRotateRight
        | ShortcutAction::CaptchaRotateLeft
        | ShortcutAction::CaptchaGreyscale
        | ShortcutAction::CaptchaRemoveClick => DispatchOutput::default(),
    }
}

/// Resolves a chord and dispatches the resulting action.
pub fn handle_chord(
    table: &ShortcutTable,
    chord: KeyChord,
    focus: FocusTarget,
    ctx: &DispatchContext,
) -> Option<DispatchOutput> {
    let action = table.resolve(chord, focus)?;
    let output = dispatch_action(action, ctx);
    if output.command.is_none() && output.local.is_none() && output.selection_step.is_none() {
        None
    } else {
        Some(output)
    }
}

/// Dialog id used for the "do not ask again" delete confirmation flag.
pub const CONFIRM_DELETE_DIALOG_ID: &str = "confirm_delete_links";

/// True when the user disabled the delete confirmation prompt via
/// `gui.dont_show_again` (object map or id array keyed by dialog id).
pub fn delete_confirm_dismissed(state: &AppState) -> bool {
    match state.config_value("gui", "dont_show_again") {
        Some(serde_json::Value::Object(map)) => map
            .get(CONFIRM_DELETE_DIALOG_ID)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .any(|v| v.as_str() == Some(CONFIRM_DELETE_DIALOG_ID)),
        _ => false,
    }
}

/// True when a delete shortcut should open the confirmation dialog.
pub fn delete_confirmation_required(state: &AppState, action: ShortcutAction) -> bool {
    matches!(
        action,
        ShortcutAction::Delete | ShortcutAction::DeleteFinal | ShortcutAction::DeleteFinalShift
    ) && !delete_confirm_dismissed(state)
}

/// Validates a chart of accelerator strings for duplicate chords in one context.
pub fn validate_accelerators(
    entries: &[(ShortcutAction, ShortcutContext, String)],
) -> Result<Vec<KeyChord>, ShortcutError> {
    let mut seen: HashSet<(ShortcutContext, KeyChord)> = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for (action, context, text) in entries {
        let chord = KeyChord::parse(text)?;
        if !seen.insert((*context, chord)) {
            return Err(ShortcutError::Duplicate {
                chord,
                context: *context,
                first: *action,
                second: *action,
            });
        }
        out.push(chord);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_table_has_documented_shortcuts() {
        let table = ShortcutTable::default_for(Platform::WindowsLinux);
        let ctrl_l = KeyChord::new(Key::L, Modifiers::CTRL);
        assert_eq!(
            table.resolve(ctrl_l, FocusTarget::Table),
            Some(ShortcutAction::AddLinks)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::V, Modifiers::CTRL_SHIFT),
                FocusTarget::Table
            ),
            Some(ShortcutAction::PasteLinksDeep)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::F, Modifiers::CTRL), FocusTarget::None),
            Some(ShortcutAction::FocusSearch)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::F2, Modifiers::NONE), FocusTarget::Table),
            Some(ShortcutAction::Rename)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Delete, Modifiers::NONE),
                FocusTarget::Table
            ),
            Some(ShortcutAction::Delete)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::Up, Modifiers::ALT), FocusTarget::Table),
            Some(ShortcutAction::MoveUp)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::Home, Modifiers::ALT), FocusTarget::Table),
            Some(ShortcutAction::MoveTop)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::Tab, Modifiers::CTRL), FocusTarget::None),
            Some(ShortcutAction::NextTab)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Digit3, Modifiers::CTRL),
                FocusTarget::Table
            ),
            Some(ShortcutAction::SelectTab(3))
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Escape, Modifiers::NONE),
                FocusTarget::Table
            ),
            Some(ShortcutAction::Escape)
        );
        // Captcha keys are bound in captcha context only.
        let r = KeyChord::new(Key::R, Modifiers::NONE);
        assert_eq!(
            table.resolve(r, FocusTarget::CaptchaImage),
            Some(ShortcutAction::CaptchaRotateRight)
        );
        assert_eq!(
            table.resolve(r, FocusTarget::CaptchaMultiClick),
            Some(ShortcutAction::CaptchaRotateRight)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Left, Modifiers::NONE),
                FocusTarget::CaptchaImage
            ),
            Some(ShortcutAction::CaptchaRotateLeft)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::G, Modifiers::NONE),
                FocusTarget::CaptchaImage
            ),
            Some(ShortcutAction::CaptchaGreyscale)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Delete, Modifiers::NONE),
                FocusTarget::CaptchaMultiClick
            ),
            Some(ShortcutAction::CaptchaRemoveClick)
        );
        assert!(table.display_for(ShortcutAction::PasteLinksDeep).is_some());
    }

    #[test]
    fn mac_table_has_cmd_backspace_and_reset() {
        let table = ShortcutTable::default_for(Platform::MacOs);
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Backspace, Modifiers::META),
                FocusTarget::Table
            ),
            Some(ShortcutAction::Delete)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::S, Modifiers::META_SHIFT),
                FocusTarget::None
            ),
            Some(ShortcutAction::ResetWindowGeometry)
        );
        let win = ShortcutTable::default_for(Platform::WindowsLinux);
        assert_eq!(
            win.resolve(
                KeyChord::new(Key::Backspace, Modifiers::META),
                FocusTarget::Table
            ),
            None
        );
    }

    #[test]
    fn shortcuts_are_inert_while_text_input_focused() {
        let table = ShortcutTable::host_default();
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::L, Modifiers::CTRL),
                FocusTarget::TextInput
            ),
            None
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::R, Modifiers::NONE),
                FocusTarget::TextInput
            ),
            None
        );
        // In the captcha dialog, image focus keeps captcha keys active, but the
        // answer text field keeps all shortcuts inert.
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::R, Modifiers::NONE),
                FocusTarget::CaptchaImage
            ),
            Some(ShortcutAction::CaptchaRotateRight)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::R, Modifiers::NONE),
                FocusTarget::TextInput
            ),
            None
        );
        // Search field only activates search-specific context keys.
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Delete, Modifiers::NONE),
                FocusTarget::SearchField
            ),
            Some(ShortcutAction::DeleteHistoryEntry)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::A, Modifiers::CTRL),
                FocusTarget::SearchField
            ),
            None
        );
    }

    #[test]
    fn accelerator_parse_and_display_roundtrip() {
        for text in [
            "Ctrl+L",
            "Ctrl+Shift+V",
            "Alt+Up",
            "Alt+Home",
            "Del",
            "F2",
            "Ctrl+Tab",
            "Meta+Backspace",
            "Ctrl+1",
        ] {
            let chord = KeyChord::parse(text).unwrap();
            let rendered = chord.to_string();
            let reparsed = KeyChord::parse(&rendered).unwrap();
            assert_eq!(chord, reparsed, "{text} -> {rendered}");
        }
        assert!(KeyChord::parse("").is_err());
        assert!(KeyChord::parse("Ctrl+").is_err());
        assert!(KeyChord::parse("Hyper+L").is_err());
        assert!(KeyChord::parse("Ctrl+NotAKey").is_err());
        assert_eq!(
            KeyChord::parse("ctrl+shift+v").unwrap(),
            KeyChord::new(Key::V, Modifiers::CTRL_SHIFT)
        );
    }

    #[test]
    fn overrides_refuse_same_context_duplicates_and_warn_across_contexts() {
        let base = ShortcutTable::default_for(Platform::WindowsLinux);
        // Within Table context: Ctrl+A already bound to SelectAll.
        let err = validate_overrides(
            &base,
            &[ShortcutOverride {
                action: ShortcutAction::MoveUp,
                chord: Some(KeyChord::new(Key::A, Modifiers::CTRL)),
            }],
        );
        assert!(matches!(err, Err(ShortcutError::Duplicate { .. })));

        // Across contexts: Delete is Table, F2... use CaptchaImage R chord
        // Ctrl+L for AddLinks in Global vs Table rename override Ctrl+L:
        // Global and Table allow cross-context conflicts with a warning.
        let table = validate_overrides(
            &base,
            &[ShortcutOverride {
                action: ShortcutAction::Rename,
                chord: Some(KeyChord::new(Key::L, Modifiers::CTRL)),
            }],
        )
        .expect("cross-context conflict allowed");
        let warnings = table.warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.chord == KeyChord::new(Key::L, Modifiers::CTRL)),
            "expected warning: {warnings:?}"
        );

        // Disabling a shortcut removes its resolution.
        let disabled = validate_overrides(
            &base,
            &[ShortcutOverride {
                action: ShortcutAction::AddLinks,
                chord: None,
            }],
        )
        .unwrap();
        assert_eq!(
            disabled.resolve(KeyChord::new(Key::L, Modifiers::CTRL), FocusTarget::Table),
            None
        );
    }

    #[test]
    fn dispatch_maps_actions_to_commands() {
        let ctx = DispatchContext {
            tab: Tab::Downloads,
            selection: vec![NodeId::Link(rd_core::LinkId(10))],
            clipboard_text: Some("https://example.com/a.bin".into()),
            selection_all_enabled: true,
        };
        let out = dispatch_action(ShortcutAction::Delete, &ctx);
        assert!(matches!(
            out.command,
            Some(UiCommand::DeleteSelection {
                final_selection: false,
                delete_files: false,
                ..
            })
        ));
        let out = dispatch_action(ShortcutAction::DeleteFinal, &ctx);
        assert!(matches!(
            out.command,
            Some(UiCommand::DeleteSelection {
                final_selection: true,
                delete_files: true,
                ..
            })
        ));
        let out = dispatch_action(ShortcutAction::PasteLinksDeep, &ctx);
        assert_eq!(
            out.command,
            Some(UiCommand::PasteLinks {
                text: "https://example.com/a.bin".into(),
                deep_decrypt: true
            })
        );
        let out = dispatch_action(ShortcutAction::Space, &ctx);
        assert_eq!(
            out.command,
            Some(UiCommand::SetEnabled {
                nodes: ctx.selection.clone(),
                enabled: false
            })
        );
        let out = dispatch_action(ShortcutAction::MoveTop, &ctx);
        assert_eq!(
            out.command,
            Some(UiCommand::MoveRows {
                nodes: ctx.selection.clone(),
                delta: MoveDelta::Top
            })
        );
        let out = dispatch_action(ShortcutAction::NextTab, &ctx);
        assert_eq!(out.local, Some(LocalAction::SwitchTab(Tab::Linkgrabber)));
        let out = dispatch_action(ShortcutAction::SelectTab(4), &ctx);
        assert_eq!(out.local, Some(LocalAction::SwitchTab(Tab::MyJd)));
        assert_eq!(
            dispatch_action(ShortcutAction::AddLinks, &ctx).local,
            Some(LocalAction::OpenAddLinksDialog)
        );
        let empty = DispatchContext::default();
        assert_eq!(
            dispatch_action(ShortcutAction::Delete, &empty),
            DispatchOutput::default()
        );
        assert_eq!(
            dispatch_action(ShortcutAction::PasteLinks, &empty),
            DispatchOutput::default()
        );
    }

    #[test]
    fn handle_chord_respects_focus() {
        let table = ShortcutTable::default_for(Platform::WindowsLinux);
        let ctx = DispatchContext::default();
        let chord = KeyChord::new(Key::L, Modifiers::CTRL);
        assert_eq!(
            handle_chord(&table, chord, FocusTarget::Table, &ctx).map(|o| o.local),
            Some(Some(LocalAction::OpenAddLinksDialog))
        );
        assert!(handle_chord(&table, chord, FocusTarget::TextInput, &ctx).is_none());
    }

    #[test]
    fn accelerator_table_validation() {
        let entries = vec![
            (
                ShortcutAction::Delete,
                ShortcutContext::Table,
                "Del".to_owned(),
            ),
            (
                ShortcutAction::Rename,
                ShortcutContext::Table,
                "Del".to_owned(),
            ),
        ];
        assert!(matches!(
            validate_accelerators(&entries),
            Err(ShortcutError::Duplicate { .. })
        ));
    }

    #[test]
    fn page_home_end_and_enter_bindings_dispatch() {
        let table = ShortcutTable::default_for(Platform::WindowsLinux);
        let ctx = DispatchContext::default();
        let step = |key: Key| {
            handle_chord(
                &table,
                KeyChord::new(key, Modifiers::NONE),
                FocusTarget::Table,
                &ctx,
            )
            .and_then(|out| out.selection_step)
        };
        assert_eq!(step(Key::PageUp), Some(SelectionStep::PageUp));
        assert_eq!(step(Key::PageDown), Some(SelectionStep::PageDown));
        assert_eq!(step(Key::Home), Some(SelectionStep::First));
        assert_eq!(step(Key::End), Some(SelectionStep::Last));
        // Alt+Home/End remain reorder actions, not selection edges.
        assert_eq!(
            table.resolve(KeyChord::new(Key::Home, Modifiers::ALT), FocusTarget::Table),
            Some(ShortcutAction::MoveTop)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::End, Modifiers::ALT), FocusTarget::Table),
            Some(ShortcutAction::MoveBottom)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::PageUp, Modifiers::NONE),
                FocusTarget::TextInput
            ),
            None
        );
        // Enter keeps its global accept binding and dispatches locally.
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Enter, Modifiers::NONE),
                FocusTarget::Table
            ),
            Some(ShortcutAction::Enter)
        );
        let out = dispatch_action(ShortcutAction::Enter, &ctx);
        assert_eq!(out.local, Some(LocalAction::AcceptDefault));
        assert_eq!(
            KeyChord::parse("PageUp").unwrap(),
            KeyChord::new(Key::PageUp, Modifiers::NONE)
        );
        assert_eq!(
            KeyChord::parse("Ctrl+PgDn").unwrap(),
            KeyChord::new(Key::PageDown, Modifiers::CTRL)
        );
    }

    #[test]
    fn delete_variants_and_alt_reorder_map() {
        let table = ShortcutTable::default_for(Platform::WindowsLinux);
        let table_focus = FocusTarget::Table;
        assert_eq!(
            table.resolve(KeyChord::new(Key::Delete, Modifiers::NONE), table_focus),
            Some(ShortcutAction::Delete)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::Delete, Modifiers::CTRL), table_focus),
            Some(ShortcutAction::DeleteFinal)
        );
        assert_eq!(
            table.resolve(
                KeyChord::new(Key::Delete, Modifiers::CTRL_SHIFT),
                table_focus
            ),
            Some(ShortcutAction::DeleteFinalShift)
        );
        assert_eq!(
            table.resolve(KeyChord::new(Key::Down, Modifiers::ALT), table_focus),
            Some(ShortcutAction::MoveDown)
        );
        let ctx = DispatchContext {
            selection: vec![NodeId::Link(rd_core::LinkId(1))],
            ..DispatchContext::default()
        };
        assert_eq!(
            dispatch_action(ShortcutAction::DeleteFinalShift, &ctx).command,
            Some(UiCommand::DeleteSelection {
                nodes: ctx.selection.clone(),
                delete_files: true,
                final_selection: true,
            })
        );
        assert_eq!(
            dispatch_action(ShortcutAction::MoveBottom, &ctx).command,
            Some(UiCommand::MoveRows {
                nodes: ctx.selection.clone(),
                delta: MoveDelta::Bottom,
            })
        );
    }

    #[test]
    fn delete_confirmation_gate_reads_dont_show_again() {
        let state = AppState::empty();
        assert!(delete_confirmation_required(&state, ShortcutAction::Delete));
        assert!(delete_confirmation_required(
            &state,
            ShortcutAction::DeleteFinal
        ));
        assert!(!delete_confirmation_required(&state, ShortcutAction::Copy));
        let mut dismissed = AppState::empty();
        dismissed.config.insert(
            "gui.dont_show_again".into(),
            serde_json::json!({ CONFIRM_DELETE_DIALOG_ID: true }),
        );
        assert!(!delete_confirmation_required(
            &dismissed,
            ShortcutAction::Delete
        ));
        assert!(delete_confirm_dismissed(&dismissed));
        let mut array = AppState::empty();
        array.config.insert(
            "gui.dont_show_again".into(),
            serde_json::json!([CONFIRM_DELETE_DIALOG_ID]),
        );
        assert!(!delete_confirmation_required(
            &array,
            ShortcutAction::DeleteFinalShift
        ));
        let mut other = AppState::empty();
        other.config.insert(
            "gui.dont_show_again".into(),
            serde_json::json!({ "other_dialog": true }),
        );
        assert!(delete_confirmation_required(&other, ShortcutAction::Delete));
    }
}
