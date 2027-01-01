//! Theme model mapped from `rd-theme` tokens and the persisted GUI config.

use rd_theme::{IconSet, ThemeTokens, ThemeVariant};

use crate::state::AppState;

/// Active UI theme: color tokens plus icon set identity (doc 16 §7.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiTheme {
    /// Light or dark variant.
    pub variant: ThemeVariant,
    /// Resolved color tokens.
    pub tokens: ThemeTokens,
    /// Active icon set.
    pub icon_set: IconSet,
}

impl Default for UiTheme {
    fn default() -> Self {
        Self::light()
    }
}

impl UiTheme {
    /// Light theme with the standard icon set.
    pub fn light() -> Self {
        Self {
            variant: ThemeVariant::Light,
            tokens: ThemeTokens::light(),
            icon_set: IconSet::Standard,
        }
    }

    /// Dark theme with the standard icon set.
    pub fn dark() -> Self {
        Self {
            variant: ThemeVariant::Dark,
            tokens: ThemeTokens::dark(),
            icon_set: IconSet::Standard,
        }
    }

    /// Resolves the theme from `cfg/gui.json` values in the snapshot.
    ///
    /// Missing values follow the light default; explicit `"dark"` selects the
    /// dark token set, unknown icon sets fall back to `standard` via `rd-theme`.
    pub fn from_state(state: &AppState) -> Self {
        let dark = state
            .config_value("gui", "theme")
            .and_then(|v| v.as_str())
            .is_some_and(|v| v.eq_ignore_ascii_case("dark"));
        let icon_set = state
            .config_value("gui", "icon_set")
            .and_then(|v| v.as_str())
            .map(IconSet::from_id)
            .unwrap_or(IconSet::Standard);
        let variant = if dark {
            ThemeVariant::Dark
        } else {
            ThemeVariant::Light
        };
        let mut theme = if dark { Self::dark() } else { Self::light() };
        theme.icon_set = icon_set;
        theme.tokens = ThemeTokens::for_variant(variant);
        theme
    }

    /// Minimum contrast of `fg` on `surface`; doc 16 §7.9 requires >= 4.5.
    pub fn fg_on_surface_contrast(&self) -> f64 {
        self.tokens.fg_on_surface_contrast()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_variants_meet_text_contrast() {
        assert!(UiTheme::light().fg_on_surface_contrast() >= 4.5);
        assert!(UiTheme::dark().fg_on_surface_contrast() >= 4.5);
    }

    #[test]
    fn theme_resolves_from_gui_config() {
        let mut state = AppState::empty();
        assert_eq!(UiTheme::from_state(&state).variant, ThemeVariant::Light);
        state
            .config
            .insert("gui.theme".into(), serde_json::json!("dark"));
        state
            .config
            .insert("gui.icon_set".into(), serde_json::json!("flat"));
        let theme = UiTheme::from_state(&state);
        assert_eq!(theme.variant, ThemeVariant::Dark);
        assert_eq!(theme.icon_set, IconSet::Flat);
        assert_eq!(theme.tokens, ThemeTokens::dark());
        state
            .config
            .insert("gui.icon_set".into(), serde_json::json!("unknown"));
        assert_eq!(UiTheme::from_state(&state).icon_set, IconSet::Standard);
    }
}
