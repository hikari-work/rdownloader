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

    /// Contrast of the disabled foreground token on `surface`.
    pub fn disabled_on_surface_contrast(&self) -> f64 {
        self.tokens.disabled_on_surface_contrast()
    }

    /// Resolves a row background token name from `views::downloads::row_visual`.
    pub fn row_color(&self, token: &str) -> rd_theme::Rgba {
        use crate::views::downloads::{
            ROW_BG_ALTERNATE, ROW_BG_DROP, ROW_BG_HIGHLIGHT, ROW_BG_SURFACE,
        };
        match token {
            ROW_BG_ALTERNATE => self.tokens.row_alternate,
            ROW_BG_HIGHLIGHT => self.tokens.package_row,
            ROW_BG_DROP => self.tokens.drop_highlight,
            ROW_BG_SURFACE => self.tokens.surface,
            _ => self.tokens.surface,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_variants_meet_text_contrast() {
        assert!(UiTheme::light().fg_on_surface_contrast() >= 4.5);
        assert!(UiTheme::dark().fg_on_surface_contrast() >= 4.5);
        assert!(
            UiTheme::light().disabled_on_surface_contrast() >= 2.0,
            "disabled token must remain visible"
        );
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

    #[test]
    fn row_tokens_resolve_to_theme_colors() {
        use crate::views::downloads::{
            ROW_BG_ALTERNATE, ROW_BG_DROP, ROW_BG_HIGHLIGHT, ROW_BG_SURFACE,
        };
        let light = UiTheme::light();
        assert_eq!(light.row_color(ROW_BG_SURFACE), light.tokens.surface);
        assert_eq!(
            light.row_color(ROW_BG_ALTERNATE),
            light.tokens.row_alternate
        );
        assert_eq!(light.row_color(ROW_BG_HIGHLIGHT), light.tokens.package_row);
        assert_eq!(light.row_color(ROW_BG_DROP), light.tokens.drop_highlight);
    }
}
