//! Light and dark theme token maps.

use crate::Rgba;

/// Theme brightness variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThemeVariant {
    /// Light surfaces with dark text.
    Light,
    /// Dark surfaces with light text.
    Dark,
}

impl ThemeVariant {
    /// Returns the token map for this variant.
    pub fn tokens(self) -> ThemeTokens {
        match self {
            Self::Light => ThemeTokens::light(),
            Self::Dark => ThemeTokens::dark(),
        }
    }
}

/// Minimum WCAG AA contrast for normal text (doc 16 §7.9).
pub const MIN_TEXT_CONTRAST: f64 = 4.5;

/// Color tokens consumed by the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeTokens {
    /// Primary text.
    pub fg: Rgba,
    /// Secondary text.
    pub muted: Rgba,
    /// Disabled text and glyphs (legacy anchor `#A0A0A0` in light).
    pub disabled: Rgba,
    /// Base surface background.
    pub surface: Rgba,
    /// Borders and separators.
    pub border: Rgba,
    /// Accent / focus and selection color.
    pub accent: Rgba,
    /// Keyboard focus ring.
    pub focus_ring: Rgba,
    /// Success status.
    pub success: Rgba,
    /// Warning status.
    pub warning: Rgba,
    /// Error status.
    pub error: Rgba,
    /// Info status.
    pub info: Rgba,
    /// Alternate table row background.
    pub row_alternate: Rgba,
    /// Selected/highlighted package row background.
    pub row_highlight: Rgba,
    /// Drop target highlight.
    pub drop_highlight: Rgba,
    /// Progress bar track.
    pub progress_track: Rgba,
    /// Progress bar fill.
    pub progress_fill: Rgba,
    /// Speed meter line.
    pub speed_meter: Rgba,
    /// Scrollbar thumb.
    pub scrollbar_thumb: Rgba,
    /// Menus, toolbars and panel chrome.
    pub panel: Rgba,
    /// Table header background.
    pub table_header: Rgba,
    /// Table grid/body lines.
    pub table_grid: Rgba,
    /// Table header grid lines.
    pub header_grid: Rgba,
    /// Selected row background.
    pub selected_row: Rgba,
    /// Package row background.
    pub package_row: Rgba,
    /// Hovered row background.
    pub hover_row: Rgba,
    /// Tooltip background.
    pub tooltip_bg: Rgba,
    /// Tooltip foreground.
    pub tooltip_fg: Rgba,
    /// Panel separator line.
    pub separator: Rgba,
    /// Toolbar separator line.
    pub toolbar_separator: Rgba,
    /// Menu accelerator text.
    pub menu_accelerator: Rgba,
    /// Sorted-column indicator accent.
    pub sorted_accent: Rgba,
    /// Selection text background.
    pub selection_bg: Rgba,
    /// Selection text foreground.
    pub selection_fg: Rgba,
}

impl ThemeTokens {
    /// Light theme tokens.
    pub fn light() -> Self {
        Self {
            fg: Rgba::from_rgb(0x20_2020),
            muted: Rgba::from_rgb(0x57_5757),
            disabled: Rgba::from_rgb(0xA0_A0A0),
            surface: Rgba::from_rgb(0xF5_FCFF),
            border: Rgba::from_rgb(0xC0_C0C0),
            accent: Rgba::from_rgb(0x70_7070),
            focus_ring: Rgba::from_rgb(0x36_80A3),
            success: Rgba::from_rgb(0x35_9E35),
            warning: Rgba::from_rgb(0x9A_6700),
            error: Rgba::from_rgb(0xFF_0000),
            info: Rgba::from_rgb(0x09_69DA),
            row_alternate: Rgba::from_argb(0x0600_0000),
            row_highlight: Rgba::from_rgb(0xCA_E8FA),
            drop_highlight: Rgba::from_rgb(0x78_C0EF),
            progress_track: Rgba::from_rgb(0xE2_E2E2),
            progress_fill: Rgba::from_rgb(0x78_C0EF),
            speed_meter: Rgba::from_rgb(0x35_9E35),
            scrollbar_thumb: Rgba::from_rgb(0xD7_E7F0),
            panel: Rgba::from_rgb(0xEF_EFEF),
            table_header: Rgba::from_rgb(0xD7_E7F0),
            table_grid: Rgba::from_rgb(0xD2_E6F4),
            header_grid: Rgba::from_rgb(0xC4_C4C4),
            selected_row: Rgba::from_rgb(0xCA_E8FA),
            package_row: Rgba::from_rgb(0xDE_E7ED),
            hover_row: Rgba::from_rgb(0xC9_E0ED),
            tooltip_bg: Rgba::from_rgb(0x00_0000),
            tooltip_fg: Rgba::from_rgb(0xFF_FFFF),
            separator: Rgba::from_rgb(0xE2_E2E2),
            toolbar_separator: Rgba::from_rgb(0x80_8080),
            menu_accelerator: Rgba::from_rgb(0x80_8080),
            sorted_accent: Rgba::from_rgb(0xFF_C800),
            selection_bg: Rgba::from_rgb(0x70_7070),
            selection_fg: Rgba::from_rgb(0xFF_FFFF),
        }
    }

    /// Dark theme tokens.
    pub fn dark() -> Self {
        Self {
            fg: Rgba::from_rgb(0xE6_EDF3),
            muted: Rgba::from_rgb(0x8B_949E),
            disabled: Rgba::from_rgb(0x7A_828D),
            surface: Rgba::from_rgb(0x1E_1F22),
            border: Rgba::from_rgb(0x3D_444D),
            accent: Rgba::from_rgb(0x44_93F8),
            focus_ring: Rgba::from_rgb(0x44_93F8),
            success: Rgba::from_rgb(0x3F_B950),
            warning: Rgba::from_rgb(0xD2_9922),
            error: Rgba::from_rgb(0xF8_5149),
            info: Rgba::from_rgb(0x44_93F8),
            row_alternate: Rgba::from_rgb(0x26_282C),
            row_highlight: Rgba::from_rgb(0x1F_3A5F),
            drop_highlight: Rgba::from_rgb(0x58_A6FF),
            progress_track: Rgba::from_rgb(0x2F_333A),
            progress_fill: Rgba::from_rgb(0x44_93F8),
            speed_meter: Rgba::from_rgb(0xA3_71F7),
            scrollbar_thumb: Rgba::from_rgb(0x6E_7681),
            panel: Rgba::from_rgb(0x26_282C),
            table_header: Rgba::from_rgb(0x2A_3038),
            table_grid: Rgba::from_rgb(0x34_3B45),
            header_grid: Rgba::from_rgb(0x44_4C57),
            selected_row: Rgba::from_rgb(0x1F_3A5F),
            package_row: Rgba::from_rgb(0x2B_323A),
            hover_row: Rgba::from_rgb(0x2A_3440),
            tooltip_bg: Rgba::from_rgb(0x0B_0D10),
            tooltip_fg: Rgba::from_rgb(0xF1_F5F9),
            separator: Rgba::from_rgb(0x3D_444D),
            toolbar_separator: Rgba::from_rgb(0x6E_7681),
            menu_accelerator: Rgba::from_rgb(0x8B_949E),
            sorted_accent: Rgba::from_rgb(0xFF_C800),
            selection_bg: Rgba::from_rgb(0x31_527A),
            selection_fg: Rgba::from_rgb(0xFF_FFFF),
        }
    }

    /// Returns the token map for `variant`.
    pub fn for_variant(variant: ThemeVariant) -> Self {
        variant.tokens()
    }

    /// Contrast ratio of `fg` on `surface` (minimum required: 4.5).
    pub fn fg_on_surface_contrast(&self) -> f64 {
        self.fg.contrast_ratio(self.surface)
    }

    /// Contrast ratio of `muted` on `surface`.
    pub fn muted_on_surface_contrast(&self) -> f64 {
        self.muted.contrast_ratio(self.surface)
    }

    /// Contrast ratio of `disabled` on `surface`; disabled text is exempt from AA.
    pub fn disabled_on_surface_contrast(&self) -> f64 {
        self.disabled.contrast_ratio(self.surface)
    }

    /// True when `fg` on `surface` meets the AA normal-text threshold.
    pub fn meets_text_contrast(&self) -> bool {
        self.fg_on_surface_contrast() >= MIN_TEXT_CONTRAST
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_tokens_match_legacy_anchors() {
        let tokens = ThemeTokens::light();
        assert_eq!(tokens.fg, Rgba::from_rgb(0x20_2020));
        assert_eq!(tokens.disabled, Rgba::from_rgb(0xA0_A0A0));
        assert_eq!(tokens.panel, Rgba::from_rgb(0xEF_EFEF));
        assert_eq!(tokens.table_header, Rgba::from_rgb(0xD7_E7F0));
        assert_eq!(tokens.table_grid, Rgba::from_rgb(0xD2_E6F4));
        assert_eq!(tokens.header_grid, Rgba::from_rgb(0xC4_C4C4));
        assert_eq!(tokens.selected_row, Rgba::from_rgb(0xCA_E8FA));
        assert_eq!(tokens.package_row, Rgba::from_rgb(0xDE_E7ED));
        assert_eq!(tokens.hover_row, Rgba::from_rgb(0xC9_E0ED));
        assert_eq!(tokens.tooltip_bg, Rgba::from_rgb(0x00_0000));
        assert_eq!(tokens.tooltip_fg, Rgba::from_rgb(0xFF_FFFF));
        assert_eq!(tokens.separator, Rgba::from_rgb(0xE2_E2E2));
        assert_eq!(tokens.toolbar_separator, Rgba::from_rgb(0x80_8080));
        assert_eq!(tokens.sorted_accent, Rgba::from_rgb(0xFF_C800));
        assert_eq!(tokens.focus_ring, Rgba::from_rgb(0x36_80A3));
        assert_eq!(ThemeTokens::dark().focus_ring, Rgba::from_rgb(0x44_93F8));
    }

    #[test]
    fn text_contrast_meets_aa_in_both_variants() {
        for tokens in [ThemeTokens::light(), ThemeTokens::dark()] {
            assert!(tokens.meets_text_contrast(), "fg contrast {:?}", tokens);
            assert!(
                tokens.muted_on_surface_contrast() >= MIN_TEXT_CONTRAST,
                "muted contrast too low: {:?}",
                tokens
            );
            assert!(
                tokens.disabled_on_surface_contrast() > 2.0,
                "disabled token must stay visible: {:?}",
                tokens
            );
            assert!(
                tokens.focus_ring.contrast_ratio(tokens.surface) >= 3.0,
                "focus ring contrast too low: {:?}",
                tokens
            );
        }
    }
}
