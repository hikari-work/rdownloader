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

/// Color tokens consumed by the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeTokens {
    /// Primary text.
    pub fg: Rgba,
    /// Secondary text.
    pub muted: Rgba,
    /// Base surface background.
    pub surface: Rgba,
    /// Borders and separators.
    pub border: Rgba,
    /// Accent / focus and selection color.
    pub accent: Rgba,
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
}

impl ThemeTokens {
    /// Light theme tokens.
    pub fn light() -> Self {
        Self {
            fg: Rgba::from_rgb(0x1F_2328),
            muted: Rgba::from_rgb(0x57_606A),
            surface: Rgba::from_rgb(0xFF_FFFF),
            border: Rgba::from_rgb(0xD0_D7DE),
            accent: Rgba::from_rgb(0x09_69DA),
            success: Rgba::from_rgb(0x1A_7F37),
            warning: Rgba::from_rgb(0x9A_6700),
            error: Rgba::from_rgb(0xCF_222E),
            info: Rgba::from_rgb(0x09_69DA),
            row_alternate: Rgba::from_rgb(0xF6_F8FA),
            row_highlight: Rgba::from_rgb(0xDD_F4FF),
            drop_highlight: Rgba::from_rgb(0x54_AEFF),
            progress_track: Rgba::from_rgb(0xEA_EEF2),
            progress_fill: Rgba::from_rgb(0x09_69DA),
            speed_meter: Rgba::from_rgb(0x82_50DF),
            scrollbar_thumb: Rgba::from_rgb(0x8C_959F),
        }
    }

    /// Dark theme tokens.
    pub fn dark() -> Self {
        Self {
            fg: Rgba::from_rgb(0xE6_EDF3),
            muted: Rgba::from_rgb(0x8B_949E),
            surface: Rgba::from_rgb(0x1E_1F22),
            border: Rgba::from_rgb(0x3D_444D),
            accent: Rgba::from_rgb(0x44_93F8),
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
}
