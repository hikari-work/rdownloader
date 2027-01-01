//! Icon set lookup, icon cache key and scale helpers.

use std::path::{Path, PathBuf};

use crate::{Rgba, ThemeTokens};

/// Shipped icon set names.
pub const ICON_SETS: [&str; 3] = ["standard", "flat", "simple"];

/// Key of the built-in missing-icon placeholder.
pub const PLACEHOLDER_KEY: &str = "NoImageAvailable";

/// Icon set identifier; unknown names fall back to `standard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconSet {
    /// Default legacy icon set.
    Standard,
    /// Flat icon set.
    Flat,
    /// Simple icon set.
    Simple,
}

impl IconSet {
    /// Parses an icon set id; unknown ids resolve to [`IconSet::Standard`].
    pub fn from_id(id: &str) -> Self {
        match id.to_ascii_lowercase().as_str() {
            "flat" => Self::Flat,
            "simple" => Self::Simple,
            _ => Self::Standard,
        }
    }

    /// Directory name / persisted id of the set.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Flat => "flat",
            Self::Simple => "simple",
        }
    }

    /// All shipped sets in fallback order.
    pub fn all() -> [Self; 3] {
        [Self::Standard, Self::Flat, Self::Simple]
    }
}

/// Image format of a resolved icon asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconFormat {
    /// PNG bitmap.
    Png,
    /// SVG vector.
    Svg,
    /// ICO icon resource.
    Ico,
}

impl IconFormat {
    /// File extension without dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Svg => "svg",
            Self::Ico => "ico",
        }
    }

    /// True when the format is a vector image that needs rasterization.
    pub fn is_vector(self) -> bool {
        matches!(self, Self::Svg)
    }

    /// Parses a file extension into a supported icon format.
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "png" => Some(Self::Png),
            "svg" => Some(Self::Svg),
            "ico" => Some(Self::Ico),
            _ => None,
        }
    }
}

/// Result of an icon lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconAsset {
    /// A matching asset file on disk.
    File {
        /// Absolute or root-relative path of the icon file.
        path: PathBuf,
        /// Detected image format.
        format: IconFormat,
        /// DPI variant: `1` for base, `2` for `@2x`.
        scale: u8,
        /// Set the asset was found in (may differ from the requested set).
        set: IconSet,
    },
    /// Built-in placeholder returned when no asset matches.
    Placeholder {
        /// Requested icon key.
        key: String,
    },
}

/// DPI scale factor stored as thousandths (1.5x = 1500) for hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScaleFactor(u32);

impl ScaleFactor {
    /// 1x scale.
    pub const ONE: Self = Self(1000);

    /// Creates a scale from thousandths.
    pub const fn from_milli(milli: u32) -> Self {
        Self(milli)
    }

    /// Converts a floating-point scale; non-positive or non-finite values become 1x.
    pub fn from_f32(scale: f32) -> Self {
        if scale.is_finite() && scale > 0.0 {
            Self((scale * 1000.0).round() as u32)
        } else {
            Self::ONE
        }
    }

    /// Builds a scale from a ratio such as `2/1`.
    pub fn from_ratio(numerator: u32, denominator: u32) -> Self {
        if denominator == 0 {
            Self::ONE
        } else {
            Self((numerator as u64 * 1000 / denominator as u64) as u32)
        }
    }

    /// Scale as a float.
    pub fn as_f32(self) -> f32 {
        self.0 as f32 / 1000.0
    }

    /// True at 2x or above, where `@2x` variants are preferred.
    pub fn is_hidpi(self) -> bool {
        self.0 >= 2000
    }

    /// Converts a logical length to physical pixels (minimum 1).
    pub fn logical_to_physical(self, logical: u32) -> u32 {
        let scaled = (u64::from(logical) * u64::from(self.0)).div_ceil(1000);
        scaled.max(1) as u32
    }
}

/// Semantic color role used when rasterizing tintable icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorRole {
    /// Keep original SVG colors.
    Original,
    /// Primary text color (`fg`).
    Foreground,
    /// Secondary text color (`muted`).
    Muted,
    /// `accent` token.
    Accent,
    /// `success` token.
    Success,
    /// `warning` token.
    Warning,
    /// `error` token.
    Error,
    /// `info` token.
    Info,
}

impl ColorRole {
    /// Resolves the role to a concrete color from `tokens`; `Original` yields `None`.
    pub fn color(self, tokens: &ThemeTokens) -> Option<Rgba> {
        match self {
            Self::Original => None,
            Self::Foreground => Some(tokens.fg),
            Self::Muted => Some(tokens.muted),
            Self::Accent => Some(tokens.accent),
            Self::Success => Some(tokens.success),
            Self::Warning => Some(tokens.warning),
            Self::Error => Some(tokens.error),
            Self::Info => Some(tokens.info),
        }
    }
}

/// Cache key for a decoded/rasterized icon.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IconCacheKey {
    /// Icon key (e.g. `NoImageAvailable` or `folder`).
    pub icon: String,
    /// Logical or physical pixel size bucket.
    pub size: u32,
    /// DPI scale factor.
    pub scale: ScaleFactor,
    /// Tint role.
    pub color_role: ColorRole,
    /// True for SVG/vector sources, false for bitmaps.
    pub vector: bool,
}

impl IconCacheKey {
    /// Creates a cache key.
    pub fn new(
        icon: impl Into<String>,
        size: u32,
        scale: ScaleFactor,
        color_role: ColorRole,
        vector: bool,
    ) -> Self {
        Self {
            icon: icon.into(),
            size,
            scale,
            color_role,
            vector,
        }
    }
}

/// Resolves icon keys against `<themes_dir>/<set>/<file>`.
#[derive(Debug, Clone)]
pub struct IconResolver {
    themes_dir: PathBuf,
}

impl IconResolver {
    /// Creates a resolver rooted at the `themes` directory.
    pub fn new(themes_dir: impl Into<PathBuf>) -> Self {
        Self {
            themes_dir: themes_dir.into(),
        }
    }

    /// Root `themes` directory.
    pub fn themes_dir(&self) -> &Path {
        &self.themes_dir
    }

    /// Resolves `key` for `set` at `scale`.
    ///
    /// Per set (requested set first, then `standard`): `final_<key>` before
    /// `<key>`, `@2x` variant first at HiDPI / base first otherwise, and
    /// extensions `png`, `svg`, `ico`.
    pub fn resolve(&self, set: IconSet, key: &str, scale: ScaleFactor) -> IconAsset {
        let mut sets = vec![set];
        if set != IconSet::Standard {
            sets.push(IconSet::Standard);
        }
        let final_name = if key.starts_with("final_") {
            key.to_owned()
        } else {
            format!("final_{key}")
        };
        let names: Vec<&str> = if final_name == key {
            vec![key]
        } else {
            vec![final_name.as_str(), key]
        };
        let suffixes: &[&str] = if scale.is_hidpi() {
            &["@2x", ""]
        } else {
            &["", "@2x"]
        };
        let formats = [IconFormat::Png, IconFormat::Svg, IconFormat::Ico];

        for candidate_set in sets {
            let dir = self.themes_dir.join(candidate_set.as_str());
            for name in &names {
                for suffix in suffixes {
                    for format in formats {
                        let file = format!("{name}{suffix}.{}", format.extension());
                        let path = dir.join(&file);
                        if path.is_file() {
                            return IconAsset::File {
                                path,
                                format,
                                scale: if suffix.is_empty() { 1 } else { 2 },
                                set: candidate_set,
                            };
                        }
                    }
                }
            }
        }
        IconAsset::Placeholder {
            key: key.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_format_lookup_matches_extensions() {
        assert_eq!(IconFormat::from_extension("png"), Some(IconFormat::Png));
        assert_eq!(IconFormat::from_extension("svg"), Some(IconFormat::Svg));
        assert_eq!(IconFormat::from_extension("ico"), Some(IconFormat::Ico));
        assert_eq!(IconFormat::from_extension("jpg"), None);
        assert!(IconFormat::Svg.is_vector());
        assert!(!IconFormat::Png.is_vector());
    }
}
