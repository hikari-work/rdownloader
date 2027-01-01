//! Theme tokens (light/dark), icon set resolution and optional SVG rasterization.

mod bundled;
mod color;
mod icon;
mod tokens;

#[cfg(feature = "raster")]
pub mod raster;

pub use color::Rgba;
pub use icon::{
    BundledIcon, BundledIcons, ColorRole, IconAsset, IconCacheKey, IconFormat, IconResolver,
    IconSet, ScaleFactor, BUNDLED_ICONS, ICON_SETS, PLACEHOLDER_KEY,
};
pub use tokens::{ThemeTokens, ThemeVariant, MIN_TEXT_CONTRAST};

#[cfg(feature = "raster")]
pub use raster::{
    placeholder_rgba, rasterize_svg, rasterize_svg_with_tint, IconCache, RasterImage,
    DEFAULT_ICON_CACHE_CAPACITY,
};

/// Errors raised by optional theme operations.
#[derive(Debug, thiserror::Error)]
pub enum ThemeError {
    /// SVG rasterization failed.
    #[cfg(feature = "raster")]
    #[error("raster error: {0}")]
    Raster(String),
    /// An asset file could not be read.
    #[error("io error: {0}")]
    Io(String),
}
