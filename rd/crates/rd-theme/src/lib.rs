//! Theme tokens (light/dark), icon set resolution and optional SVG rasterization.

mod color;
mod icon;
mod tokens;

#[cfg(feature = "raster")]
pub mod raster;

pub use color::Rgba;
pub use icon::{
    ColorRole, IconAsset, IconCacheKey, IconFormat, IconResolver, IconSet, ScaleFactor, ICON_SETS,
    PLACEHOLDER_KEY,
};
pub use tokens::{ThemeTokens, ThemeVariant};

#[cfg(feature = "raster")]
pub use raster::{placeholder_rgba, rasterize_svg, RasterImage};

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
