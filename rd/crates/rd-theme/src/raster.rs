//! Optional SVG rasterization via `resvg` (feature `raster`).

use crate::{ScaleFactor, ThemeError};

/// Rasterized RGBA8 image (premultiplied alpha, as produced by `tiny-skia`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RasterImage {
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Row-major RGBA bytes, `width * height * 4` long.
    pub rgba: Vec<u8>,
}

/// Rasterizes SVG bytes into a square image of `logical_size * scale` pixels.
pub fn rasterize_svg(
    svg: &[u8],
    logical_size: u32,
    scale: ScaleFactor,
) -> Result<RasterImage, ThemeError> {
    let pixels = scale.logical_to_physical(logical_size.max(1));
    let tree = resvg::usvg::Tree::from_data(svg, &resvg::usvg::Options::default())
        .map_err(|err| ThemeError::Raster(err.to_string()))?;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(pixels, pixels)
        .ok_or_else(|| ThemeError::Raster(format!("invalid raster size {pixels}")))?;
    let size = tree.size();
    let transform = resvg::tiny_skia::Transform::from_scale(
        pixels as f32 / size.width(),
        pixels as f32 / size.height(),
    );
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    Ok(RasterImage {
        width: pixels,
        height: pixels,
        rgba: pixmap.take(),
    })
}

/// Built-in placeholder image: transparent square with a muted border.
pub fn placeholder_rgba(logical_size: u32, scale: ScaleFactor) -> RasterImage {
    let pixels = scale.logical_to_physical(logical_size.max(1));
    let border = (pixels / 16).max(1);
    let mut rgba = vec![0u8; (pixels * pixels * 4) as usize];
    for y in 0..pixels {
        for x in 0..pixels {
            let edge = x < border || y < border || x >= pixels - border || y >= pixels - border;
            if edge {
                let offset = ((y * pixels + x) * 4) as usize;
                rgba[offset..offset + 4].copy_from_slice(&[0x8C, 0x95, 0x9F, 0xFF]);
            }
        }
    }
    RasterImage {
        width: pixels,
        height: pixels,
        rgba,
    }
}
