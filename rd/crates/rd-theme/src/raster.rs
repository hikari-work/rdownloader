//! Optional SVG rasterization via `resvg` (feature `raster`).

use std::sync::Arc;

use crate::{IconCacheKey, IconSet, Rgba, ScaleFactor, ThemeError, ThemeVariant};

/// Default LRU capacity for rendered icon cache (doc 16 §9).
pub const DEFAULT_ICON_CACHE_CAPACITY: usize = 512;

/// Rasterized RGBA8 image (premultiplied alpha, as produced by `tiny-skia`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RasterImage {
    pub width: u32,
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
    rasterize_svg_with_tint(svg, logical_size, scale, None)
}

/// Rasterizes SVG bytes and optionally tints opaque pixels with `tint`.
///
/// Tinting replaces pixel color while preserving alpha, so monochrome
/// `currentColor` glyphs take the semantic role color.
pub fn rasterize_svg_with_tint(
    svg: &[u8],
    logical_size: u32,
    scale: ScaleFactor,
    tint: Option<Rgba>,
) -> Result<RasterImage, ThemeError> {
    let tree = resvg::usvg::Tree::from_data(svg, &resvg::usvg::Options::default())
        .map_err(|err| ThemeError::Raster(err.to_string()))?;
    let size = tree.size();
    if size.width() < 1.0 || size.height() < 1.0 {
        return Err(ThemeError::Raster(format!(
            "invalid svg size {}x{}",
            size.width(),
            size.height()
        )));
    }
    let pixels = scale.logical_to_physical(logical_size.max(1));
    let mut pixmap = resvg::tiny_skia::Pixmap::new(pixels, pixels)
        .ok_or_else(|| ThemeError::Raster(format!("invalid raster size {pixels}")))?;
    let transform = resvg::tiny_skia::Transform::from_scale(
        pixels as f32 / size.width(),
        pixels as f32 / size.height(),
    );
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    let mut rgba = pixmap.take();
    if let Some(tint) = tint {
        for pixel in rgba.chunks_mut(4) {
            let alpha = u32::from(pixel[3]);
            pixel[0] = ((u32::from(tint.r) * alpha) / 255) as u8;
            pixel[1] = ((u32::from(tint.g) * alpha) / 255) as u8;
            pixel[2] = ((u32::from(tint.b) * alpha) / 255) as u8;
        }
    }
    Ok(RasterImage {
        width: pixels,
        height: pixels,
        rgba,
    })
}

/// Built-in placeholder image: transparent square with a muted border.
pub fn placeholder_rgba(logical_size: u32, scale: ScaleFactor) -> RasterImage {
    // Clamp side so `pixels * pixels * 4` and u32 pixel offsets cannot wrap.
    let pixels = scale.logical_to_physical(logical_size.max(1)).min(32_767);
    let border = (pixels / 16).max(1);
    let bytes = u64::from(pixels) * u64::from(pixels) * 4;
    let mut rgba = vec![0u8; bytes as usize];
    for y in 0..pixels {
        for x in 0..pixels {
            let edge = x < border || y < border || x >= pixels - border || y >= pixels - border;
            if edge {
                let offset = (u64::from(y) * u64::from(pixels) + u64::from(x)) as usize * 4;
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

/// LRU cache of rasterized icons keyed by [`IconCacheKey`].
#[derive(Debug, Clone)]
pub struct IconCache {
    capacity: usize,
    entries: Vec<(IconCacheKey, Arc<RasterImage>)>,
    environment: Option<(ThemeVariant, IconSet, ScaleFactor)>,
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new(DEFAULT_ICON_CACHE_CAPACITY)
    }
}

impl IconCache {
    /// Holds at most `capacity` images.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Vec::new(),
            environment: None,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Clears the cache when theme variant, icon set or scale changed.
    pub fn sync_environment(&mut self, variant: ThemeVariant, set: IconSet, scale: ScaleFactor) {
        let environment = (variant, set, scale);
        if self
            .environment
            .is_some_and(|previous| previous != environment)
        {
            self.entries.clear();
        }
        self.environment = Some(environment);
    }

    /// Returns a cached image and marks it most recently used.
    pub fn get(&mut self, key: &IconCacheKey) -> Option<Arc<RasterImage>> {
        let index = self.entries.iter().position(|(k, _)| k == key)?;
        let entry = self.entries.remove(index);
        let image = Arc::clone(&entry.1);
        self.entries.push(entry);
        Some(image)
    }

    /// Inserts an image, evicting the least recently used entry when full.
    pub fn insert(&mut self, key: IconCacheKey, image: impl Into<Arc<RasterImage>>) {
        if self.capacity == 0 {
            return;
        }
        if let Some(index) = self.entries.iter().position(|(k, _)| k == &key) {
            self.entries.remove(index);
        }
        while self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        self.entries.push((key, image.into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ColorRole;

    fn square_svg(fill: &str) -> Vec<u8> {
        format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="{fill}"/></svg>"#
        )
        .into_bytes()
    }

    fn cache_key(icon: &str) -> IconCacheKey {
        IconCacheKey::new(icon, 16, ScaleFactor::ONE, ColorRole::Foreground, true)
    }

    #[test]
    fn tint_replaces_opaque_pixels_and_preserves_alpha() {
        let svg = square_svg("#000000");
        let plain = rasterize_svg(&svg, 8, ScaleFactor::ONE).unwrap();
        let tint = Rgba::from_rgb(0xE0_2020);
        let tinted = rasterize_svg_with_tint(&svg, 8, ScaleFactor::ONE, Some(tint)).unwrap();
        assert_ne!(plain.rgba, tinted.rgba);
        assert_eq!(tinted.width, 8);
        assert_eq!(&tinted.rgba[0..4], &[tint.r, tint.g, tint.b, 0xFF]);
        assert_eq!(plain.rgba[3], 0xFF);
    }

    #[test]
    fn cache_returns_hits_and_evicts_least_recently_used() {
        let mut cache = IconCache::new(2);
        let a = Arc::new(placeholder_rgba(8, ScaleFactor::ONE));
        let b = Arc::new(placeholder_rgba(8, ScaleFactor::ONE));
        let c = Arc::new(placeholder_rgba(8, ScaleFactor::ONE));
        cache.insert(cache_key("a"), a);
        cache.insert(cache_key("b"), b);
        assert!(cache.get(&cache_key("a")).is_some());
        cache.insert(cache_key("c"), c);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&cache_key("b")).is_none(), "b should be evicted");
        assert!(cache.get(&cache_key("a")).is_some());
        assert!(cache.get(&cache_key("c")).is_some());
    }

    #[test]
    fn cache_clears_on_theme_set_or_scale_change() {
        let mut cache = IconCache::new(4);
        cache.sync_environment(ThemeVariant::Light, IconSet::Standard, ScaleFactor::ONE);
        cache.insert(cache_key("a"), placeholder_rgba(8, ScaleFactor::ONE));
        cache.sync_environment(ThemeVariant::Light, IconSet::Standard, ScaleFactor::ONE);
        assert_eq!(cache.len(), 1);
        cache.sync_environment(ThemeVariant::Dark, IconSet::Standard, ScaleFactor::ONE);
        assert!(cache.is_empty());
        cache.insert(cache_key("a"), placeholder_rgba(8, ScaleFactor::ONE));
        cache.sync_environment(ThemeVariant::Dark, IconSet::Flat, ScaleFactor::ONE);
        assert!(cache.is_empty());
        cache.insert(cache_key("a"), placeholder_rgba(8, ScaleFactor::ONE));
        cache.sync_environment(
            ThemeVariant::Dark,
            IconSet::Flat,
            ScaleFactor::from_milli(1500),
        );
        assert!(cache.is_empty());
    }
}
