//! rd-theme tests: icon lookup precedence, fallback, tokens contrast, cache keys.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rd_theme::{
    ColorRole, IconAsset, IconCacheKey, IconFormat, IconResolver, IconSet, Rgba, ScaleFactor,
    ThemeTokens, ThemeVariant, ICON_SETS, PLACEHOLDER_KEY,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rd-theme-test-{tag}-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn touch(&self, rel: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, b"x").expect("write asset");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn resolved_path(resolver: &IconResolver, set: IconSet, key: &str, scale: f32) -> IconAsset {
    resolver.resolve(set, key, ScaleFactor::from_f32(scale))
}

#[test]
fn theme_token_variants_and_contrast() {
    let light = ThemeTokens::light();
    let dark = ThemeTokens::dark();
    assert_eq!(ThemeVariant::Light.tokens(), light);
    assert_eq!(ThemeVariant::Dark.tokens(), dark);
    assert_eq!(ThemeTokens::for_variant(ThemeVariant::Light), light);

    assert!(
        light.fg_on_surface_contrast() >= 4.5,
        "light fg/surface contrast"
    );
    assert!(
        dark.fg_on_surface_contrast() >= 4.5,
        "dark fg/surface contrast"
    );
    assert_ne!(light.surface, dark.surface);
    assert_ne!(light.fg, dark.fg);
}

#[test]
fn contrast_ratio_known_values() {
    let black = Rgba::opaque(0, 0, 0);
    let white = Rgba::opaque(255, 255, 255);
    assert!((black.contrast_ratio(white) - 21.0).abs() < 0.01);
    assert!((white.contrast_ratio(black) - 21.0).abs() < 0.01);
    assert!((black.contrast_ratio(black) - 1.0).abs() < 0.001);
    let gray = Rgba::opaque(0x80, 0x80, 0x80);
    assert!(gray.contrast_ratio(white) > 3.0 && gray.contrast_ratio(white) < 4.5);
}

#[test]
fn rgba_hex_parsing() {
    assert_eq!(
        Rgba::from_hex_str("#1F2328"),
        Some(Rgba::from_rgb(0x1F_2328))
    );
    assert_eq!(
        Rgba::from_hex_str("1f2328"),
        Some(Rgba::from_rgb(0x1F_2328))
    );
    assert_eq!(
        Rgba::from_hex_str("#FF000080"),
        Some(Rgba::new(0xFF, 0x00, 0x00, 0x80))
    );
    assert_eq!(
        Rgba::from_argb(0x80FF0000),
        Rgba::new(0xFF, 0x00, 0x00, 0x80)
    );
    assert_eq!(Rgba::from_hex_str("#12345"), None);
    assert_eq!(Rgba::from_hex_str("#zzzzzz"), None);
}

#[test]
fn icon_set_names_and_fallback() {
    assert_eq!(ICON_SETS, ["standard", "flat", "simple"]);
    assert_eq!(IconSet::from_id("standard"), IconSet::Standard);
    assert_eq!(IconSet::from_id("flat"), IconSet::Flat);
    assert_eq!(IconSet::from_id("simple"), IconSet::Simple);
    assert_eq!(IconSet::from_id("unknown-set"), IconSet::Standard);
    assert_eq!(IconSet::Flat.as_str(), "flat");
    assert_eq!(
        IconSet::all(),
        [IconSet::Standard, IconSet::Flat, IconSet::Simple]
    );
}

#[test]
fn lookup_prefers_requested_asset() {
    let dir = TempDir::new("lookup");
    dir.touch("flat/folder.png");
    dir.touch("standard/folder.png");
    let resolver = IconResolver::new(dir.path());

    let asset = resolved_path(&resolver, IconSet::Flat, "folder", 1.0);
    match asset {
        IconAsset::File {
            path,
            format,
            scale,
            set,
        } => {
            assert_eq!(path, dir.path().join("flat/folder.png"));
            assert_eq!(format, IconFormat::Png);
            assert_eq!(scale, 1);
            assert_eq!(set, IconSet::Flat);
        }
        other => panic!("expected file, got {other:?}"),
    }
}

#[test]
fn lookup_falls_back_to_standard_set() {
    let dir = TempDir::new("fallback-set");
    dir.touch("standard/folder.png");
    let resolver = IconResolver::new(dir.path());

    let asset = resolved_path(&resolver, IconSet::Simple, "folder", 1.0);
    match asset {
        IconAsset::File { path, set, .. } => {
            assert_eq!(path, dir.path().join("standard/folder.png"));
            assert_eq!(set, IconSet::Standard);
        }
        other => panic!("expected fallback file, got {other:?}"),
    }
}

#[test]
fn lookup_prefers_final_prefix_variant() {
    let dir = TempDir::new("final");
    dir.touch("standard/download.png");
    dir.touch("standard/final_download.png");
    let resolver = IconResolver::new(dir.path());

    match resolved_path(&resolver, IconSet::Standard, "download", 1.0) {
        IconAsset::File { path, .. } => {
            assert_eq!(path, dir.path().join("standard/final_download.png"))
        }
        other => panic!("expected file, got {other:?}"),
    }
    // final_ key does not get a double prefix.
    match resolved_path(&resolver, IconSet::Standard, "final_download", 1.0) {
        IconAsset::File { path, .. } => {
            assert_eq!(path, dir.path().join("standard/final_download.png"))
        }
        other => panic!("expected file, got {other:?}"),
    }
}

#[test]
fn lookup_chooses_hidpi_variant_by_scale() {
    let dir = TempDir::new("hidpi");
    dir.touch("standard/folder.png");
    dir.touch("standard/folder@2x.png");
    let resolver = IconResolver::new(dir.path());

    match resolved_path(&resolver, IconSet::Standard, "folder", 2.0) {
        IconAsset::File { path, scale, .. } => {
            assert_eq!(path, dir.path().join("standard/folder@2x.png"));
            assert_eq!(scale, 2);
        }
        other => panic!("expected @2x file, got {other:?}"),
    }
    match resolved_path(&resolver, IconSet::Standard, "folder", 1.0) {
        IconAsset::File { path, scale, .. } => {
            assert_eq!(path, dir.path().join("standard/folder.png"));
            assert_eq!(scale, 1);
        }
        other => panic!("expected base file, got {other:?}"),
    }
}

#[test]
fn lookup_extension_order_and_fallback() {
    let dir = TempDir::new("ext");
    dir.touch("standard/zap.ico");
    dir.touch("standard/zap.svg");
    let resolver = IconResolver::new(dir.path());

    match resolved_path(&resolver, IconSet::Standard, "zap", 1.0) {
        IconAsset::File { path, format, .. } => {
            assert_eq!(path, dir.path().join("standard/zap.svg"));
            assert_eq!(format, IconFormat::Svg);
        }
        other => panic!("expected svg, got {other:?}"),
    }
    dir.touch("standard/zap.png");
    match resolved_path(&resolver, IconSet::Standard, "zap", 1.0) {
        IconAsset::File { path, format, .. } => {
            assert_eq!(path, dir.path().join("standard/zap.png"));
            assert_eq!(format, IconFormat::Png);
        }
        other => panic!("expected png preferred over svg, got {other:?}"),
    }
}

#[test]
fn lookup_missing_returns_placeholder() {
    let dir = TempDir::new("placeholder");
    let resolver = IconResolver::new(dir.path());
    let asset = resolver.resolve(IconSet::Flat, PLACEHOLDER_KEY, ScaleFactor::ONE);
    match asset {
        IconAsset::Placeholder { key } => assert_eq!(key, PLACEHOLDER_KEY),
        other => panic!("expected placeholder, got {other:?}"),
    }
}

#[test]
fn scale_factor_conversions() {
    assert_eq!(ScaleFactor::from_f32(1.0), ScaleFactor::ONE);
    assert_eq!(ScaleFactor::from_f32(2.0), ScaleFactor::from_milli(2000));
    assert_eq!(ScaleFactor::from_f32(1.5), ScaleFactor::from_ratio(3, 2));
    assert_eq!(ScaleFactor::from_f32(f32::NAN), ScaleFactor::ONE);
    assert_eq!(ScaleFactor::from_f32(-1.0), ScaleFactor::ONE);
    assert!(!ScaleFactor::ONE.is_hidpi());
    assert!(ScaleFactor::from_f32(2.0).is_hidpi());
    assert_eq!(ScaleFactor::ONE.logical_to_physical(16), 16);
    assert_eq!(ScaleFactor::from_f32(1.5).logical_to_physical(16), 24);
    assert_eq!(ScaleFactor::from_f32(1.25).logical_to_physical(15), 19);
    assert_eq!(ScaleFactor::from_ratio(1, 0), ScaleFactor::ONE);
}

#[test]
fn cache_key_distinguishes_all_dimensions() {
    let base = IconCacheKey::new("folder", 16, ScaleFactor::ONE, ColorRole::Original, false);
    assert_eq!(
        base,
        IconCacheKey::new("folder", 16, ScaleFactor::ONE, ColorRole::Original, false)
    );
    assert_ne!(
        base,
        IconCacheKey::new("folder", 24, ScaleFactor::ONE, ColorRole::Original, false)
    );
    assert_ne!(
        base,
        IconCacheKey::new(
            "folder",
            16,
            ScaleFactor::from_f32(2.0),
            ColorRole::Original,
            false
        )
    );
    assert_ne!(
        base,
        IconCacheKey::new("folder", 16, ScaleFactor::ONE, ColorRole::Accent, false)
    );
    assert_ne!(
        base,
        IconCacheKey::new("folder", 16, ScaleFactor::ONE, ColorRole::Original, true)
    );
    assert_ne!(
        base,
        IconCacheKey::new("file", 16, ScaleFactor::ONE, ColorRole::Original, false)
    );

    let tokens = ThemeTokens::light();
    assert_eq!(ColorRole::Original.color(&tokens), None);
    assert_eq!(ColorRole::Foreground.color(&tokens), Some(tokens.fg));
    assert_eq!(
        ColorRole::Error.color(&ThemeTokens::dark()),
        Some(ThemeTokens::dark().error)
    );
}

#[cfg(feature = "raster")]
mod raster_tests {
    use super::*;
    use rd_theme::{placeholder_rgba, rasterize_svg, ThemeError};

    const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect width="4" height="4" fill="#ff0000"/></svg>"##;

    #[test]
    fn rasterizes_svg_at_scaled_size() {
        let image = rasterize_svg(SVG.as_bytes(), 4, ScaleFactor::from_f32(2.0)).expect("raster");
        assert_eq!(image.width, 8);
        assert_eq!(image.height, 8);
        assert_eq!(image.rgba.len(), 8 * 8 * 4);
        let center = (4 * 8 + 4) * 4;
        assert_eq!(&image.rgba[center..center + 4], &[0xFF, 0x00, 0x00, 0xFF]);
    }

    #[test]
    fn invalid_svg_returns_error() {
        let result = rasterize_svg(b"not an svg", 16, ScaleFactor::ONE);
        assert!(matches!(result, Err(ThemeError::Raster(_))));
    }

    #[test]
    fn placeholder_has_border_pixels_and_scales() {
        let image = placeholder_rgba(16, ScaleFactor::from_f32(1.0));
        assert_eq!(image.width, 16);
        assert_eq!(image.height, 16);
        assert_eq!(image.rgba.len(), 16 * 16 * 4);
        assert_eq!(&image.rgba[0..4], &[0x8C, 0x95, 0x9F, 0xFF]);
        let inner = (8 * 16 + 8) * 4;
        assert_eq!(&image.rgba[inner..inner + 4], &[0, 0, 0, 0]);

        let hidpi = placeholder_rgba(16, ScaleFactor::from_f32(2.0));
        assert_eq!(hidpi.width, 32);
        assert_eq!(hidpi.rgba.len(), 32 * 32 * 4);
    }
}
