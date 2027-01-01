//! Mirror detection and mirror-dependency finalization
//! (docs/rust-gpui/06-download-engine.md §8).

use rd_core::{DownloadLink, FinalLinkState, LinkStatus};

/// Mirror detection thresholds (doc 06 §8 / §13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirrorConfig {
    /// `MirrorDetectionFileSizeEquality` in per-mille; 10000 requires exact size.
    pub size_equality_permille: u16,
    /// `ForceMirrorDetectionCaseInsensitive` (default true; Windows always true).
    pub case_insensitive: bool,
    /// `ForceMirrorDetectionFileSizeCheck` (default false).
    pub verify_size: bool,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            size_equality_permille: 10000,
            case_insensitive: true,
            verify_size: false,
        }
    }
}

fn effective_name(link: &DownloadLink) -> String {
    link.final_filename
        .clone()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| link.name.clone())
}

/// True when two links describe the same file (size threshold + filename match).
#[must_use]
pub fn is_mirror(a: &DownloadLink, b: &DownloadLink, cfg: &MirrorConfig) -> bool {
    if a.id == b.id {
        return false;
    }
    let (Some(sa), Some(sb)) = (a.total_bytes(), b.total_bytes()) else {
        return false;
    };
    let max = sa.max(sb) as u64;
    let diff = (sa - sb).unsigned_abs();
    let permille = u64::from(cfg.size_equality_permille.min(10000));
    // permille 10000 => zero tolerance; 9000 => up to 10% of the larger size.
    let allowed = max * (10000 - permille) / 10000;
    if diff > allowed {
        return false;
    }
    if cfg.verify_size {
        match (a.verified_size, b.verified_size) {
            (Some(va), Some(vb)) if va == vb => {}
            _ => return false,
        }
    }
    let na = effective_name(a);
    let nb = effective_name(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if cfg.case_insensitive || cfg!(windows) {
        na.eq_ignore_ascii_case(&nb)
    } else {
        na == nb
    }
}

/// Find a mirror of `candidate` among `links`.
#[must_use]
pub fn find_mirror<'a>(
    links: &'a [DownloadLink],
    candidate: &DownloadLink,
    cfg: &MirrorConfig,
) -> Option<&'a DownloadLink> {
    links.iter().find(|other| is_mirror(candidate, other, cfg))
}

/// Finalize a mirror link from a finished primary link.
///
/// Copies finish timestamp, verified size and bytes loaded, and sets
/// [`FinalLinkState::FinishedMirror`]. Returns false when the primary is not
/// finished or the mirror already reached a terminal state.
pub fn apply_mirror_finalization(primary: &DownloadLink, mirror: &mut DownloadLink) -> bool {
    let Some(primary_state) = primary.final_state else {
        return false;
    };
    if !primary_state.is_finished() || mirror.final_state.is_some() {
        return false;
    }
    if let Some(size) = primary.size {
        mirror.size = Some(size);
    }
    mirror.verified_size = primary.verified_size;
    mirror.bytes_loaded = primary.bytes_loaded;
    mirror.finished_at = primary.finished_at;
    mirror.final_state = Some(FinalLinkState::FinishedMirror);
    mirror.status = LinkStatus::FINISHED;
    mirror.skip_reason = None;
    mirror.conditional_skip = None;
    mirror.modified = primary.finished_at.unwrap_or(primary.modified);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{LinkId, PackageId, PluginId, Priority};

    fn link(id: u64, name: &str, size: i64) -> DownloadLink {
        let mut l = DownloadLink::new(
            LinkId(id),
            PackageId(1),
            format!("https://a.test/{name}"),
            PluginId::hoster("directhttp"),
            1,
        );
        l.name = name.to_string();
        l.size = Some(size);
        l
    }

    #[test]
    fn exact_size_and_name_match_is_mirror() {
        let a = link(1, "file.bin", 1000);
        let b = link(2, "file.bin", 1000);
        assert!(is_mirror(&a, &b, &MirrorConfig::default()));
        assert!(!is_mirror(&a, &a, &MirrorConfig::default()));
    }

    #[test]
    fn filename_case_insensitive_toggle() {
        let a = link(1, "File.BIN", 1000);
        let b = link(2, "file.bin", 1000);
        assert!(is_mirror(&a, &b, &MirrorConfig::default()));
        let strict = MirrorConfig {
            case_insensitive: false,
            ..MirrorConfig::default()
        };
        if cfg!(windows) {
            assert!(is_mirror(&a, &b, &strict));
        } else {
            assert!(!is_mirror(&a, &b, &strict));
        }
    }

    #[test]
    fn size_threshold_controls_tolerance() {
        let a = link(1, "f.bin", 1000);
        let b = link(2, "f.bin", 950);
        assert!(!is_mirror(&a, &b, &MirrorConfig::default()));
        let lenient = MirrorConfig {
            size_equality_permille: 9000,
            ..MirrorConfig::default()
        };
        assert!(is_mirror(&a, &b, &lenient));
        let c = link(3, "f.bin", 850);
        assert!(!is_mirror(&a, &c, &lenient));
    }

    #[test]
    fn verified_size_check_requires_both_verified() {
        let mut a = link(1, "f.bin", 1000);
        let mut b = link(2, "f.bin", 1000);
        let cfg = MirrorConfig {
            verify_size: true,
            ..MirrorConfig::default()
        };
        assert!(!is_mirror(&a, &b, &cfg));
        a.verified_size = Some(1000);
        b.verified_size = Some(1000);
        assert!(is_mirror(&a, &b, &cfg));
        b.verified_size = Some(999);
        assert!(!is_mirror(&a, &b, &cfg));
    }

    #[test]
    fn find_mirror_skips_self() {
        let a = link(1, "f.bin", 10);
        let b = link(2, "f.bin", 10);
        let list = vec![a.clone(), b.clone()];
        let found = find_mirror(&list, &a, &MirrorConfig::default()).unwrap();
        assert_eq!(found.id, b.id);
    }

    #[test]
    fn mirror_finalization_copies_primary_state() {
        let mut primary = link(1, "f.bin", 1000);
        primary.bytes_loaded = 1000;
        primary.verified_size = Some(1000);
        primary.finished_at = Some(5555);
        primary.modified = 5555;
        primary.final_state = Some(FinalLinkState::Finished);
        let mut mirror = link(2, "f.bin", 1000);
        assert!(apply_mirror_finalization(&primary, &mut mirror));
        assert_eq!(mirror.final_state, Some(FinalLinkState::FinishedMirror));
        assert_eq!(mirror.finished_at, Some(5555));
        assert_eq!(mirror.verified_size, Some(1000));
        assert_eq!(mirror.bytes_loaded, 1000);
        assert_eq!(mirror.status, LinkStatus::FINISHED);
        assert!(mirror.skip_reason.is_none());
        // already terminal -> no-op
        assert!(!apply_mirror_finalization(&primary, &mut mirror));
        // unfinished primary -> no-op
        let pending = link(3, "f.bin", 1000);
        let mut other = link(4, "f.bin", 1000);
        assert!(!apply_mirror_finalization(&pending, &mut other));
        assert!(other.final_state.is_none());
    }

    #[test]
    fn missing_size_is_never_mirror() {
        let mut a = link(1, "f.bin", 10);
        let b = link(2, "f.bin", 10);
        a.size = None;
        let _ = Priority::Normal;
        assert!(!is_mirror(&a, &b, &MirrorConfig::default()));
    }
}
