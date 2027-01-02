//! Password candidate ordering and global password list bookkeeping (doc 14 §5.6).

use std::collections::HashSet;

use crate::detect::{detect_kind, ArchiveKind};

/// Sources for the password chain, tried in order (doc 14 §5.6).
#[derive(Debug, Clone, Default)]
pub struct PasswordSources<'a> {
    /// Per-archive verified password, tried first.
    pub final_password: Option<&'a str>,
    /// Per-archive configured passwords.
    pub archive_passwords: &'a [String],
    /// Factory-guessed passwords (linkgrabber extraction passwords, package name).
    pub guessed_passwords: &'a [String],
    /// Archive base name without archive extension.
    pub archive_name: Option<&'a str>,
    /// Global `extraction.PasswordList`.
    pub global_passwords: &'a [String],
}

/// Ordered, deduplicated, non-empty candidates with the raw-then-trimmed fallback.
///
/// The same password never appears twice; an all-whitespace password contributes only its raw
/// form when non-empty (the trimmed variant is rejected as empty).
pub fn password_candidates(sources: &PasswordSources<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |candidate: &str| {
        if !candidate.is_empty() && seen.insert(candidate.to_owned()) {
            out.push(candidate.to_owned());
        }
    };
    let mut push_with_trim = |candidate: &str| {
        push(candidate);
        let trimmed = candidate.trim();
        if trimmed.len() != candidate.len() {
            push(trimmed);
        }
    };

    if let Some(final_pw) = sources.final_password {
        push_with_trim(final_pw);
    }
    for pw in sources.archive_passwords {
        push_with_trim(pw);
    }
    for pw in sources.guessed_passwords {
        push_with_trim(pw);
    }
    if let Some(name) = sources.archive_name {
        push_with_trim(name);
    }
    for pw in sources.global_passwords {
        push_with_trim(pw);
    }
    out
}

/// Add a verified password to the front of the global list, deduplicated (legacy `addPassword`).
pub fn remember_password(global_passwords: &mut Vec<String>, password: &str) {
    if password.is_empty() {
        return;
    }
    global_passwords.retain(|existing| existing != password);
    global_passwords.insert(0, password.to_string());
}

/// Archive base name without the archive extension, used as password candidate 4.
pub fn archive_base_name(file_name: &str) -> String {
    let name = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    if let Some(kind) = detect_kind(name) {
        let lower = name.to_ascii_lowercase();
        // Split files: strip the joiner suffix so the joined base name is the candidate.
        if matches!(kind, ArchiveKind::Split(_)) {
            if let Some(idx) = lower.rfind('.') {
                return name[..idx].to_string();
            }
        }
        let ArchiveKind::Archive(archive) = kind else {
            return name.to_string();
        };
        // Multi-part suffixes: strip from the part marker onward.
        if archive.is_multi_part() {
            for marker in [".part", ".p"] {
                if let Some(idx) = lower.find(marker) {
                    let after = name[idx + marker.len()..].trim_start_matches('.');
                    if after.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                        return name[..idx].to_string();
                    }
                }
            }
        }
        // Single or `.001`-style suffix: strip the final extension only when it is the format ext.
        for suffix in [
            ".tar.gz", ".tgz", ".tar", ".zip", ".rar", ".7z", ".gz", ".bz2", ".lha", ".lzh",
            ".arj", ".cpio",
        ] {
            if lower.ends_with(suffix) {
                return name[..name.len() - suffix.len()].to_string();
            }
        }
    }
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_candidates_and_applies_trim_fallback() {
        let archive = vec![" archpw ".to_string(), "".to_string()];
        let guessed = vec!["archpw".to_string(), "guess".to_string()];
        let global = vec!["guess".to_string(), "global".to_string()];
        let candidates = password_candidates(&PasswordSources {
            final_password: Some("final"),
            archive_passwords: &archive,
            guessed_passwords: &guessed,
            archive_name: Some("name"),
            global_passwords: &global,
        });
        assert_eq!(
            candidates,
            vec!["final", " archpw ", "archpw", "guess", "name", "global"]
        );
    }

    #[test]
    fn empty_and_whitespace_only_candidates_are_rejected() {
        let list = vec!["  ".to_string()];
        let candidates = password_candidates(&PasswordSources {
            archive_passwords: &list,
            ..Default::default()
        });
        assert_eq!(candidates, vec!["  "]);
        assert!(password_candidates(&PasswordSources {
            final_password: Some(""),
            ..Default::default()
        })
        .is_empty());
    }

    #[test]
    fn remember_password_prepends_and_dedupes() {
        let mut list = vec!["a".to_string(), "b".to_string()];
        remember_password(&mut list, "b");
        assert_eq!(list, vec!["b", "a"]);
        remember_password(&mut list, "c");
        assert_eq!(list, vec!["c", "b", "a"]);
        remember_password(&mut list, "");
        assert_eq!(list, vec!["c", "b", "a"]);
    }

    #[test]
    fn archive_base_name_strips_part_suffixes() {
        assert_eq!(archive_base_name("Movie.part01.rar"), "Movie");
        assert_eq!(archive_base_name("Movie.rar"), "Movie");
        assert_eq!(archive_base_name("Set.7z.001"), "Set.7z");
        assert_eq!(archive_base_name("dir/Set.zip"), "Set");
        assert_eq!(archive_base_name("plain.bin"), "plain.bin");
    }
}
