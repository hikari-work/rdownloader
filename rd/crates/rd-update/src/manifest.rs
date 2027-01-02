//! Update manifest types, validation and version comparison (doc 17 §8, doc 22 U-24).

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::UpdateError;

/// Release channel of an update manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Beta,
    Nightly,
}

impl Channel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Nightly => "nightly",
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Channel {
    type Err = UpdateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("stable") {
            Ok(Self::Stable)
        } else if trimmed.eq_ignore_ascii_case("beta") {
            Ok(Self::Beta)
        } else if trimmed.eq_ignore_ascii_case("nightly") {
            Ok(Self::Nightly)
        } else {
            Err(UpdateError::InvalidChannel(trimmed.to_string()))
        }
    }
}

/// Lowercase 64-character SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn parse(value: &str) -> Result<Self, UpdateError> {
        let raw = value.trim();
        if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UpdateError::InvalidSha256(value.to_string()));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), UpdateError> {
        Self::parse(&self.0).map(|_| ())
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Detached signature string (ed25519 or similar, encoding decided by the P2 verifier).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Signature(String);

impl Signature {
    pub const MAX_LEN: usize = 4096;

    pub fn parse(value: &str) -> Result<Self, UpdateError> {
        let sig = Self(value.trim().to_string());
        sig.validate()?;
        Ok(sig)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn validate(&self) -> Result<(), UpdateError> {
        if self.0.is_empty() || self.0.len() > Self::MAX_LEN {
            return Err(UpdateError::InvalidSignature(self.0.clone()));
        }
        let allowed = self
            .0
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
        if !allowed {
            return Err(UpdateError::InvalidSignature(self.0.clone()));
        }
        Ok(())
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One downloadable artifact referenced by a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateArtifact {
    pub url: String,
    pub sha256: Sha256Hex,
    #[serde(default)]
    pub signature: Signature,
}

/// Signed update manifest fetched from the configurable update endpoint (doc 17 §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: Version,
    pub channel: Channel,
    pub sha256: Sha256Hex,
    #[serde(default)]
    pub signature: Signature,
    pub artifacts: Vec<UpdateArtifact>,
}

impl UpdateManifest {
    /// Parse JSON and validate it as a signed manifest.
    pub fn parse(json: &str) -> Result<Self, UpdateError> {
        let manifest: Self =
            serde_json::from_str(json).map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate a manifest that must be signed.
    pub fn validate(&self) -> Result<(), UpdateError> {
        self.validate_for(true)
    }

    /// Validate a manifest; when `require_signature` is false, missing signatures are allowed.
    pub fn validate_for(&self, require_signature: bool) -> Result<(), UpdateError> {
        self.sha256.validate()?;
        if !self.signature.is_empty() {
            self.signature.validate()?;
        } else if require_signature {
            return Err(UpdateError::UnsignedUpdate);
        }
        if self.artifacts.is_empty() {
            return Err(UpdateError::EmptyArtifacts);
        }
        let mut seen_urls = std::collections::BTreeSet::new();
        for artifact in &self.artifacts {
            validate_artifact_url(&artifact.url)?;
            artifact.sha256.validate()?;
            if !artifact.signature.is_empty() {
                artifact.signature.validate()?;
            } else if require_signature {
                return Err(UpdateError::UnsignedUpdate);
            }
            if !seen_urls.insert(artifact.url.as_str()) {
                return Err(UpdateError::DuplicateArtifactUrl(artifact.url.clone()));
            }
        }
        Ok(())
    }

    /// Canonical bytes covered by the detached manifest signature.
    ///
    /// Server contract is absent from the legacy checkout (doc 17 §8 gap); this deterministic
    /// format is an [INFERENCE] kept independent of artifact order.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut lines = Vec::with_capacity(4 + self.artifacts.len());
        lines.extend([
            "rd-update-manifest-v1".to_string(),
            format!("version={}", self.version),
            format!("channel={}", self.channel.as_str()),
            format!("sha256={}", self.sha256.as_str()),
        ]);
        let mut artifacts: Vec<&UpdateArtifact> = self.artifacts.iter().collect();
        artifacts.sort_by(|a, b| {
            a.sha256
                .as_str()
                .cmp(b.sha256.as_str())
                .then_with(|| a.url.cmp(&b.url))
        });
        for artifact in artifacts {
            lines.push(format!(
                "artifact={} {}",
                artifact.sha256.as_str(),
                artifact.url
            ));
        }
        lines.join("\n").into_bytes()
    }

    pub fn is_newer_than(&self, current: &Version) -> bool {
        self.version > *current
    }
}

fn validate_artifact_url(url: &str) -> Result<(), UpdateError> {
    let parsed =
        url::Url::parse(url).map_err(|e| UpdateError::InvalidArtifactUrl(format!("{url}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(UpdateError::InvalidArtifactUrl(url.to_string()));
    }
    Ok(())
}

pub fn compare_versions(a: &str, b: &str) -> Result<Ordering, UpdateError> {
    let left = Version::parse(a).map_err(|_| UpdateError::InvalidVersion(a.to_string()))?;
    let right = Version::parse(b).map_err(|_| UpdateError::InvalidVersion(b.to_string()))?;
    Ok(left.cmp(&right))
}

pub fn is_newer_version(candidate: &str, current: &str) -> Result<bool, UpdateError> {
    compare_versions(candidate, current).map(|ordering| ordering == Ordering::Greater)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn valid_json() -> String {
        format!(
            r#"{{
                "version": "1.2.3",
                "channel": "stable",
                "sha256": "{SHA_A}",
                "signature": "goodsig",
                "artifacts": [
                    {{ "url": "https://updates.example.test/app.bin", "sha256": "{SHA_B}", "signature": "artsig" }}
                ]
            }}"#
        )
    }

    fn valid_manifest() -> UpdateManifest {
        UpdateManifest {
            version: Version::parse("1.2.3").expect("version"),
            channel: Channel::Stable,
            sha256: Sha256Hex::parse(SHA_A).expect("sha"),
            signature: Signature::parse("goodsig").expect("sig"),
            artifacts: vec![UpdateArtifact {
                url: "https://updates.example.test/app.bin".to_string(),
                sha256: Sha256Hex::parse(SHA_B).expect("sha"),
                signature: Signature::parse("artsig").expect("sig"),
            }],
        }
    }

    #[test]
    fn parses_and_validates_manifest_json() {
        let manifest = UpdateManifest::parse(&valid_json()).expect("valid manifest");
        assert_eq!(manifest.version, Version::parse("1.2.3").expect("version"));
        assert_eq!(manifest.channel, Channel::Stable);
        assert_eq!(manifest.artifacts.len(), 1);
        assert_eq!(manifest.artifacts[0].sha256.as_str(), SHA_B);
        manifest.validate().expect("valid");

        let round_trip = serde_json::to_string(&manifest).expect("serialize");
        assert_eq!(
            UpdateManifest::parse(&round_trip).expect("parse round trip"),
            manifest
        );
    }

    #[test]
    fn rejects_invalid_manifests() {
        let bad_sha = valid_json().replace(SHA_A, "not-a-sha");
        assert!(matches!(
            UpdateManifest::parse(&bad_sha),
            Err(UpdateError::InvalidSha256(_))
        ));

        let bad_version = valid_json().replace("1.2.3", "not-semver");
        assert!(matches!(
            UpdateManifest::parse(&bad_version),
            Err(UpdateError::InvalidManifest(_))
        ));

        let bad_channel = valid_json().replace("stable", "canary");
        assert!(matches!(
            UpdateManifest::parse(&bad_channel),
            Err(UpdateError::InvalidManifest(_))
        ));

        let empty_artifacts = valid_json().replace(
            r#""artifacts": [
                    { "url": "https://updates.example.test/app.bin", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "signature": "artsig" }
                ]"#,
            r#""artifacts": []"#,
        );
        assert_eq!(
            UpdateManifest::parse(&empty_artifacts),
            Err(UpdateError::EmptyArtifacts)
        );

        let bad_url =
            valid_json().replace("https://updates.example.test/app.bin", "file:///etc/passwd");
        assert!(matches!(
            UpdateManifest::parse(&bad_url),
            Err(UpdateError::InvalidArtifactUrl(_))
        ));

        let duplicate = valid_json().replace(
            r#""artifacts": [
                    { "url": "https://updates.example.test/app.bin", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "signature": "artsig" }
                ]"#,
            r#""artifacts": [
                    { "url": "https://updates.example.test/app.bin", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "signature": "artsig" },
                    { "url": "https://updates.example.test/app.bin", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "signature": "artsig" }
                ]"#,
        );
        assert!(matches!(
            UpdateManifest::parse(&duplicate),
            Err(UpdateError::DuplicateArtifactUrl(_))
        ));

        let bad_signature = valid_json().replace("goodsig", "bad sig!");
        assert!(matches!(
            UpdateManifest::parse(&bad_signature),
            Err(UpdateError::InvalidSignature(_))
        ));

        assert!(matches!(
            UpdateManifest::parse("{not json"),
            Err(UpdateError::InvalidManifest(_))
        ));
    }

    #[test]
    fn unsigned_manifest_refused_by_default_allowed_when_optional() {
        let unsigned_json = format!(
            r#"{{"version": "1.2.3", "channel": "beta", "sha256": "{SHA_A}", "artifacts": [{{"url": "https://updates.example.test/app.bin", "sha256": "{SHA_B}"}}]}}"#
        );
        assert_eq!(
            UpdateManifest::parse(&unsigned_json),
            Err(UpdateError::UnsignedUpdate)
        );
        let raw: UpdateManifest = serde_json::from_str(&unsigned_json).expect("deserialize");
        assert!(raw.signature.is_empty());
        raw.validate_for(false).expect("optional signature");
        assert!(matches!(
            raw.validate_for(true),
            Err(UpdateError::UnsignedUpdate)
        ));
    }

    #[test]
    fn version_ordering_and_comparison() {
        assert_eq!(
            compare_versions("1.0.0", "1.0.0").expect("cmp"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("1.0.0", "1.0.1").expect("cmp"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.1", "1.0.0").expect("cmp"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("1.10.0", "1.9.0").expect("cmp"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("2.0.0", "1.99.99").expect("cmp"),
            Ordering::Greater
        );
        assert_eq!(
            compare_versions("1.0.0-beta.2", "1.0.0-beta.10").expect("cmp"),
            Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0-beta", "1.0.0").expect("cmp"),
            Ordering::Less
        );
        assert!(is_newer_version("1.2.0", "1.1.9").expect("newer"));
        assert!(!is_newer_version("1.1.9", "1.2.0").expect("older"));
        assert!(!is_newer_version("1.2.0", "1.2.0").expect("equal"));
        assert!(matches!(
            compare_versions("x", "1.0.0"),
            Err(UpdateError::InvalidVersion(_))
        ));

        let manifest = valid_manifest();
        assert!(manifest.is_newer_than(&Version::parse("1.2.2").expect("version")));
        assert!(!manifest.is_newer_than(&Version::parse("1.2.3").expect("version")));
        assert!(!manifest.is_newer_than(&Version::parse("1.3.0").expect("version")));
    }

    #[test]
    fn channel_parsing() {
        assert_eq!(
            "stable".parse::<Channel>().expect("stable"),
            Channel::Stable
        );
        assert_eq!("BETA".parse::<Channel>().expect("beta"), Channel::Beta);
        assert_eq!(
            "nightly".parse::<Channel>().expect("nightly"),
            Channel::Nightly
        );
        assert!(matches!(
            "canary".parse::<Channel>(),
            Err(UpdateError::InvalidChannel(_))
        ));
        assert_eq!(Channel::Nightly.to_string(), "nightly");
    }

    #[test]
    fn signing_payload_is_order_independent_and_covers_fields() {
        let base = valid_manifest();
        let mut reordered = base.clone();
        let extra = UpdateArtifact {
            url: "https://cdn.example.test/app.bin".to_string(),
            sha256: Sha256Hex::parse(SHA_A).expect("sha"),
            signature: Signature::parse("mirrorsig").expect("sig"),
        };
        reordered.artifacts.push(extra.clone());
        let mut flipped = reordered.clone();
        flipped.artifacts.reverse();
        assert_eq!(reordered.signing_payload(), flipped.signing_payload());

        let mut changed_version = base.clone();
        changed_version.version = Version::parse("1.2.4").expect("version");
        assert_ne!(base.signing_payload(), changed_version.signing_payload());

        let mut changed_url = base.clone();
        changed_url.artifacts[0].url = "https://updates.example.test/other.bin".to_string();
        assert_ne!(base.signing_payload(), changed_url.signing_payload());
    }
}
