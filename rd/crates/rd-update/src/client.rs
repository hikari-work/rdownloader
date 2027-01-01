//! Update client trait and the P0/P1 disabled placeholder (doc 17 §8).

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{Channel, UpdateError, UpdateManifest};

/// Parameters for an update check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckRequest {
    pub current_version: Version,
    pub channel: Channel,
    /// `update.RequireSignature` (defaults true; unsigned updates must be refused).
    pub require_signature: bool,
}

impl UpdateCheckRequest {
    /// True when `manifest` is on the requested channel and newer than `current_version`.
    pub fn accepts(&self, manifest: &UpdateManifest) -> bool {
        manifest.channel == self.channel && manifest.is_newer_than(&self.current_version)
    }
}

/// Fetches update manifests. No implementation performs network calls in P0/P1.
#[async_trait::async_trait]
pub trait UpdateClient: Send + Sync {
    fn is_enabled(&self) -> bool {
        true
    }

    /// Check for an update; `Ok(None)` means no update is available or updates are off.
    async fn check_for_update(
        &self,
        request: &UpdateCheckRequest,
    ) -> Result<Option<UpdateManifest>, UpdateError>;
}

/// Placeholder client for P0/P1: always disabled and never contacts the network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DisabledUpdateClient;

#[async_trait::async_trait]
impl UpdateClient for DisabledUpdateClient {
    fn is_enabled(&self) -> bool {
        false
    }

    async fn check_for_update(
        &self,
        _request: &UpdateCheckRequest,
    ) -> Result<Option<UpdateManifest>, UpdateError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> UpdateCheckRequest {
        UpdateCheckRequest {
            current_version: Version::parse("1.2.3").expect("version"),
            channel: Channel::Stable,
            require_signature: true,
        }
    }

    fn manifest(version: &str, channel: Channel) -> UpdateManifest {
        let sha = "a".repeat(64);
        UpdateManifest {
            version: Version::parse(version).expect("version"),
            channel,
            sha256: crate::Sha256Hex::parse(&sha).expect("sha"),
            signature: crate::Signature::parse("sig").expect("sig"),
            artifacts: vec![crate::UpdateArtifact {
                url: "https://updates.example.test/app.bin".to_string(),
                sha256: crate::Sha256Hex::parse(&"b".repeat(64)).expect("sha"),
                signature: crate::Signature::parse("artsig").expect("sig"),
            }],
        }
    }

    #[tokio::test]
    async fn disabled_client_never_fetches() {
        let client = DisabledUpdateClient;
        assert!(!client.is_enabled());
        assert_eq!(
            client.check_for_update(&request()).await.expect("no error"),
            None
        );
    }

    #[test]
    fn request_accepts_only_newer_same_channel() {
        let req = request();
        assert!(req.accepts(&manifest("1.2.4", Channel::Stable)));
        assert!(!req.accepts(&manifest("1.2.3", Channel::Stable)));
        assert!(!req.accepts(&manifest("1.2.2", Channel::Stable)));
        assert!(!req.accepts(&manifest("1.2.4", Channel::Beta)));
    }
}
