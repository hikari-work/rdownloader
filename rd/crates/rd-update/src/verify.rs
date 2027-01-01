//! Signature verification interface for update manifests and artifacts (doc 17 §8, U-24).
//!
//! The legacy updater and its signing algorithm live outside the checkout; the concrete
//! ed25519/minisign verifier lands in P2. Until then [`UnavailableSignatureVerifier`] refuses
//! every signature so unsigned or unverified updates can never be accepted by accident.

use crate::{UpdateArtifact, UpdateError, UpdateManifest};

/// Verifies a detached signature over `payload` using a compiled-in public key.
pub trait SignatureVerifier: Send + Sync {
    fn verify_detached(&self, payload: &[u8], signature: &str) -> Result<(), UpdateError>;
}

/// Verifier used before the P2 signature design exists; refuses everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnavailableSignatureVerifier;

impl SignatureVerifier for UnavailableSignatureVerifier {
    fn verify_detached(&self, _payload: &[u8], _signature: &str) -> Result<(), UpdateError> {
        Err(UpdateError::SignatureVerificationUnavailable)
    }
}

/// Verify the manifest signature. Unsigned manifests are refused when `require_signature` is true.
pub fn verify_manifest_signature(
    manifest: &UpdateManifest,
    verifier: &dyn SignatureVerifier,
    require_signature: bool,
) -> Result<(), UpdateError> {
    if manifest.signature.is_empty() {
        if require_signature {
            return Err(UpdateError::UnsignedUpdate);
        }
        return Ok(());
    }
    verifier.verify_detached(&manifest.signing_payload(), manifest.signature.as_str())
}

/// Verify one artifact's detached signature over its SHA-256 hex digest.
pub fn verify_artifact_signature(
    artifact: &UpdateArtifact,
    verifier: &dyn SignatureVerifier,
    require_signature: bool,
) -> Result<(), UpdateError> {
    if artifact.signature.is_empty() {
        if require_signature {
            return Err(UpdateError::UnsignedUpdate);
        }
        return Ok(());
    }
    verifier.verify_detached(
        artifact.sha256.as_str().as_bytes(),
        artifact.signature.as_str(),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{Channel, Sha256Hex, Signature};
    use semver::Version;

    struct MockVerifier {
        expected: &'static str,
        seen: Mutex<Vec<(Vec<u8>, String)>>,
    }

    impl SignatureVerifier for MockVerifier {
        fn verify_detached(&self, payload: &[u8], signature: &str) -> Result<(), UpdateError> {
            self.seen
                .lock()
                .expect("lock")
                .push((payload.to_vec(), signature.to_string()));
            if signature == self.expected {
                Ok(())
            } else {
                Err(UpdateError::InvalidSignature(signature.to_string()))
            }
        }
    }

    fn manifest(signature: &str) -> UpdateManifest {
        UpdateManifest {
            version: Version::parse("1.2.3").expect("version"),
            channel: Channel::Stable,
            sha256: Sha256Hex::parse(&"a".repeat(64)).expect("sha"),
            signature: if signature.is_empty() {
                Signature::default()
            } else {
                Signature::parse(signature).expect("sig")
            },
            artifacts: vec![UpdateArtifact {
                url: "https://updates.example.test/app.bin".to_string(),
                sha256: Sha256Hex::parse(&"b".repeat(64)).expect("sha"),
                signature: Signature::parse("artsig").expect("sig"),
            }],
        }
    }

    #[test]
    fn verifies_manifest_signature_over_canonical_payload() {
        let verifier = MockVerifier {
            expected: "goodsig",
            seen: Mutex::new(Vec::new()),
        };
        let signed = manifest("goodsig");
        verify_manifest_signature(&signed, &verifier, true).expect("valid signature");
        {
            let seen = verifier.seen.lock().expect("lock");
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, signed.signing_payload());
            assert_eq!(seen[0].1, "goodsig");
        }
        assert!(matches!(
            verify_manifest_signature(&manifest("other"), &verifier, true),
            Err(UpdateError::InvalidSignature(_))
        ));
    }

    #[test]
    fn unsigned_manifest_refused_when_required_allowed_when_optional() {
        let verifier = MockVerifier {
            expected: "goodsig",
            seen: Mutex::new(Vec::new()),
        };
        let unsigned = manifest("");
        assert_eq!(
            verify_manifest_signature(&unsigned, &verifier, true),
            Err(UpdateError::UnsignedUpdate)
        );
        verify_manifest_signature(&unsigned, &verifier, false).expect("unsigned allowed");
        assert!(verifier.seen.lock().expect("lock").is_empty());
    }

    #[test]
    fn verifies_artifact_signature_over_digest() {
        let verifier = MockVerifier {
            expected: "artsig",
            seen: Mutex::new(Vec::new()),
        };
        let signed = manifest("goodsig");
        let artifact = &signed.artifacts[0];
        verify_artifact_signature(artifact, &verifier, true).expect("artifact ok");
        {
            let seen = verifier.seen.lock().expect("lock");
            assert_eq!(seen[0].0, artifact.sha256.as_str().as_bytes());
        }
        let mut unsigned = artifact.clone();
        unsigned.signature = Signature::default();
        assert_eq!(
            verify_artifact_signature(&unsigned, &verifier, true),
            Err(UpdateError::UnsignedUpdate)
        );
    }

    #[test]
    fn unavailable_verifier_refuses_all_signatures() {
        let signed = manifest("goodsig");
        assert_eq!(
            verify_manifest_signature(&signed, &UnavailableSignatureVerifier, true),
            Err(UpdateError::SignatureVerificationUnavailable)
        );
    }
}
