//! P2 update interfaces: manifest parsing/validation, version comparison, update client trait
//! and signature verification interface (doc 17 §8, doc 22 U-24). No network calls in P0/P1.

mod client;
mod error;
mod manifest;
mod verify;

pub use client::{DisabledUpdateClient, UpdateCheckRequest, UpdateClient};
pub use error::UpdateError;
pub use manifest::{
    compare_versions, is_newer_version, Channel, Sha256Hex, Signature, UpdateArtifact,
    UpdateManifest,
};
pub use verify::{
    verify_artifact_signature, verify_manifest_signature, SignatureVerifier,
    UnavailableSignatureVerifier,
};
