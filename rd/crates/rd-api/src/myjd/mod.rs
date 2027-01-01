//! MyJD protocol primitives: crypto, envelopes, device socket types.
//!
//! Live relay transport (client, reverse socket, direct connect, diff/patch) is
//! implemented in later milestones; this module exposes the wire contract types.

pub mod crypto;
pub mod device;
pub mod envelope;

pub use crypto::{
    append_signature, constant_time_eq, create_secret, decrypt_base64, decrypt_bytes,
    encrypt_base64, encrypt_bytes, encryption_token, sign_query, update_encryption_token,
    verify_query_signature, KeyAndIv, SecretDomain,
};
pub use device::{
    generate_device_id, generate_session_token, parse_device_request_line, select_response_token,
    write_session_file, DeviceConnectionStatus, DeviceRequest,
};
pub use envelope::{
    parse_rsajson, ErrorResponse, JSonRequest, MyJdResponse, RsaJsonMessage, RsaSecretPayload,
    SecretPusher,
};
