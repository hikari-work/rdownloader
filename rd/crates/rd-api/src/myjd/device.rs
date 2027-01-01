//! MyJD device reverse-socket protocol types (doc 15 §4).
//!
//! No live socket client/transport here; these are the wire-level types the
//! device task and tests build on.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use rand::rngs::OsRng;
use rand::TryRngCore as _;
use sha2::{Digest, Sha256};

use crate::error::MyJdError;
use crate::myjd::crypto;

/// One-byte handshake status returned by the MyJD relay (`DeviceConnectionStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceConnectionStatus {
    /// 0: session token invalid.
    Token = 0,
    /// 1: established.
    Ok = 1,
    /// 2: established plus sync mark.
    OkSync = 2,
    /// 4: normal keepalive close plus sync mark.
    Keepalive = 4,
    /// 5: session not bound to a device.
    Unbound = 5,
    /// 6: outdated session.
    Outdated = 6,
    /// 7: server overloaded.
    Overload = 7,
    /// 8: server maintenance.
    Maintenance = 8,
}

impl DeviceConnectionStatus {
    /// Maps a wire status byte; unknown bytes are a protocol error.
    ///
    /// # Errors
    /// Returns [`MyJdError::UnknownStatus`] for bytes outside the 8 known values.
    pub fn from_byte(byte: u8) -> Result<Self, MyJdError> {
        match byte {
            0 => Ok(Self::Token),
            1 => Ok(Self::Ok),
            2 => Ok(Self::OkSync),
            4 => Ok(Self::Keepalive),
            5 => Ok(Self::Unbound),
            6 => Ok(Self::Outdated),
            7 => Ok(Self::Overload),
            8 => Ok(Self::Maintenance),
            other => Err(MyJdError::UnknownStatus(other)),
        }
    }

    /// Wire byte value.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// True for statuses where the socket serves requests.
    #[must_use]
    pub const fn is_established(self) -> bool {
        matches!(self, Self::Ok | Self::OkSync)
    }
}

/// Parsed device request line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRequest {
    /// 40-character lowercase hex session token.
    pub session_token: String,
    /// 32-character lowercase hex device id.
    pub device_id: String,
    /// RemoteAPI namespace.
    pub namespace: String,
    /// RemoteAPI method.
    pub method: String,
}

impl DeviceRequest {
    /// Rewrites `/t_<token>_<deviceid>/ns/method` to `/ns/method`.
    #[must_use]
    pub fn rewritten_path(&self) -> String {
        format!("/{}/{}", self.namespace, self.method)
    }
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses `[/]t_<40hex>_<32hex>/<namespace>/<method>`; accepts an HTTP request
/// line prefix (`POST /t_.../ns/method HTTP/1.1`) by taking the first token.
///
/// # Errors
/// Returns [`MyJdError::InvalidRequestLine`] on any shape mismatch.
pub fn parse_device_request_line(line: &str) -> Result<DeviceRequest, MyJdError> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let first = tokens
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MyJdError::InvalidRequestLine("empty request line".to_owned()))?;
    // HTTP request lines (`POST /t_... HTTP/1.1`) carry the path as the second token.
    let target = if tokens.len() >= 2 && !first.starts_with('/') && !first.starts_with("t_") {
        tokens[1]
    } else {
        first
    };
    let path = target.strip_prefix('/').unwrap_or(target);
    let rest = path
        .strip_prefix("t_")
        .ok_or_else(|| MyJdError::InvalidRequestLine("missing t_ prefix".to_owned()))?;
    let (session_token, after_token) = rest
        .split_once('_')
        .ok_or_else(|| MyJdError::InvalidRequestLine("missing _ after session token".to_owned()))?;
    if !is_hex_len(session_token, 40) {
        return Err(MyJdError::InvalidRequestLine(format!(
            "session token must be 40 hex chars, got {}",
            session_token.len()
        )));
    }
    let (device_id, action) = after_token.split_once('/').ok_or_else(|| {
        MyJdError::InvalidRequestLine("missing action after device id".to_owned())
    })?;
    if !is_hex_len(device_id, 32) {
        return Err(MyJdError::InvalidRequestLine(format!(
            "device id must be 32 hex chars, got {}",
            device_id.len()
        )));
    }
    let mut parts = action.split('/');
    let namespace = parts.next().unwrap_or("");
    let method = parts.next().unwrap_or("");
    if parts.next().is_some() || !valid_segment(namespace) || !valid_segment(method) {
        return Err(MyJdError::InvalidRequestLine(format!(
            "invalid action path: {action}"
        )));
    }
    Ok(DeviceRequest {
        session_token: session_token.to_ascii_lowercase(),
        device_id: device_id.to_ascii_lowercase(),
        namespace: namespace.to_owned(),
        method: method.to_owned(),
    })
}

/// Derives the stable 32-hex device id from the per-install secret.
#[must_use]
pub fn generate_device_id(install_secret: &[u8]) -> String {
    let digest = Sha256::digest(install_secret);
    hex::encode(&digest[..16])
}

/// Generates a 40-hex-character session token from 20 random bytes.
#[must_use]
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 20];
    if OsRng.try_fill_bytes(&mut bytes).is_err() {
        // OsRng failure is unrecoverable for session material; panic with context
        // rather than issuing a weak predictable token.
        panic!("os random unavailable for session token");
    }
    hex::encode(bytes)
}

/// Picks the encryption token for a device-socket response: the device token
/// when the request carries the device session token, otherwise the server token.
#[must_use]
pub fn select_response_token<'a>(
    request_session_token: &str,
    device_session_token: &str,
    server_token: &'a [u8; 32],
    device_token: &'a [u8; 32],
) -> &'a [u8; 32] {
    if crypto::constant_time_eq(
        request_session_token.as_bytes(),
        device_session_token.as_bytes(),
    ) {
        device_token
    } else {
        server_token
    }
}

/// Writes a session file atomically with mode 0600 on Unix.
///
/// # Errors
/// Returns the underlying I/O error when directory, write, rename, or chmod fails.
pub fn write_session_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    {
        let mut file = options.open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> String {
        "a".repeat(40)
    }

    fn device() -> String {
        "b".repeat(32)
    }

    #[test]
    fn status_byte_mapping_covers_all_eight_values() {
        let expected = [
            (0u8, DeviceConnectionStatus::Token, false),
            (1, DeviceConnectionStatus::Ok, true),
            (2, DeviceConnectionStatus::OkSync, true),
            (4, DeviceConnectionStatus::Keepalive, false),
            (5, DeviceConnectionStatus::Unbound, false),
            (6, DeviceConnectionStatus::Outdated, false),
            (7, DeviceConnectionStatus::Overload, false),
            (8, DeviceConnectionStatus::Maintenance, false),
        ];
        for (byte, status, established) in expected {
            let parsed = DeviceConnectionStatus::from_byte(byte).expect("known byte");
            assert_eq!(parsed, status);
            assert_eq!(parsed.as_byte(), byte);
            assert_eq!(parsed.is_established(), established);
        }
        for unknown in [3u8, 9, 255] {
            assert_eq!(
                DeviceConnectionStatus::from_byte(unknown),
                Err(MyJdError::UnknownStatus(unknown))
            );
        }
    }

    #[test]
    fn request_line_parses_and_rewrites() {
        let line = format!("/t_{}_{}/downloadsV2/queryLinks", token(), device());
        let parsed = parse_device_request_line(&line).expect("parse");
        assert_eq!(parsed.session_token, token());
        assert_eq!(parsed.device_id, device());
        assert_eq!(parsed.namespace, "downloadsV2");
        assert_eq!(parsed.method, "queryLinks");
        assert_eq!(parsed.rewritten_path(), "/downloadsV2/queryLinks");

        let http_line = format!("POST /t_{}_{}/myjd/version HTTP/1.1", token(), device());
        let parsed_http = parse_device_request_line(&http_line).expect("parse http line");
        assert_eq!(parsed_http.rewritten_path(), "/myjd/version");
    }

    #[test]
    fn request_line_rejects_bad_shapes() {
        let bad = [
            String::new(),
            format!("t_{}/downloadsV2/queryLinks", "a".repeat(39)),
            format!("t_{}_{}/downloadsV2/queryLinks", "g".repeat(40), device()),
            format!("/t_{}_{}/downloadsV2", token(), device()),
            format!("/t_{}_{}/downloadsV2/queryLinks/extra", token(), device()),
            format!("/x_{}_{}/downloadsV2/queryLinks", token(), device()),
            format!("/t_{}_{}/../etc", token(), device()),
        ];
        for line in bad {
            assert!(
                parse_device_request_line(&line).is_err(),
                "accepted {line:?}"
            );
        }
    }

    #[test]
    fn device_id_is_stable_and_32_hex() {
        let id1 = generate_device_id(b"install-secret");
        let id2 = generate_device_id(b"install-secret");
        let other = generate_device_id(b"other-secret");
        assert_eq!(id1, id2);
        assert_ne!(id1, other);
        assert_eq!(id1.len(), 32);
        assert!(id1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn session_token_is_40_hex_and_random() {
        let a = generate_session_token();
        let b = generate_session_token();
        assert_eq!(a.len(), 40);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn response_token_selection_prefers_device_for_own_session() {
        let server_token = [1u8; 32];
        let device_token = [2u8; 32];
        assert_eq!(
            select_response_token("devtoken", "devtoken", &server_token, &device_token),
            &device_token
        );
        assert_eq!(
            select_response_token("other", "devtoken", &server_token, &device_token),
            &server_token
        );
    }

    #[test]
    fn session_file_is_written_with_0600_mode() {
        let dir = std::env::temp_dir().join(format!("rd-api-session-{}", std::process::id()));
        let path = dir.join("myjd.session.json");
        write_session_file(&path, b"{\"session\":\"x\"}").expect("write");
        assert_eq!(fs::read(&path).expect("read"), b"{\"session\":\"x\"}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
