//! MyJD JSON envelopes, error payloads, and the rsajson secret-push surface.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::MyJdError;
use crate::myjd::crypto;

/// MyJD request envelope (`JsonRequest.java`), exact camelCase wire fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JSonRequest {
    /// Always 1 for current clients.
    #[serde(rename = "apiVer")]
    pub api_ver: i32,
    /// Action path, e.g. `my/connect` or `downloadsV2/queryLinks`.
    pub url: String,
    /// Monotonic request id.
    pub rid: i64,
    /// Positional parameters.
    pub params: Vec<Value>,
    /// Keep-alive seconds for server-side payload cache.
    #[serde(rename = "diffKA")]
    pub diff_ka: i64,
    /// Client's last known payload digest.
    #[serde(rename = "diffID")]
    pub diff_id: String,
    /// `"patch"` to request a diff payload.
    #[serde(rename = "diffType")]
    pub diff_type: String,
}

impl JSonRequest {
    /// Builds a request with default diff fields.
    #[must_use]
    pub fn new(url: impl Into<String>, rid: i64, params: Vec<Value>) -> Self {
        Self {
            api_ver: 1,
            url: url.into(),
            rid,
            params,
            diff_ka: 0,
            diff_id: String::new(),
            diff_type: String::new(),
        }
    }

    /// Encodes the request body: plaintext JSON without a session, otherwise
    /// base64(AES-128-CBC(json, keyAndIV)).
    ///
    /// # Errors
    /// Returns [`MyJdError::InvalidPayload`] on serialization or crypto failure.
    pub fn encode_body(&self, encryption_token: Option<&[u8]>) -> Result<Vec<u8>, MyJdError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| MyJdError::InvalidPayload(format!("request serialize failed: {e}")))?;
        match encryption_token {
            Some(token) => Ok(crypto::encrypt_base64(token, &json)?.into_bytes()),
            None => Ok(json),
        }
    }

    /// Decodes a request body using the optional encryption token.
    ///
    /// # Errors
    /// Returns [`MyJdError::InvalidPayload`] on bad base64, ciphertext, or JSON.
    pub fn decode_body(body: &[u8], encryption_token: Option<&[u8]>) -> Result<Self, MyJdError> {
        let json = match encryption_token {
            Some(token) => {
                let text = std::str::from_utf8(body).map_err(|_| {
                    MyJdError::InvalidPayload("body is not utf-8 base64".to_owned())
                })?;
                crypto::decrypt_base64(token, text)?
            }
            None => body.to_vec(),
        };
        serde_json::from_slice(&json)
            .map_err(|e| MyJdError::InvalidPayload(format!("invalid request json: {e}")))
    }
}

/// MyJD response envelope (`ObjectData.java`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MyJdResponse {
    /// Echoed request id.
    pub rid: i64,
    /// Result payload.
    pub data: Value,
    /// Digest of `data` when diff caching is active.
    #[serde(rename = "diffID", skip_serializing_if = "Option::is_none")]
    pub diff_id: Option<String>,
    /// `"patch"` when `data` carries a patch text.
    #[serde(rename = "diffType", skip_serializing_if = "Option::is_none")]
    pub diff_type: Option<String>,
}

impl MyJdResponse {
    /// Wraps a result with no diff metadata.
    #[must_use]
    pub fn new(rid: i64, data: Value) -> Self {
        Self {
            rid,
            data,
            diff_id: None,
            diff_type: None,
        }
    }

    /// Applies the apiVer rule: apiVer > 0 wraps in `{rid,data}`, apiVer <= 0 returns raw data.
    #[must_use]
    pub fn render(self, api_ver: i32) -> Value {
        if api_ver <= 0 {
            self.data
        } else {
            serde_json::to_value(self).unwrap_or(Value::Null)
        }
    }
}

/// MyJD error envelope (`ErrorResponse.java`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// `MYJD`, `DEVICE`, or `UNKNOWN`.
    pub src: String,
    /// Wire enum name of the error type.
    #[serde(rename = "type")]
    pub error_type: String,
}

impl ErrorResponse {
    /// Builds an error envelope from a protocol error.
    #[must_use]
    pub fn from_error(error: &MyJdError) -> Self {
        match error {
            MyJdError::Protocol { origin, kind, .. } => Self {
                src: match origin {
                    crate::error::MyJdErrorSource::MyJd => "MYJD".to_owned(),
                    crate::error::MyJdErrorSource::Device => "DEVICE".to_owned(),
                    crate::error::MyJdErrorSource::Unknown => "UNKNOWN".to_owned(),
                },
                error_type: kind.clone(),
            },
            _ => Self {
                src: "UNKNOWN".to_owned(),
                error_type: "BAD_REQUEST".to_owned(),
            },
        }
    }
}

/// Decrypted end-to-end secret payload pushed over `rsajson`.
///
/// This crate only models and validates the JSON shape. RSA key exchange and
/// AES framing are P1 and belong to the transport layer; no crypto happens here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RsaSecretPayload {
    /// Secret kind, e.g. `account`.
    #[serde(rename = "type")]
    pub secret_type: String,
    /// Hoster id when the secret is an account credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hoster: Option<String>,
    /// Login name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Forward-compatible extra fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl RsaSecretPayload {
    /// Validates that the payload has a kind and at least one credential field.
    ///
    /// # Errors
    /// Returns [`MyJdError::InvalidPayload`] on empty kind or missing fields.
    pub fn validate(&self) -> Result<(), MyJdError> {
        if self.secret_type.trim().is_empty() {
            return Err(MyJdError::InvalidPayload("missing secret type".to_owned()));
        }
        if self.hoster.as_deref().unwrap_or("").trim().is_empty()
            && self.username.is_none()
            && self.password.is_none()
            && self.extra.is_empty()
        {
            return Err(MyJdError::InvalidPayload(
                "secret payload has no fields".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Interface for pushing a decrypted secret into the local service layer.
///
/// Implementations are supplied by the host; this crate performs no RSA or AES
/// operations for `rsajson` (P1 work).
#[async_trait::async_trait]
pub trait SecretPusher: Send + Sync {
    /// Stores or applies one secret payload.
    ///
    /// # Errors
    /// Returns [`MyJdError`] when the payload is rejected or storage fails.
    async fn push_secret(&self, payload: &RsaSecretPayload) -> Result<(), MyJdError>;
}

/// One `application/rsajson` body split into its encrypted key and ciphertext parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaJsonMessage {
    /// First base64 segment: RSA-encrypted `hex(iv || key)`.
    pub encrypted_key: String,
    /// Second base64 segment: AES-encrypted JSON payload.
    pub ciphertext: String,
}

/// Splits an `application/rsajson` body into `key|ciphertext` and validates both are base64.
///
/// Does not decrypt; decryption requires the device RSA private key (P1).
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] on a missing separator or invalid base64.
pub fn parse_rsajson(body: &str) -> Result<RsaJsonMessage, MyJdError> {
    let trimmed = body.trim();
    let (key, ct) = trimmed.split_once('|').ok_or_else(|| {
        MyJdError::InvalidPayload("rsajson body missing '|' separator".to_owned())
    })?;
    let engine = base64::engine::general_purpose::STANDARD;
    engine
        .decode(key.trim())
        .map_err(|_| MyJdError::InvalidPayload("rsajson key is not base64".to_owned()))?;
    engine
        .decode(ct.trim())
        .map_err(|_| MyJdError::InvalidPayload("rsajson ciphertext is not base64".to_owned()))?;
    if key.trim().is_empty() || ct.trim().is_empty() {
        return Err(MyJdError::InvalidPayload(
            "rsajson segment is empty".to_owned(),
        ));
    }
    Ok(RsaJsonMessage {
        encrypted_key: key.trim().to_owned(),
        ciphertext: ct.trim().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_envelope_roundtrips_exact_field_names() {
        let req = JSonRequest::new("downloadsV2/queryLinks", 42, vec![json!({"startAt": 0})]);
        let text = serde_json::to_string(&req).expect("serialize");
        assert!(text.contains(r#""apiVer":1"#));
        assert!(text.contains(r#""diffKA":0"#));
        assert!(text.contains(r#""diffID":"""#));
        assert!(text.contains(r#""diffType":"""#));
        let back: JSonRequest = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(back, req);
    }

    #[test]
    fn response_render_honors_api_ver() {
        let wrapped = MyJdResponse::new(7, json!({"ok": true})).render(1);
        assert_eq!(wrapped["rid"], 7);
        assert_eq!(wrapped["data"]["ok"], true);
        let raw = MyJdResponse::new(7, json!({"ok": true})).render(0);
        assert_eq!(raw, json!({"ok": true}));
    }

    #[test]
    fn encode_decode_body_roundtrip_with_token() {
        let token = [7u8; 32];
        let req = JSonRequest::new("my/connect", 9, Vec::new());
        let body = req.encode_body(Some(&token)).expect("encode");
        let text = std::str::from_utf8(&body).expect("base64 ascii");
        assert_ne!(text, serde_json::to_string(&req).expect("json"));
        let back = JSonRequest::decode_body(&body, Some(&token)).expect("decode");
        assert_eq!(back, req);
    }

    #[test]
    fn rsajson_split_validates_base64() {
        let msg = parse_rsajson("aGVsbG8=|d29ybGQ=").expect("parse");
        assert_eq!(msg.encrypted_key, "aGVsbG8=");
        assert_eq!(msg.ciphertext, "d29ybGQ=");
        assert!(parse_rsajson("missing-separator").is_err());
        assert!(parse_rsajson("!!!|d29ybGQ=").is_err());
    }

    #[test]
    fn rsa_secret_payload_validation() {
        let empty = RsaSecretPayload {
            secret_type: "account".to_owned(),
            hoster: None,
            username: None,
            password: None,
            extra: BTreeMap::new(),
        };
        assert!(empty.validate().is_err());
        let ok = RsaSecretPayload {
            hoster: Some("example.com".to_owned()),
            password: Some("pw".to_owned()),
            ..empty
        };
        assert!(ok.validate().is_ok());
    }
}
