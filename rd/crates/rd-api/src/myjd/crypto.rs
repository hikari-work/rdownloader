//! MyJD wire cryptography (doc 15 §3).
//!
//! Wire-compatible AES-128-CBC without authentication and query-only
//! HMAC-SHA256; TLS is the integrity boundary (SEC-14, SEC-15).

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::Aes128;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::MyJdError;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const SECRET_DOMAIN_SERVER: &str = "server";
const SECRET_DOMAIN_DEVICE: &str = "device";

/// Secret derivation domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretDomain {
    /// `loginSecret` used for server calls.
    Server,
    /// `deviceSecret` used for device sessions.
    Device,
}

impl SecretDomain {
    /// Lowercase domain suffix included in the hash input.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => SECRET_DOMAIN_SERVER,
            Self::Device => SECRET_DOMAIN_DEVICE,
        }
    }
}

/// `SHA256(lowercase(email) + password + lowercase(domain))` (32 bytes, zeroized).
#[must_use]
pub fn create_secret(email: &str, password: &str, domain: SecretDomain) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(email.to_ascii_lowercase().as_bytes());
    hasher.update(password.as_bytes());
    hasher.update(domain.as_str().as_bytes());
    Zeroizing::new(hasher.finalize().into())
}

/// `SHA256(old || update)` chaining used for encryption tokens.
#[must_use]
pub fn update_encryption_token(old: &[u8], update: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(old);
    hasher.update(update);
    Zeroizing::new(hasher.finalize().into())
}

/// Encryption token derived from the secret and the session token hex string.
///
/// `session_token_hex` is the 40-character lowercase hex session token; its
/// ASCII bytes are chained into the hash (doc 15 §3).
#[must_use]
pub fn encryption_token(secret: &[u8], session_token_hex: &str) -> Zeroizing<[u8; 32]> {
    update_encryption_token(secret, session_token_hex.as_bytes())
}

/// AES key and IV split from a 32-byte encryption token: bytes 0-15 IV, 16-31 key.
#[derive(Clone)]
pub struct KeyAndIv(Zeroizing<[u8; 32]>);

impl KeyAndIv {
    /// Splits a 32-byte token with the wire layout IV[0..16] || key[16..32].
    ///
    /// # Errors
    /// Returns [`MyJdError::InvalidPayload`] when fewer than 32 bytes are supplied.
    pub fn from_token(token: &[u8]) -> Result<Self, MyJdError> {
        if token.len() < 32 {
            return Err(MyJdError::InvalidPayload(format!(
                "encryption token too short: {} bytes",
                token.len()
            )));
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&token[..32]);
        Ok(Self(Zeroizing::new(buf)))
    }

    /// 16-byte CBC IV.
    #[must_use]
    pub fn iv(&self) -> [u8; 16] {
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&self.0[..16]);
        iv
    }

    /// 16-byte AES-128 key.
    #[must_use]
    pub fn key(&self) -> [u8; 16] {
        let mut key = [0u8; 16];
        key.copy_from_slice(&self.0[16..]);
        key
    }
}

impl std::fmt::Debug for KeyAndIv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyAndIv([redacted])")
    }
}

/// AES-128-CBC PKCS7 encryption to raw bytes.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] when the token is shorter than 32 bytes.
pub fn encrypt_bytes(token: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, MyJdError> {
    let ki = KeyAndIv::from_token(token)?;
    let enc = Aes128CbcEnc::new(&ki.key().into(), &ki.iv().into());
    Ok(enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

/// AES-128-CBC PKCS7 decryption from raw bytes.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] on short tokens or bad padding.
pub fn decrypt_bytes(token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, MyJdError> {
    let ki = KeyAndIv::from_token(token)?;
    let dec = Aes128CbcDec::new(&ki.key().into(), &ki.iv().into());
    dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| MyJdError::InvalidPayload("invalid aes-cbc ciphertext or padding".to_owned()))
}

/// AES-128-CBC PKCS7 encryption to standard base64.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] when the token is shorter than 32 bytes.
pub fn encrypt_base64(token: &[u8], plaintext: &[u8]) -> Result<String, MyJdError> {
    let ct = encrypt_bytes(token, plaintext)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(ct))
}

/// Decodes standard base64 then decrypts AES-128-CBC PKCS7 ciphertext.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] on bad base64, short token, or bad padding.
pub fn decrypt_base64(token: &[u8], ciphertext_base64: &str) -> Result<Vec<u8>, MyJdError> {
    let ct = base64::engine::general_purpose::STANDARD
        .decode(ciphertext_base64.trim())
        .map_err(|_| MyJdError::InvalidPayload("invalid base64 ciphertext".to_owned()))?;
    decrypt_bytes(token, &ct)
}

/// `hex(HMAC-SHA256(key, query))` in lowercase hex.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] when the key length is invalid for HMAC.
pub fn sign_query(key: &[u8], query: &str) -> Result<String, MyJdError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| MyJdError::InvalidPayload("invalid hmac key".to_owned()))?;
    mac.update(query.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of a lowercase hex query signature.
#[must_use]
pub fn verify_query_signature(key: &[u8], query: &str, signature_hex: &str) -> bool {
    let Ok(expected) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(query.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

/// Appends `&signature=<hex>` (or `?signature=`) over the unsigned query string.
///
/// If `query_without_signature` already contains a `signature=` parameter it is
/// dropped before signing, matching the legacy `sign` rule.
///
/// # Errors
/// Returns [`MyJdError::InvalidPayload`] when the key length is invalid for HMAC.
pub fn append_signature(key: &[u8], query_without_signature: &str) -> Result<String, MyJdError> {
    let trimmed = query_without_signature.trim_start_matches('?');
    let filtered: Vec<&str> = trimmed
        .split('&')
        .filter(|p| !p.is_empty() && !p.starts_with("signature="))
        .collect();
    let unsigned = filtered.join("&");
    let sig = sign_query(key, &unsigned)?;
    if unsigned.is_empty() {
        Ok(format!("signature={sig}"))
    } else {
        Ok(format!("{unsigned}&signature={sig}"))
    }
}

/// Constant-time equality for token comparisons.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed vectors derived independently from the spec formulas
    // (python hashlib/hmac + openssl aes-128-cbc).
    const LOGIN_SECRET_HEX: &str =
        "201759dc0ecd56da17ce64469c0a5fc59c82996fdaf69bd8b36c7749f38be0f6";
    const DEVICE_SECRET_HEX: &str =
        "ea31f6d6c6b150f10428d59f9b5e46d75e2a84b8ec538600955c4ebab985883f";
    const SESSION_TOKEN_HEX: &str = "00112233445566778899aabbccddeeff00112233";
    const ENC_TOKEN_HEX: &str = "8eb16a59e5c85811df5da8533cb82ef6c56985104fbbcc72129875ece60175d0";
    const VECTOR_JSON: &str = r#"{"apiVer":1,"url":"my/connect","rid":1,"params":[],"diffKA":0,"diffID":"","diffType":""}"#;
    const VECTOR_CIPHER_B64: &str = "yXgX4yNMERpiH7INv2OKwdIk7sALYFCY3JmQ5oU9Zh9m0Lv5twIy25bNXle5V4Vws1TmYvVPvZT0X/yTA7C7mHjrHl+1CvdITIZ4GRFzcOSMRIiU/QBc0u3T42JnMnTD";
    const VECTOR_SIG: &str = "9a7f62b06e81fab82aa5fb87e1c42bd568e06d89acbc282ab589b678636e5293";

    #[test]
    fn create_secret_matches_spec_vector() {
        let login = create_secret("Test@Example.COM", "s3cret", SecretDomain::Server);
        assert_eq!(hex::encode(*login), LOGIN_SECRET_HEX);
        let device = create_secret("Test@Example.COM", "s3cret", SecretDomain::Device);
        assert_eq!(hex::encode(*device), DEVICE_SECRET_HEX);
    }

    #[test]
    fn encryption_token_chains_secret_and_hex_session() {
        let login = create_secret("Test@Example.COM", "s3cret", SecretDomain::Server);
        let enc = encryption_token(&login[..], SESSION_TOKEN_HEX);
        assert_eq!(hex::encode(*enc), ENC_TOKEN_HEX);
    }

    #[test]
    fn key_and_iv_layout_is_iv_first_then_key() {
        let token = hex::decode(ENC_TOKEN_HEX).expect("hex");
        let ki = KeyAndIv::from_token(&token).expect("key and iv");
        assert_eq!(hex::encode(ki.iv()), &ENC_TOKEN_HEX[..32]);
        assert_eq!(hex::encode(ki.key()), &ENC_TOKEN_HEX[32..]);
        assert!(KeyAndIv::from_token(&token[..31]).is_err());
    }

    #[test]
    fn aes_cbc_matches_spec_vector_and_roundtrips() {
        let token = hex::decode(ENC_TOKEN_HEX).expect("hex");
        let ct = encrypt_base64(&token, VECTOR_JSON.as_bytes()).expect("encrypt");
        assert_eq!(ct, VECTOR_CIPHER_B64);
        let pt = decrypt_base64(&token, VECTOR_CIPHER_B64).expect("decrypt");
        assert_eq!(pt, VECTOR_JSON.as_bytes());

        for sample in [
            b"".as_slice(),
            b"x",
            b"1234567890123456",
            b"another payload \x00\xff",
        ] {
            let ct = encrypt_bytes(&token, sample).expect("encrypt");
            assert_eq!(ct.len() % 16, 0);
            let rt = decrypt_bytes(&token, &ct).expect("decrypt");
            assert_eq!(rt, sample);
        }
    }

    #[test]
    fn decrypt_rejects_bad_padding_and_base64() {
        let token = hex::decode(ENC_TOKEN_HEX).expect("hex");
        assert!(decrypt_base64(&token, "not base64!!").is_err());
        assert!(decrypt_bytes(&token, &[0u8; 16]).is_err());
    }

    #[test]
    fn query_signature_matches_spec_vector_and_verifies() {
        let login = create_secret("Test@Example.COM", "s3cret", SecretDomain::Server);
        let query = "email=test%40example.com&appkey=RD_test&rid=1";
        let sig = sign_query(&login[..], query).expect("sign");
        assert_eq!(sig, VECTOR_SIG);
        assert!(verify_query_signature(&login[..], query, &sig));
        assert!(!verify_query_signature(&login[..], "email=other", &sig));
        assert!(!verify_query_signature(&login[..], query, "zz"));
        let signed =
            append_signature(&login[..], &format!("?{query}&signature=deadbeef")).expect("append");
        assert_eq!(signed, format!("{query}&signature={VECTOR_SIG}"));
    }

    #[test]
    fn constant_time_eq_matches_slices() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"tokeN"));
        assert!(!constant_time_eq(b"token", b"token2"));
    }
}
