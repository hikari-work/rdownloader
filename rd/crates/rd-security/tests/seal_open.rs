//! Tests for rd-security: envelopes, key file policy, secret stores,
//! redaction, and constant-time comparison.

use rd_security::{
    constant_time_eq, redact, FileSecretStore, KeyStore, MasterKey, MemorySecretStore, SecretBytes,
    SecretStore, SecretString, SecurityError,
};

fn test_keystore() -> KeyStore {
    KeyStore::from_master_key(MasterKey::generate().expect("generate key"))
}

#[test]
fn seal_open_roundtrip_and_nonce_uniqueness() {
    let ks = test_keystore();
    let first = ks
        .seal(b"super secret", b"accounts:1:password")
        .expect("seal");
    let second = ks
        .seal(b"super secret", b"accounts:1:password")
        .expect("seal");
    assert!(first.starts_with("rdsec1:"), "envelope prefix: {first}");
    assert_ne!(first, second, "nonces must differ per seal");
    let opened = ks.open(&first, b"accounts:1:password").expect("open");
    assert_eq!(&opened[..], b"super secret");
    assert!(!first.contains("super secret"));
}

#[test]
fn tamper_detection_fails() {
    use base64::Engine as _;
    let ks = test_keystore();
    let envelope = ks.seal(b"payload", b"aad").expect("seal");
    let body = envelope.strip_prefix("rdsec1:").expect("prefix");
    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("b64");
    // Flip a ciphertext bit.
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    let tampered = format!(
        "rdsec1:{}",
        base64::engine::general_purpose::STANDARD.encode(&raw)
    );
    assert!(matches!(
        ks.open(&tampered, b"aad"),
        Err(SecurityError::Auth)
    ));
}

#[test]
fn wrong_aad_fails() {
    let ks = test_keystore();
    let envelope = ks.seal(b"payload", b"row:1").expect("seal");
    assert!(matches!(
        ks.open(&envelope, b"row:2"),
        Err(SecurityError::Auth)
    ));
    assert!(matches!(
        ks.open("not-an-envelope", b"row:1"),
        Err(SecurityError::InvalidEnvelope)
    ));
    assert!(matches!(
        ks.open("rdsec1:AAAA", b"row:1"),
        Err(SecurityError::InvalidEnvelope)
    ));
}

#[test]
fn key_file_requires_explicit_provisioning_and_permissions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();

    // No silent fallback: opening a missing key file fails and creates nothing.
    assert!(matches!(
        KeyStore::load(home, "pw"),
        Err(SecurityError::KeyUnavailable(_))
    ));
    assert!(!KeyStore::key_file_path(home).exists());

    let created = KeyStore::open_or_create(home, "pw").expect("create");
    let key_path = KeyStore::key_file_path(home);
    assert!(key_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "key.kdf must be 0600");
    }

    let envelope = created.seal(b"hello", b"aad").expect("seal");
    let reopened = KeyStore::load(home, "pw").expect("reopen");
    assert_eq!(
        &reopened.open(&envelope, b"aad").expect("open")[..],
        b"hello"
    );

    assert!(matches!(
        KeyStore::load(home, "wrong"),
        Err(SecurityError::InvalidPassphrase)
    ));

    // Existing key file is never overwritten by open_or_create.
    let _again = KeyStore::open_or_create(home, "pw").expect("reuse");
    assert_eq!(&_again.open(&envelope, b"aad").expect("open")[..], b"hello");
}

#[test]
fn weak_kdf_parameters_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    KeyStore::open_or_create(home, "pw").expect("create");
    let key_path = KeyStore::key_file_path(home);
    let text = std::fs::read_to_string(&key_path).expect("read");
    let mut json: serde_json::Value = serde_json::from_str(&text).expect("json");
    json["m_kib"] = serde_json::json!(1024);
    std::fs::write(&key_path, serde_json::to_vec(&json).expect("ser")).expect("write");
    assert!(matches!(
        KeyStore::load(home, "pw"),
        Err(SecurityError::WeakParameters)
    ));
}

#[test]
fn secret_types_redact_and_expose() {
    let s = SecretString::new("hunter2".to_owned());
    assert_eq!(format!("{s:?}"), "[redacted]");
    assert_eq!(format!("{s}"), "[redacted]");
    assert_eq!(s.expose_secret(), "hunter2");

    let b = SecretBytes::from_slice(b"token");
    assert_eq!(format!("{b:?}"), "[redacted]");
    assert_eq!(format!("{b}"), "[redacted]");
    assert_eq!(b.expose_secret(), b"token");
}

#[test]
fn memory_and_file_secret_stores_roundtrip() {
    let memory = MemorySecretStore::new();
    memory
        .set("myjd", &SecretBytes::from_slice(b"p@ss"))
        .expect("set");
    assert_eq!(
        memory
            .get("myjd")
            .expect("get")
            .expect("some")
            .expose_secret(),
        b"p@ss"
    );
    assert_eq!(memory.list().expect("list"), vec!["myjd".to_owned()]);
    assert!(memory.remove("myjd").expect("remove"));
    assert!(memory.get("myjd").expect("get").is_none());

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    let key = KeyStore::open_or_create(home, "pw").expect("key");
    let store = FileSecretStore::open(home, key).expect("store");
    store
        .set("proxy:http", &SecretBytes::from_slice(b"proxy-secret"))
        .expect("set");
    assert_eq!(store.list().expect("list"), vec!["proxy:http".to_owned()]);
    let raw = std::fs::read(store.path()).expect("read secrets file");
    let text = String::from_utf8_lossy(&raw);
    assert!(!text.contains("proxy-secret"), "plaintext leaked: {text}");
    assert!(text.contains("rdsec1:"));

    let key2 = KeyStore::load(home, "pw").expect("reopen key");
    let reopened = FileSecretStore::open(home, key2).expect("reopen store");
    assert_eq!(
        reopened
            .get("proxy:http")
            .expect("get")
            .expect("some")
            .expose_secret(),
        b"proxy-secret"
    );
    assert!(reopened.remove("proxy:http").expect("remove"));
    assert!(!reopened.remove("proxy:http").expect("remove again"));
}

#[test]
fn redaction_scrubs_headers_urls_and_tokens() {
    let auth = "Authorization: Bearer abc123def";
    assert_eq!(redact(auth), "Authorization: [redacted]");
    let cookie = "Cookie: session=xyz; other=1";
    assert_eq!(redact(cookie), "Cookie: [redacted]");

    let url = "GET https://user:pa55@example.com/path?token=sekret&page=2&password=pw1";
    let redacted = redact(url);
    assert!(!redacted.contains("pa55"), "{redacted}");
    assert!(!redacted.contains("sekret"), "{redacted}");
    assert!(!redacted.contains("pw1"), "{redacted}");
    assert!(redacted.contains("page=2"), "{redacted}");
    assert!(redacted.contains("example.com/path"), "{redacted}");

    let plain = "downloaded file.zip from example.com ok";
    assert_eq!(redact(plain), plain);
}

#[test]
fn constant_time_compare() {
    assert!(constant_time_eq(b"token-123", b"token-123"));
    assert!(!constant_time_eq(b"token-123", b"token-124"));
    assert!(!constant_time_eq(b"token", b"token-123"));
}
