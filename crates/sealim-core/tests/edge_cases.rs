use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sealim_core::{
    from_qr_text, key_id, seal, test_signing_key_for_tests, to_qr_text, verify, ClaimsBuilder,
    Payload, QrTextError, ResultCode, TrustError, TrustStore, PAYLOAD_MAX_LEN,
};
use sealim_core::{PayloadError, FLAG_CLAIMS_PRESENT};

#[test]
fn empty_claims_seal_roundtrip() {
    let sk = test_signing_key_for_tests();
    let payload = seal(
        &sk,
        Some(b"doc"),
        None,
        ClaimsBuilder::new().build().unwrap(),
        [0xab; 16],
        1_735_689_600,
        0,
    )
    .unwrap();
    let qr = to_qr_text(&payload).unwrap();
    let vk = sk.verifying_key();
    let kid = key_id(&vk);
    let pk_b64 = URL_SAFE_NO_PAD.encode(vk.as_bytes());
    let trust_json = format!(
        r#"{{
  "format": "sealim-trust",
  "version": 1,
  "updated_at": "2026-01-01T00:00:00Z",
  "issuers": [{{
    "name": "Test",
    "key_id": "{}",
    "public_key": "{pk_b64}",
    "valid_from": "2020-01-01T00:00:00Z",
    "valid_until": null
  }}]
}}"#,
        hex::encode(kid)
    );
    let trust = TrustStore::from_file_json(&trust_json).unwrap();
    let v = verify(&qr, Some(b"doc"), &trust, None);
    assert_eq!(v.code, ResultCode::Valid);
}

#[test]
fn max_claims_length_payload() {
    let sk = test_signing_key_for_tests();
    let mut b = ClaimsBuilder::new();
    b.insert("r", "x".repeat(140)).unwrap();
    let payload = seal(
        &sk,
        Some(b"z"),
        None,
        b.build().unwrap(),
        [0xcd; 16],
        1,
        FLAG_CLAIMS_PRESENT,
    )
    .unwrap();
    let bytes = payload.to_bytes().unwrap();
    assert!(bytes.len() <= PAYLOAD_MAX_LEN);
    let qr = to_qr_text(&payload).unwrap();
    assert!(from_qr_text(&qr).is_ok());
}

#[test]
fn trust_rejects_duplicate_key_ids() {
    let sk = test_signing_key_for_tests();
    let vk = sk.verifying_key();
    let kid_hex = hex::encode(key_id(&vk));
    let pk = URL_SAFE_NO_PAD.encode(vk.as_bytes());
    let json = format!(
        r#"{{
  "format": "sealim-trust",
  "version": 1,
  "updated_at": "2026-01-01T00:00:00Z",
  "issuers": [
    {{"name": "A", "key_id": "{kid_hex}", "public_key": "{pk}", "valid_from": "2020-01-01T00:00:00Z", "valid_until": null}},
    {{"name": "B", "key_id": "{kid_hex}", "public_key": "{pk}", "valid_from": "2020-01-01T00:00:00Z", "valid_until": null}}
  ]
}}"#
    );
    assert!(matches!(
        TrustStore::from_file_json(&json),
        Err(TrustError::DuplicateKeyId)
    ));
}

#[test]
fn malformed_base45_is_rejected() {
    assert_eq!(from_qr_text("SL1:??!?"), Err(QrTextError::BadBase45));
}

#[test]
fn payload_truncated_rejected() {
    let sk = test_signing_key_for_tests();
    let payload = seal(
        &sk,
        Some(b"a"),
        None,
        ClaimsBuilder::new().build().unwrap(),
        [0u8; 16],
        1,
        0,
    )
    .unwrap();
    let mut bytes = payload.to_bytes().unwrap();
    bytes.truncate(bytes.len() - 10);
    assert!(matches!(
        Payload::from_bytes(&bytes),
        Err(PayloadError::LengthMismatch)
    ));
}

#[test]
fn seal_encode_decode_verify_roundtrip() {
    let sk = test_signing_key_for_tests();
    let mut b = ClaimsBuilder::new();
    b.insert("d", "2026-06-01").unwrap();
    b.insert("n", "Test User").unwrap();
    let payload = seal(
        &sk,
        Some(b"roundtrip bytes"),
        None,
        b.build().unwrap(),
        [0x11; 16],
        1_800_000_000,
        FLAG_CLAIMS_PRESENT,
    )
    .unwrap();
    let qr = to_qr_text(&payload).unwrap();
    let decoded = from_qr_text(&qr).unwrap();
    assert_eq!(decoded.doc_id, payload.doc_id);

    let kid = key_id(&sk.verifying_key());
    let pk_b64 = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
    let trust = TrustStore::from_file_json(&format!(
        r#"{{
  "format": "sealim-trust",
  "version": 1,
  "updated_at": "2026-01-01T00:00:00Z",
  "issuers": [{{
    "name": "Issuer",
    "key_id": "{}",
    "public_key": "{pk_b64}",
    "valid_from": "2020-01-01T00:00:00Z",
    "valid_until": null
  }}]
}}"#,
        hex::encode(kid)
    ))
    .unwrap();
    assert_eq!(
        verify(&qr, Some(b"roundtrip bytes"), &trust, None).code,
        ResultCode::Valid
    );
}
