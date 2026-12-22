//! QR text encoding (`SL1:` + base45).

use base45::decode;

use crate::error::{PayloadError, QrTextError};
use crate::payload::Payload;

pub const QR_PREFIX: &str = "SL1:";

/// Trim surrounding whitespace from pasted or file-copied QR text.
pub fn trim_qr_text(text: &str) -> &str {
    text.trim()
}

pub fn to_qr_text(payload: &Payload) -> Result<String, PayloadError> {
    let bytes = payload.to_bytes()?;
    let encoded = base45::encode(&bytes);
    Ok(format!("{QR_PREFIX}{encoded}"))
}

pub fn from_qr_text(text: &str) -> Result<Payload, QrTextError> {
    let text = trim_qr_text(text);
    if !text.starts_with(QR_PREFIX) {
        return Err(QrTextError::BadPrefix);
    }
    let b45 = trim_qr_text(&text[QR_PREFIX.len()..]);
    if b45.is_empty() {
        return Err(QrTextError::Empty);
    }
    if !b45.chars().all(base45_char) {
        return Err(QrTextError::BadBase45);
    }
    let bytes = decode(b45).map_err(|_| QrTextError::BadBase45)?;
    if bytes.is_empty() {
        return Err(QrTextError::Empty);
    }
    if base45::encode(&bytes) != b45 {
        return Err(QrTextError::BadBase45);
    }
    Payload::from_bytes(&bytes).map_err(QrTextError::from)
}

fn base45_char(c: char) -> bool {
    matches!(c, '0'..='9' | 'A'..='Z' | ' ' | '$' | '%' | '*' | '+' | '-' | '.' | '/' | ':')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::ClaimsBuilder;
    use crate::payload::FLAG_CLAIMS_PRESENT;
    use crate::sign::{seal, test_signing_key_for_tests};

    #[test]
    fn qr_round_trip() {
        let sk = test_signing_key_for_tests();
        let mut b = ClaimsBuilder::new();
        b.insert("d", "2026-01-15").unwrap();
        b.insert("n", "Jane Kila").unwrap();
        b.insert("t", "BSc Computing").unwrap();
        let payload = seal(
            &sk,
            Some(b"example file"),
            None,
            b.build().unwrap(),
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10,
            ],
            1_735_689_600,
            FLAG_CLAIMS_PRESENT,
        )
        .unwrap();
        let qr = to_qr_text(&payload).unwrap();
        assert!(qr.starts_with(QR_PREFIX));
        let decoded = from_qr_text(&qr).unwrap();
        assert_eq!(decoded.doc_hash, payload.doc_hash);
    }

    #[test]
    fn trims_surrounding_whitespace() {
        let sk = test_signing_key_for_tests();
        let payload = seal(
            &sk,
            Some(b"x"),
            None,
            ClaimsBuilder::new().build().unwrap(),
            [0u8; 16],
            1,
            0,
        )
        .unwrap();
        let qr = to_qr_text(&payload).unwrap();
        let padded = format!("\n {qr} \r\n");
        let decoded = from_qr_text(&padded).unwrap();
        assert_eq!(decoded.doc_hash, payload.doc_hash);
    }

    #[test]
    fn rejects_lowercase_prefix() {
        assert_eq!(from_qr_text("sl1:ABC"), Err(QrTextError::BadPrefix));
    }

    #[test]
    fn rejects_trailing_base45_garbage() {
        let sk = test_signing_key_for_tests();
        let payload = seal(
            &sk,
            Some(b"x"),
            None,
            ClaimsBuilder::new().build().unwrap(),
            [1u8; 16],
            1,
            0,
        )
        .unwrap();
        let mut qr = to_qr_text(&payload).unwrap();
        qr.push('0');
        assert_eq!(from_qr_text(&qr), Err(QrTextError::BadBase45));
    }
}
