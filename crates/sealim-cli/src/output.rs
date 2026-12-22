use std::io::{self, Write};

use sealim_core::{ResultCode, Verification};

use crate::exit::CliError;
use crate::trustout;

pub fn format_issued_at_rfc3339(secs: u64) -> String {
    trustout::format_unix_rfc3339(secs as i64)
}

fn describe_flags(flags: u8) -> String {
    use sealim_core::{FLAG_CLAIMS_PRESENT, FLAG_REGISTRY};
    let mut parts = Vec::new();
    if flags & FLAG_CLAIMS_PRESENT != 0 {
        parts.push("visible_claims");
    }
    if flags & FLAG_REGISTRY != 0 {
        parts.push("registry");
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

pub fn print_verification(v: &Verification, json: bool) -> Result<(), CliError> {
    if json {
        print_verification_json(v)?;
    } else {
        print_verification_text(v)?;
    }
    Ok(())
}

fn print_verification_text(v: &Verification) -> Result<(), CliError> {
    let mut out = io::stdout();
    writeln!(out, "{}", v.code.as_str()).map_err(|e| CliError::io(e.to_string()))?;

    // SPEC section 6: show issuer name and claims from step 7 onwards.
    let show_detail = matches!(
        v.code,
        ResultCode::Valid
            | ResultCode::ValidClaimsOnly
            | ResultCode::StatusUnknown
            | ResultCode::HashMismatch
            | ResultCode::KeyNotValidAtIssue
            | ResultCode::Revoked
            | ResultCode::Superseded
    );

    if show_detail {
        if let Some(issuer) = &v.issuer {
            writeln!(out, "issuer: {}", issuer.name).map_err(|e| CliError::io(e.to_string()))?;
        }
        for (k, val) in &v.claims {
            writeln!(out, "claim {k}: {val}").map_err(|e| CliError::io(e.to_string()))?;
        }
    }

    if let Some(detail) = &v.detail {
        writeln!(out, "detail: {detail}").map_err(|e| CliError::io(e.to_string()))?;
    }

    Ok(())
}

fn print_verification_json(v: &Verification) -> Result<(), CliError> {
    use serde_json::json;

    let (doc_id, key_id, issued_at) = match &v.payload {
        Some(p) => (
            Some(hex::encode(p.doc_id)),
            Some(hex::encode(p.key_id)),
            Some(p.issued_at),
        ),
        None => (None, None, None),
    };

    let claims: Vec<[String; 2]> = v
        .claims
        .iter()
        .map(|(k, val)| [k.clone(), val.clone()])
        .collect();

    let obj = json!({
        "code": v.code.as_str(),
        "issuer": v.issuer.as_ref().map(|i| &i.name),
        "claims": claims,
        "doc_id": doc_id,
        "key_id": key_id,
        "issued_at": issued_at,
        "detail": v.detail,
    });

    let mut out = io::stdout();
    writeln!(out, "{}", serde_json::to_string(&obj).unwrap())
        .map_err(|e| CliError::io(e.to_string()))?;
    Ok(())
}

pub fn print_inspection(
    payload: &sealim_core::Payload,
    trust_issuer: Option<&sealim_core::IssuerEntry>,
    json: bool,
) -> Result<(), CliError> {
    if json {
        print_inspect_json(payload, trust_issuer)
    } else {
        print_inspect_text(payload, trust_issuer)
    }
}

fn print_inspect_text(
    p: &sealim_core::Payload,
    trust_issuer: Option<&sealim_core::IssuerEntry>,
) -> Result<(), CliError> {
    let mut out = io::stdout();
    writeln!(out, "version: {}", p.version).map_err(|e| CliError::io(e.to_string()))?;
    writeln!(
        out,
        "flags: 0x{:02x} ({})",
        p.flags,
        describe_flags(p.flags)
    )
    .map_err(|e| CliError::io(e.to_string()))?;
    writeln!(out, "key_id: {}", hex::encode(p.key_id)).map_err(|e| CliError::io(e.to_string()))?;
    writeln!(out, "doc_id: {}", hex::encode(p.doc_id)).map_err(|e| CliError::io(e.to_string()))?;
    writeln!(out, "issued_at: {}", format_issued_at_rfc3339(p.issued_at))
        .map_err(|e| CliError::io(e.to_string()))?;
    if let Some(entry) = trust_issuer {
        writeln!(out, "issuer: {}", entry.name).map_err(|e| CliError::io(e.to_string()))?;
        writeln!(
            out,
            "key_valid_from: {}",
            format_issued_at_rfc3339(entry.valid_from as u64)
        )
        .map_err(|e| CliError::io(e.to_string()))?;
        match entry.valid_until {
            Some(u) => writeln!(
                out,
                "key_valid_until: {}",
                format_issued_at_rfc3339(u as u64)
            )
            .map_err(|e| CliError::io(e.to_string()))?,
            None => {
                writeln!(out, "key_valid_until: open").map_err(|e| CliError::io(e.to_string()))?
            }
        }
    }
    writeln!(out, "doc_hash: {}", hex::encode(p.doc_hash))
        .map_err(|e| CliError::io(e.to_string()))?;
    writeln!(out, "signature: {}", hex::encode(p.signature))
        .map_err(|e| CliError::io(e.to_string()))?;
    for (k, v) in p.claims.pairs() {
        writeln!(out, "claim {k}: {v}").map_err(|e| CliError::io(e.to_string()))?;
    }
    Ok(())
}

fn print_inspect_json(
    p: &sealim_core::Payload,
    trust_issuer: Option<&sealim_core::IssuerEntry>,
) -> Result<(), CliError> {
    use serde_json::json;
    let claims: Vec<[String; 2]> = p
        .claims
        .pairs()
        .into_iter()
        .map(|(k, v)| [k.to_string(), v.to_string()])
        .collect();
    let trust_meta = trust_issuer.map(|e| {
        json!({
            "issuer": e.name,
            "valid_from": format_issued_at_rfc3339(e.valid_from as u64),
            "valid_until": e.valid_until.map(|u| format_issued_at_rfc3339(u as u64)),
        })
    });
    let obj = json!({
        "version": p.version,
        "flags": p.flags,
        "flags_description": describe_flags(p.flags),
        "key_id": hex::encode(p.key_id),
        "doc_id": hex::encode(p.doc_id),
        "issued_at": format_issued_at_rfc3339(p.issued_at),
        "doc_hash": hex::encode(p.doc_hash),
        "signature": hex::encode(p.signature),
        "claims": claims,
        "trust": trust_meta,
    });
    let mut out = io::stdout();
    writeln!(out, "{}", serde_json::to_string(&obj).unwrap())
        .map_err(|e| CliError::io(e.to_string()))?;
    Ok(())
}
