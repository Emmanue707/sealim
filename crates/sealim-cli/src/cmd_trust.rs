use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use sealim_core::TrustStore;

use crate::exit::CliError;
use crate::trustout::{self, format_unix_rfc3339};

pub struct TrustListOptions {
    pub file: PathBuf,
    pub json: bool,
}

pub struct TrustValidateOptions {
    pub file: PathBuf,
}

pub struct TrustAddOptions {
    pub file: PathBuf,
    pub name: String,
    pub key_id: String,
    pub public_key: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
}

pub struct TrustRetireOptions {
    pub file: PathBuf,
    pub key_id: String,
    pub valid_until: Option<String>,
}

pub fn run_list(opts: TrustListOptions) -> Result<(), CliError> {
    let store = load_trust_file(&opts.file)?;
    if opts.json {
        let rows: Vec<Value> = store
            .issuers()
            .map(|e| {
                json!({
                    "name": e.name,
                    "key_id": hex::encode(e.key_id),
                    "valid_from": format_unix_rfc3339(e.valid_from),
                    "valid_until": e.valid_until.map(format_unix_rfc3339),
                    "registry_url": e.registry_url,
                })
            })
            .collect();
        let mut out = io::stdout();
        writeln!(out, "{}", serde_json::to_string(&rows).unwrap())
            .map_err(|e| CliError::io(e.to_string()))?;
        return Ok(());
    }

    let mut out = io::stdout();
    for e in store.issuers() {
        writeln!(out, "{}", e.name).map_err(|e| CliError::io(e.to_string()))?;
        writeln!(out, "  key_id: {}", hex::encode(e.key_id))
            .map_err(|e| CliError::io(e.to_string()))?;
        writeln!(out, "  valid_from: {}", format_unix_rfc3339(e.valid_from))
            .map_err(|e| CliError::io(e.to_string()))?;
        match e.valid_until {
            Some(u) => writeln!(out, "  valid_until: {}", format_unix_rfc3339(u))
                .map_err(|e| CliError::io(e.to_string()))?,
            None => {
                writeln!(out, "  valid_until: open").map_err(|e| CliError::io(e.to_string()))?
            }
        }
    }
    Ok(())
}

pub fn run_validate(opts: TrustValidateOptions) -> Result<(), CliError> {
    load_trust_file(&opts.file)?;
    let mut out = io::stdout();
    writeln!(out, "ok: {}", opts.file.display()).map_err(|e| CliError::io(e.to_string()))?;
    Ok(())
}

pub fn run_add(opts: TrustAddOptions) -> Result<(), CliError> {
    let mut doc = read_trust_json(&opts.file)?;
    let valid_from = opts.valid_from.unwrap_or_else(trustout::default_valid_from);
    let issuer = json!({
        "name": opts.name,
        "key_id": opts.key_id,
        "public_key": opts.public_key,
        "valid_from": valid_from,
        "valid_until": opts.valid_until,
        "registry_url": null,
    });
    let issuers = doc["issuers"]
        .as_array_mut()
        .ok_or_else(|| CliError::usage("trust file has no issuers array"))?;
    issuers.push(issuer);
    doc["updated_at"] = json!(trustout::rfc3339_now());
    let text = serde_json::to_string_pretty(&doc).map_err(|e| CliError::io(e.to_string()))?;
    TrustStore::from_file_json(&text)
        .map_err(|_| CliError::usage("updated trust file would be invalid"))?;
    fs::write(&opts.file, text)
        .map_err(|e| CliError::io(format!("cannot write {}: {e}", opts.file.display())))?;
    Ok(())
}

pub fn run_retire(opts: TrustRetireOptions) -> Result<(), CliError> {
    let valid_until = opts
        .valid_until
        .unwrap_or_else(trustout::default_valid_from);
    let mut doc = read_trust_json(&opts.file)?;
    let issuers = doc["issuers"]
        .as_array_mut()
        .ok_or_else(|| CliError::usage("trust file has no issuers array"))?;
    let mut found = false;
    for entry in issuers.iter_mut() {
        if entry.get("key_id").and_then(|v| v.as_str()) == Some(opts.key_id.as_str()) {
            entry["valid_until"] = json!(valid_until);
            found = true;
            break;
        }
    }
    if !found {
        return Err(CliError::usage(format!(
            "no issuer with key_id {}",
            opts.key_id
        )));
    }
    doc["updated_at"] = json!(trustout::rfc3339_now());
    let text = serde_json::to_string_pretty(&doc).map_err(|e| CliError::io(e.to_string()))?;
    TrustStore::from_file_json(&text)
        .map_err(|_| CliError::usage("updated trust file would be invalid"))?;
    fs::write(&opts.file, text)
        .map_err(|e| CliError::io(format!("cannot write {}: {e}", opts.file.display())))?;
    Ok(())
}

fn load_trust_file(path: &PathBuf) -> Result<TrustStore, CliError> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::io(format!("cannot read {}: {e}", path.display())))?;
    TrustStore::from_file_json(&text)
        .map_err(|_| CliError::usage(format!("invalid trust file {}", path.display())))
}

fn read_trust_json(path: &PathBuf) -> Result<Value, CliError> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::io(format!("cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|_| CliError::usage("trust file is not valid JSON"))
}
