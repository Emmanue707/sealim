use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sealim_core::{seal, to_qr_text, ClaimsBuilder, FLAG_CLAIMS_PRESENT};
use serde::Deserialize;
use serde_json::json;

use crate::cmd_seal;
use crate::exit::CliError;
use crate::keys;
use crate::passphrase;
use crate::qrimg;

#[derive(Debug, Deserialize)]
struct BatchManifestJson {
    documents: Vec<BatchDocJson>,
}

#[derive(Debug, Deserialize)]
struct BatchDocJson {
    file: String,
    #[serde(default)]
    doc_id: Option<String>,
    #[serde(default)]
    claims: Vec<String>,
}

pub struct BatchSealOptions {
    pub key: PathBuf,
    pub passphrase_file: Option<PathBuf>,
    pub manifest: PathBuf,
    pub format: BatchFormat,
    pub out_dir: PathBuf,
    pub png: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum BatchFormat {
    Json,
    Csv,
}

struct BatchRow {
    file: PathBuf,
    doc_id: Option<String>,
    claims: Vec<String>,
}

pub fn run(opts: BatchSealOptions) -> Result<(), CliError> {
    fs::create_dir_all(&opts.out_dir).map_err(|e| {
        CliError::io(format!(
            "cannot create output directory {}: {e}",
            opts.out_dir.display()
        ))
    })?;

    let rows = load_manifest(&opts.manifest, opts.format)?;
    if rows.is_empty() {
        return Err(CliError::usage("manifest contains no documents"));
    }

    let pass = passphrase::read_passphrase(opts.passphrase_file.as_deref())?;
    let unlocked = keys::unlock_key(&opts.key, pass.as_str())?;

    let mut sealed = 0usize;
    let mut failures: Vec<(String, String)> = Vec::new();
    let manifest_dir = opts
        .manifest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    for row in rows {
        let file_path = if row.file.is_absolute() {
            row.file.clone()
        } else {
            manifest_dir.join(&row.file)
        };
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("document")
            .to_string();

        let result = seal_one(
            &unlocked.signing_key,
            &file_path,
            &row.doc_id,
            &row.claims,
            &opts.out_dir,
            &stem,
            opts.png,
        );

        match result {
            Ok(()) => sealed += 1,
            Err(msg) => failures.push((stem, msg)),
        }
    }

    if opts.json {
        let summary = json!({
            "sealed": sealed,
            "failed": failures.len(),
            "failures": failures.iter().map(|(f, m)| json!({"file": f, "error": m})).collect::<Vec<_>>(),
            "output_dir": opts.out_dir,
        });
        let mut out = io::stdout();
        writeln!(out, "{}", serde_json::to_string(&summary).unwrap())
            .map_err(|e| CliError::io(e.to_string()))?;
    } else {
        let mut out = io::stderr();
        writeln!(out, "sealed: {sealed}").map_err(|e| CliError::io(e.to_string()))?;
        if !failures.is_empty() {
            writeln!(out, "failed: {}", failures.len()).map_err(|e| CliError::io(e.to_string()))?;
            for (name, msg) in &failures {
                writeln!(out, "  {name}: {msg}").map_err(|e| CliError::io(e.to_string()))?;
            }
            return Err(CliError::usage("one or more documents failed to seal"));
        }
    }
    Ok(())
}

fn seal_one(
    signing_key: &ed25519_dalek::SigningKey,
    file_path: &Path,
    doc_id_hex: &Option<String>,
    claim_args: &[String],
    out_dir: &Path,
    stem: &str,
    write_png: bool,
) -> Result<(), String> {
    let doc_bytes =
        fs::read(file_path).map_err(|e| format!("cannot read {}: {e}", file_path.display()))?;

    let mut builder = ClaimsBuilder::new();
    for raw in claim_args {
        let (key, value) = raw
            .split_once('=')
            .ok_or_else(|| format!("invalid claim (expected key=value): {raw}"))?;
        builder
            .insert(key, value)
            .map_err(|e| format!("invalid claim: {e}"))?;
    }
    let claims = builder.build().map_err(|e| e.to_string())?;

    let mut flags = 0u8;
    if !claims.is_empty() {
        flags |= FLAG_CLAIMS_PRESENT;
    }

    let doc_id = cmd_seal::parse_or_random_doc_id(doc_id_hex.as_deref()).map_err(|e| match e {
        CliError::Usage(m) => m,
        other => format!("{other:?}"),
    })?;
    let issued_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let payload = seal(
        signing_key,
        Some(&doc_bytes),
        None,
        claims,
        doc_id,
        issued_at,
        flags,
    )
    .map_err(|e| format!("seal failed: {e}"))?;

    let qr = to_qr_text(&payload).map_err(|e| format!("QR encode failed: {e}"))?;
    let qr_path = out_dir.join(format!("{stem}.qr.txt"));
    fs::write(&qr_path, &qr).map_err(|e| format!("write {}: {e}", qr_path.display()))?;

    if write_png {
        let png_path = out_dir.join(format!("{stem}.qr.png"));
        qrimg::write_png(&png_path, &qr).map_err(|e| match e {
            CliError::Io(m) | CliError::Usage(m) | CliError::Key(m) => m,
            CliError::Verify(_) => "verify error".to_string(),
        })?;
    }
    Ok(())
}

fn load_manifest(path: &Path, format: BatchFormat) -> Result<Vec<BatchRow>, CliError> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::io(format!("cannot read manifest {}: {e}", path.display())))?;
    match format {
        BatchFormat::Json => {
            let m: BatchManifestJson = serde_json::from_str(&text)
                .map_err(|e| CliError::usage(format!("invalid JSON manifest: {e}")))?;
            Ok(m.documents
                .into_iter()
                .map(|d| BatchRow {
                    file: PathBuf::from(d.file),
                    doc_id: d.doc_id,
                    claims: d.claims,
                })
                .collect())
        }
        BatchFormat::Csv => parse_csv_manifest(&text),
    }
}

fn parse_csv_manifest(text: &str) -> Result<Vec<BatchRow>, CliError> {
    let mut lines = text.lines();
    let header = lines
        .next()
        .ok_or_else(|| CliError::usage("CSV manifest is empty"))?;
    let cols: Vec<&str> = header.split(',').map(|c| c.trim()).collect();
    let file_idx = cols
        .iter()
        .position(|c| *c == "file")
        .ok_or_else(|| CliError::usage("CSV manifest must have a file column"))?;
    let doc_idx = cols.iter().position(|c| *c == "doc_id");
    let claims_idx = cols.iter().position(|c| *c == "claims");

    let mut rows = Vec::new();
    for (lineno, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields = parse_csv_line(line);
        let file = fields
            .get(file_idx)
            .ok_or_else(|| CliError::usage(format!("line {} missing file", lineno + 2)))?
            .clone();
        let doc_id = doc_idx
            .and_then(|i| fields.get(i).cloned())
            .filter(|s| !s.is_empty());
        let claims = claims_idx
            .and_then(|i| fields.get(i))
            .map(|c| {
                c.split(';')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        rows.push(BatchRow {
            file: PathBuf::from(file),
            doc_id,
            claims,
        });
    }
    Ok(rows)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}
