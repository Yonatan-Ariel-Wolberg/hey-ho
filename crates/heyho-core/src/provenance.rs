//! **`ProofSeal`** — Tamper-Evident Cryptographic Build Provenance Hash-Chain Ledger.
//!
//! - **Crate / Layer:** `heyho-core` (Reproducibility & Integrity Verification Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; all verified workspace
//!   paths are jailed via `safe_join`, persisted atomically via `atomic_write`, and length-prefixed
//!   prior to SHA-256 hashing to defeat concatenation collisions.
//! - **Key Public APIs:** `ProofSeal`, `ProofSealLedger`, `GENESIS_PREV_HASH`, `ArtifactFingerprint`,
//!   `BuildReceipt`, `TamperKind`, `TamperFinding`, `ReceiptVerification`, `LedgerVerification`,
//!   `verify_receipt`, `verify_ledger_chain`.
//!
//! Fingerprints every build input and output artifact via streaming SHA-256, chains receipts via
//! `prev_receipt_sha256 -> receipt_sha256`, and detects any 1-byte post-build tampering in the
//! ledger chain or on-disk artifacts.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::{sha256_file, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Locked product alias for [`ProofSealLedger`].
pub type ProofSeal = ProofSealLedger;

/// Canonical 64-zero genesis predecessor digest for the first receipt in a chain.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const RECEIPT_SCHEMA: &str = "heyho-proofseal-receipt-v1";
const LEDGER_SCHEMA: &str = "heyho-proofseal-ledger-v1";

/// SHA-256 fingerprint and byte length of one input or output artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactFingerprint {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// One cryptographically sealed build receipt in a [`ProofSealLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub sequence: u64,
    pub tool_name: String,
    pub tool_version: String,
    pub command: String,
    pub utc_epoch_secs: u64,
    pub inputs: Vec<ArtifactFingerprint>,
    pub outputs: Vec<ArtifactFingerprint>,
    pub metadata: BTreeMap<String, String>,
    pub prev_receipt_sha256: String,
    pub receipt_sha256: String,
}

/// Category of cryptographic or on-disk integrity violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TamperKind {
    ReceiptHashMismatch,
    ChainLinkBroken,
    SequenceBroken,
    MissingFile,
    FileSizeMismatch,
    FileHashMismatch,
    PathViolation,
}

/// One detected tampering finding during receipt or ledger verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TamperFinding {
    pub receipt_id: String,
    pub sequence: u64,
    pub kind: TamperKind,
    pub path: Option<String>,
    pub message: String,
}

/// Result of verifying a single [`BuildReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptVerification {
    pub receipt_id: String,
    pub is_valid: bool,
    pub checked_files: usize,
    pub findings: Vec<TamperFinding>,
}

/// Result of verifying an entire [`ProofSealLedger`] hash chain (and optionally on-disk files).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerVerification {
    pub is_valid: bool,
    pub checked_receipts: usize,
    pub checked_files: usize,
    pub findings: Vec<TamperFinding>,
}

impl BuildReceipt {
    /// Fingerprints every input and output file via streaming SHA-256 and seals a new [`BuildReceipt`].
    ///
    /// When `base_dir` is provided, every path in `input_paths` and `output_paths` is resolved
    /// safely inside `base_dir` via [`safe_join`] (blocking traversal/symlink escapes) and recorded
    /// by its normalized relative path.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        sequence: u64,
        tool_name: impl Into<String>,
        tool_version: impl Into<String>,
        command: impl Into<String>,
        utc_epoch_secs: u64,
        base_dir: Option<&Path>,
        input_paths: &[impl AsRef<Path>],
        output_paths: &[impl AsRef<Path>],
        metadata: BTreeMap<String, String>,
        prev_receipt_sha256: impl Into<String>,
    ) -> Result<Self> {
        let prev = prev_receipt_sha256.into();
        if !is_valid_sha256_hex(&prev) {
            return Err(HeyHoError::InvalidFormat(format!(
                "prev_receipt_sha256 must be 64 lowercase hex characters, got '{prev}'"
            )));
        }

        let inputs = fingerprint_paths(base_dir, input_paths)?;
        let outputs = fingerprint_paths(base_dir, output_paths)?;

        let mut receipt = Self {
            schema: RECEIPT_SCHEMA.to_string(),
            receipt_id: format!("rcpt-{sequence:06}"),
            sequence,
            tool_name: tool_name.into(),
            tool_version: tool_version.into(),
            command: command.into(),
            utc_epoch_secs,
            inputs,
            outputs,
            metadata,
            prev_receipt_sha256: prev,
            receipt_sha256: String::new(),
        };
        receipt.receipt_sha256 = receipt.compute_receipt_hash();
        Ok(receipt)
    }

    /// Computes the canonical, collision-free, length-prefixed SHA-256 digest of all receipt fields
    /// (excluding [`Self::receipt_sha256`] itself).
    #[must_use]
    pub fn compute_receipt_hash(&self) -> String {
        // Every string and vector length is explicitly framed as a big-endian `u64` prefix before
        // its bytes so shifting characters across adjacent fields can never yield the same digest.
        let mut h = Sha256::new();
        hash_str(&mut h, &self.schema);
        hash_str(&mut h, &self.receipt_id);
        h.update(&self.sequence.to_be_bytes());
        hash_str(&mut h, &self.tool_name);
        hash_str(&mut h, &self.tool_version);
        hash_str(&mut h, &self.command);
        h.update(&self.utc_epoch_secs.to_be_bytes());
        hash_str(&mut h, &self.prev_receipt_sha256);

        h.update(&(self.inputs.len() as u64).to_be_bytes());
        for inp in &self.inputs {
            hash_str(&mut h, &inp.path);
            hash_str(&mut h, &inp.sha256);
            h.update(&inp.size_bytes.to_be_bytes());
        }

        h.update(&(self.outputs.len() as u64).to_be_bytes());
        for out in &self.outputs {
            hash_str(&mut h, &out.path);
            hash_str(&mut h, &out.sha256);
            h.update(&out.size_bytes.to_be_bytes());
        }

        h.update(&(self.metadata.len() as u64).to_be_bytes());
        for (k, v) in &self.metadata {
            hash_str(&mut h, k);
            hash_str(&mut h, v);
        }

        h.finalize_hex()
    }

    /// Verifies this receipt's cryptographic digest and optionally re-hashes every input/output on disk.
    #[must_use]
    pub fn verify(
        &self,
        base_dir: Option<&Path>,
        check_files_on_disk: bool,
    ) -> ReceiptVerification {
        verify_receipt(self, base_dir, check_files_on_disk)
    }

    /// Serializes this receipt to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".into(), JsonValue::String(self.schema.clone()));
        m.insert(
            "receipt_id".into(),
            JsonValue::String(self.receipt_id.clone()),
        );
        m.insert("sequence".into(), JsonValue::Number(self.sequence as f64));
        m.insert(
            "tool_name".into(),
            JsonValue::String(self.tool_name.clone()),
        );
        m.insert(
            "tool_version".into(),
            JsonValue::String(self.tool_version.clone()),
        );
        m.insert("command".into(), JsonValue::String(self.command.clone()));
        m.insert(
            "utc_epoch_secs".into(),
            JsonValue::Number(self.utc_epoch_secs as f64),
        );
        m.insert("inputs".into(), fingerprints_to_json(&self.inputs));
        m.insert("outputs".into(), fingerprints_to_json(&self.outputs));
        let meta_obj: BTreeMap<String, JsonValue> = self
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        m.insert("metadata".into(), JsonValue::Object(meta_obj));
        m.insert(
            "prev_receipt_sha256".into(),
            JsonValue::String(self.prev_receipt_sha256.clone()),
        );
        m.insert(
            "receipt_sha256".into(),
            JsonValue::String(self.receipt_sha256.clone()),
        );
        JsonValue::Object(m)
    }

    /// Parses a [`BuildReceipt`] from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "BuildReceipt JSON must be an object".into(),
            ));
        }
        let mut metadata = BTreeMap::new();
        if let Some(obj) = val.get("metadata").and_then(JsonValue::as_object) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    metadata.insert(k.clone(), s.to_string());
                }
            }
        }
        Ok(Self {
            schema: get_str(val, "schema"),
            receipt_id: get_str(val, "receipt_id"),
            sequence: val.get("sequence").and_then(JsonValue::as_u64).unwrap_or(0),
            tool_name: get_str(val, "tool_name"),
            tool_version: get_str(val, "tool_version"),
            command: get_str(val, "command"),
            utc_epoch_secs: val
                .get("utc_epoch_secs")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            inputs: fingerprints_from_json(val.get("inputs")),
            outputs: fingerprints_from_json(val.get("outputs")),
            metadata,
            prev_receipt_sha256: get_str(val, "prev_receipt_sha256"),
            receipt_sha256: get_str(val, "receipt_sha256"),
        })
    }
}

/// Append-only cryptographic provenance hash-chain ledger (**ProofSeal**).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofSealLedger {
    pub schema: String,
    pub project: String,
    pub receipts: Vec<BuildReceipt>,
}

impl Default for ProofSealLedger {
    fn default() -> Self {
        Self::new("hey-ho-project")
    }
}

impl ProofSealLedger {
    /// Creates an empty ProofSeal ledger for `project`.
    #[must_use]
    pub fn new(project: impl Into<String>) -> Self {
        Self {
            schema: LEDGER_SCHEMA.to_string(),
            project: project.into(),
            receipts: Vec::new(),
        }
    }

    /// Returns the SHA-256 digest of the chain tip (or [`GENESIS_PREV_HASH`] if empty).
    #[must_use]
    pub fn head_hash(&self) -> &str {
        self.receipts
            .last()
            .map(|r| r.receipt_sha256.as_str())
            .unwrap_or(GENESIS_PREV_HASH)
    }

    /// Fingerprints `input_paths` and `output_paths`, chains a new [`BuildReceipt`] onto the ledger,
    /// and returns a reference to the newly sealed receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn record_build(
        &mut self,
        tool_name: impl Into<String>,
        tool_version: impl Into<String>,
        command: impl Into<String>,
        utc_epoch_secs: u64,
        base_dir: Option<&Path>,
        input_paths: &[impl AsRef<Path>],
        output_paths: &[impl AsRef<Path>],
        metadata: BTreeMap<String, String>,
    ) -> Result<&BuildReceipt> {
        let next_seq = (self.receipts.len() as u64).saturating_add(1);
        let prev = self.head_hash().to_string();
        let receipt = BuildReceipt::seal(
            next_seq,
            tool_name,
            tool_version,
            command,
            utc_epoch_secs,
            base_dir,
            input_paths,
            output_paths,
            metadata,
            prev,
        )?;
        self.receipts.push(receipt);
        self.receipts
            .last()
            .ok_or_else(|| HeyHoError::Other("failed to append receipt to ProofSeal ledger".into()))
    }

    /// Verifies the full receipt hash chain and optionally checks all fingerprinted files on disk.
    #[must_use]
    pub fn verify_ledger_chain(
        &self,
        base_dir: Option<&Path>,
        check_files_on_disk: bool,
    ) -> LedgerVerification {
        verify_ledger_chain(self, base_dir, check_files_on_disk)
    }

    /// Serializes this ledger to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema".into(), JsonValue::String(self.schema.clone()));
        root.insert("project".into(), JsonValue::String(self.project.clone()));
        root.insert(
            "head_sha256".into(),
            JsonValue::String(self.head_hash().to_string()),
        );
        root.insert(
            "receipts".into(),
            JsonValue::Array(self.receipts.iter().map(BuildReceipt::to_json).collect()),
        );
        JsonValue::Object(root)
    }

    /// Parses a [`ProofSealLedger`] from [`JsonValue`].
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        if val.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "ProofSeal ledger JSON root must be an object".into(),
            ));
        }
        let schema = {
            let s = get_str(val, "schema");
            if s.is_empty() {
                LEDGER_SCHEMA.to_string()
            } else {
                s
            }
        };
        let project = get_str(val, "project");
        let mut receipts = Vec::new();
        if let Some(arr) = val.get("receipts").and_then(JsonValue::as_array) {
            for r in arr {
                receipts.push(BuildReceipt::from_json(r)?);
            }
        }
        Ok(Self {
            schema,
            project,
            receipts,
        })
    }

    /// Atomically persists this ledger to disk via [`atomic_write`].
    pub fn save(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_json().to_pretty_string())
    }

    /// Loads a [`ProofSealLedger`] from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let val = parse_json(&raw)?;
        Self::from_json(&val)
    }
}

/// Verifies a single [`BuildReceipt`]'s internal cryptographic digest and, when
/// `check_files_on_disk` is `true`, verifies every fingerprinted input and output file on disk
/// for existence, exact byte length, and exact SHA-256 digest.
#[must_use]
pub fn verify_receipt(
    receipt: &BuildReceipt,
    base_dir: Option<&Path>,
    check_files_on_disk: bool,
) -> ReceiptVerification {
    let mut findings = Vec::new();
    let expected = receipt.compute_receipt_hash();
    if receipt.receipt_sha256 != expected {
        findings.push(TamperFinding {
            receipt_id: receipt.receipt_id.clone(),
            sequence: receipt.sequence,
            kind: TamperKind::ReceiptHashMismatch,
            path: None,
            message: format!(
                "Receipt '{}' digest mismatch: stored {}, recomputed {}.",
                receipt.receipt_id, receipt.receipt_sha256, expected
            ),
        });
    }

    let mut checked_files = 0usize;
    if check_files_on_disk {
        for (role, list) in [("input", &receipt.inputs), ("output", &receipt.outputs)] {
            for fp in list {
                checked_files += 1;
                let resolved = match base_dir {
                    Some(root) => match safe_join(root, &fp.path) {
                        Ok(p) => p,
                        Err(e) => {
                            findings.push(TamperFinding {
                                receipt_id: receipt.receipt_id.clone(),
                                sequence: receipt.sequence,
                                kind: TamperKind::PathViolation,
                                path: Some(fp.path.clone()),
                                message: format!("Unsafe {role} path '{}': {e}", fp.path),
                            });
                            continue;
                        }
                    },
                    None => PathBuf::from(&fp.path),
                };

                let meta = match fs::metadata(&resolved) {
                    Ok(m) if m.is_file() => m,
                    _ => {
                        findings.push(TamperFinding {
                            receipt_id: receipt.receipt_id.clone(),
                            sequence: receipt.sequence,
                            kind: TamperKind::MissingFile,
                            path: Some(fp.path.clone()),
                            message: format!(
                                "Fingerprinted {role} file '{}' is missing on disk.",
                                fp.path
                            ),
                        });
                        continue;
                    }
                };

                if meta.len() != fp.size_bytes {
                    findings.push(TamperFinding {
                        receipt_id: receipt.receipt_id.clone(),
                        sequence: receipt.sequence,
                        kind: TamperKind::FileSizeMismatch,
                        path: Some(fp.path.clone()),
                        message: format!(
                            "{role} file '{}' size changed: expected {} bytes, found {} bytes.",
                            fp.path,
                            fp.size_bytes,
                            meta.len()
                        ),
                    });
                }

                match sha256_file(&resolved) {
                    Ok(actual_hash) if actual_hash == fp.sha256 => {}
                    Ok(actual_hash) => {
                        findings.push(TamperFinding {
                            receipt_id: receipt.receipt_id.clone(),
                            sequence: receipt.sequence,
                            kind: TamperKind::FileHashMismatch,
                            path: Some(fp.path.clone()),
                            message: format!(
                                "{role} file '{}' SHA-256 tampered: expected {}, found {actual_hash}.",
                                fp.path, fp.sha256
                            ),
                        });
                    }
                    Err(e) => {
                        findings.push(TamperFinding {
                            receipt_id: receipt.receipt_id.clone(),
                            sequence: receipt.sequence,
                            kind: TamperKind::MissingFile,
                            path: Some(fp.path.clone()),
                            message: format!("Failed to hash {role} file '{}': {e}", fp.path),
                        });
                    }
                }
            }
        }
    }

    ReceiptVerification {
        receipt_id: receipt.receipt_id.clone(),
        is_valid: findings.is_empty(),
        checked_files,
        findings,
    }
}

/// Verifies every link, sequence number, and receipt digest across a [`ProofSealLedger`],
/// optionally re-verifying every referenced file on disk.
#[must_use]
pub fn verify_ledger_chain(
    ledger: &ProofSealLedger,
    base_dir: Option<&Path>,
    check_files_on_disk: bool,
) -> LedgerVerification {
    let mut findings = Vec::new();
    let mut checked_files = 0usize;
    let mut expected_prev = GENESIS_PREV_HASH.to_string();

    for (idx, receipt) in ledger.receipts.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if receipt.sequence != expected_seq {
            findings.push(TamperFinding {
                receipt_id: receipt.receipt_id.clone(),
                sequence: receipt.sequence,
                kind: TamperKind::SequenceBroken,
                path: None,
                message: format!(
                    "Expected ledger sequence {expected_seq}, found {} at index {idx}.",
                    receipt.sequence
                ),
            });
        }
        if receipt.prev_receipt_sha256 != expected_prev {
            findings.push(TamperFinding {
                receipt_id: receipt.receipt_id.clone(),
                sequence: receipt.sequence,
                kind: TamperKind::ChainLinkBroken,
                path: None,
                message: format!(
                    "Receipt '{}' prev_receipt_sha256 ({}) does not match expected predecessor ({expected_prev}).",
                    receipt.receipt_id, receipt.prev_receipt_sha256
                ),
            });
        }

        let rv = verify_receipt(receipt, base_dir, check_files_on_disk);
        checked_files += rv.checked_files;
        findings.extend(rv.findings);

        expected_prev = receipt.receipt_sha256.clone();
    }

    LedgerVerification {
        is_valid: findings.is_empty(),
        checked_receipts: ledger.receipts.len(),
        checked_files,
        findings,
    }
}

fn fingerprint_paths(
    base_dir: Option<&Path>,
    paths: &[impl AsRef<Path>],
) -> Result<Vec<ArtifactFingerprint>> {
    let mut fingerprints = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();

    for p in paths {
        let raw = p.as_ref();
        let (recorded_path, disk_path) = match base_dir {
            Some(root) => {
                let rel_str = if raw.is_absolute() {
                    let rel = raw.strip_prefix(root).map_err(|_| {
                        HeyHoError::SecurityViolation(format!(
                            "artifact path '{}' escapes workspace root '{}'",
                            raw.display(),
                            root.display()
                        ))
                    })?;
                    rel.to_string_lossy().replace('\\', "/")
                } else {
                    raw.to_string_lossy().replace('\\', "/")
                };
                let safe = safe_join(root, &rel_str)?;
                (rel_str, safe)
            }
            None => (raw.to_string_lossy().replace('\\', "/"), raw.to_path_buf()),
        };

        if !seen.insert(recorded_path.clone()) {
            return Err(HeyHoError::InvalidFormat(format!(
                "duplicate artifact path '{recorded_path}' in ProofSeal receipt"
            )));
        }

        let meta = fs::metadata(&disk_path)?;
        if !meta.is_file() {
            return Err(HeyHoError::SecurityViolation(format!(
                "ProofSeal refuses to fingerprint non-regular path '{}'",
                disk_path.display()
            )));
        }
        let digest = sha256_file(&disk_path)?;
        fingerprints.push(ArtifactFingerprint {
            path: recorded_path,
            sha256: digest,
            size_bytes: meta.len(),
        });
    }

    fingerprints.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(fingerprints)
}

fn hash_str(h: &mut Sha256, s: &str) {
    h.update(&(s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn fingerprints_to_json(items: &[ArtifactFingerprint]) -> JsonValue {
    JsonValue::Array(
        items
            .iter()
            .map(|fp| {
                let mut m = BTreeMap::new();
                m.insert("path".into(), JsonValue::String(fp.path.clone()));
                m.insert("sha256".into(), JsonValue::String(fp.sha256.clone()));
                m.insert("size_bytes".into(), JsonValue::Number(fp.size_bytes as f64));
                JsonValue::Object(m)
            })
            .collect(),
    )
}

fn fingerprints_from_json(val: Option<&JsonValue>) -> Vec<ArtifactFingerprint> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| ArtifactFingerprint {
                    path: get_str(item, "path"),
                    sha256: get_str(item, "sha256"),
                    size_bytes: item
                        .get("size_bytes")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn get_str(val: &JsonValue, key: &str) -> String {
    val.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_workspace(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("heyho_proofseal_{tag}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn proofseal_chain_persistence_and_1_byte_tamper_detection() {
        let dir = tmp_workspace("chain");
        let ch1 = dir.join("draft/ch1.md");
        let out_pdf = dir.join("build/thesis.pdf");
        let out_docx = dir.join("build/thesis.docx");
        atomic_write(&ch1, "# Chapter 1\nVerified empirical findings.\n").unwrap();
        atomic_write(&out_pdf, "%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n").unwrap();
        atomic_write(&out_docx, "PK\x03\x04dummy-docx-payload").unwrap();

        let mut ledger = ProofSealLedger::new("hey-ho-thesis");
        let r1_hash = ledger
            .record_build(
                "hey-ho",
                "0.1.0",
                "hey-ho build --target pdf",
                1_760_000_000,
                Some(&dir),
                &["draft/ch1.md"],
                &["build/thesis.pdf"],
                BTreeMap::from([("profile".into(), "release".into())]),
            )
            .unwrap()
            .receipt_sha256
            .clone();

        let r2 = ledger
            .record_build(
                "hey-ho",
                "0.1.0",
                "hey-ho build --target docx",
                1_760_000_120,
                Some(&dir),
                &["draft/ch1.md"],
                &["build/thesis.docx"],
                BTreeMap::new(),
            )
            .unwrap()
            .clone();

        assert_eq!(r2.sequence, 2);
        assert_eq!(r2.prev_receipt_sha256, r1_hash);

        // Save atomically & reload
        let ledger_path = dir.join(".heyho/proofseal.json");
        ledger.save(&ledger_path).unwrap();
        let loaded = ProofSealLedger::load(&ledger_path).unwrap();
        assert_eq!(loaded, ledger);

        // Clean verification passes 100%
        let ok_ver = verify_ledger_chain(&loaded, Some(&dir), true);
        assert!(ok_ver.is_valid);
        assert_eq!(ok_ver.checked_receipts, 2);
        assert_eq!(ok_ver.checked_files, 4);

        // 1-BYTE POST-BUILD TAMPER ON OUTPUT ARTIFACT (same byte length, 1 byte flipped!)
        let mut tampered_bytes = fs::read(&out_pdf).unwrap();
        tampered_bytes[0] ^= 0x01;
        fs::write(&out_pdf, &tampered_bytes).unwrap();

        let after_file_tamper = verify_ledger_chain(&loaded, Some(&dir), true);
        assert!(!after_file_tamper.is_valid);
        assert!(after_file_tamper
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::FileHashMismatch
                && f.path.as_deref() == Some("build/thesis.pdf")));

        // Verify individual receipt directly catches the 1-byte tamper
        let rv = verify_receipt(&loaded.receipts[0], Some(&dir), true);
        assert!(!rv.is_valid);
        assert_eq!(rv.findings[0].kind, TamperKind::FileHashMismatch);

        // 1-BYTE METADATA TAMPER IN LEDGER RECEIPT #1 (even without touching disk)
        let mut tampered_ledger = loaded.clone();
        tampered_ledger.receipts[0].command.push(' ');
        let meta_tamper = verify_ledger_chain(&tampered_ledger, Some(&dir), false);
        assert!(!meta_tamper.is_valid);
        assert!(meta_tamper
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::ReceiptHashMismatch));

        // REHASHING RECEIPT #1 AFTER TAMPERING STILL BREAKS CHAIN LINK AT RECEIPT #2!
        tampered_ledger.receipts[0].receipt_sha256 =
            tampered_ledger.receipts[0].compute_receipt_hash();
        let broken_chain = verify_ledger_chain(&tampered_ledger, Some(&dir), false);
        assert!(!broken_chain.is_valid);
        assert!(broken_chain
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::ChainLinkBroken && f.sequence == 2));

        // BLOCKS PATH TRAVERSAL WHEN SEALING
        let escape = ledger.record_build(
            "hey-ho",
            "0.1.0",
            "evil",
            1_760_000_200,
            Some(&dir),
            &["../etc/passwd"],
            &["build/thesis.docx"],
            BTreeMap::new(),
        );
        assert!(matches!(escape, Err(HeyHoError::SecurityViolation(_))));

        // 1-BYTE INPUT TAMPER + DELETED OUTPUT ARTIFACT + DUPLICATE PATH REJECTION
        let mut ch1_bytes = fs::read(&ch1).unwrap();
        ch1_bytes.push(b'!');
        fs::write(&ch1, &ch1_bytes).unwrap();
        fs::remove_file(&out_docx).unwrap();

        let multi_tamper = verify_ledger_chain(&loaded, Some(&dir), true);
        assert!(!multi_tamper.is_valid);
        assert!(multi_tamper
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::FileSizeMismatch
                && f.path.as_deref() == Some("draft/ch1.md")));
        assert!(multi_tamper
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::FileHashMismatch
                && f.path.as_deref() == Some("draft/ch1.md")));
        assert!(multi_tamper
            .findings
            .iter()
            .any(|f| f.kind == TamperKind::MissingFile
                && f.path.as_deref() == Some("build/thesis.docx")));

        // Rejects duplicate artifact path and invalid prev hash
        assert!(BuildReceipt::seal(
            1,
            "hey-ho",
            "0.1.0",
            "dup",
            1,
            Some(&dir),
            &["draft/ch1.md", "draft/ch1.md"],
            &["build/thesis.pdf"],
            BTreeMap::new(),
            GENESIS_PREV_HASH,
        )
        .is_err());
        assert!(BuildReceipt::seal(
            1,
            "hey-ho",
            "0.1.0",
            "bad-prev",
            1,
            Some(&dir),
            &["draft/ch1.md"],
            &["build/thesis.pdf"],
            BTreeMap::new(),
            "not-a-sha256",
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
