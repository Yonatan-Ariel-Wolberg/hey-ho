//! **`SafeLedger` & `ChronoDiff` Versioning** — Rolling SHA-256 Snapshots & Multi-File WAL Crash Recovery.
//!
//! - **Crate / Layer:** `heyho-core` (Crash-Safety & Transaction Journal Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; all WAL targets and backup paths are
//!   jailed via `safe_join`, every pre-mutation backup is SHA-256 verified before rollback, and
//!   orphan `.tmp.*` sweeping ignores symlinks and `.git`.
//! - **Key Public APIs:** `WAL_JOURNAL_REL`, `WAL_BACKUPS_REL`, `SnapshotMeta`, `SnapshotStore`,
//!   `JournalEntry`, `RecoveryJournal`, `WalRecoveryReport`, `WalTransaction`, `recover_incomplete_wal`.
//!
//! Implements atomic multi-file Write-Ahead Logging (`IN_PROGRESS` -> apply -> `COMMITTED` -> cleanup)
//! with deterministic startup crash recovery, plus rolling per-item SHA-256 snapshots.

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, atomic_write_bytes, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use crate::vault::random_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SNAP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Relative path of the multi-file WAL manifest inside a project root.
pub const WAL_JOURNAL_REL: &str = ".heyho/journal.wal.json";
/// Relative directory for pre-mutation WAL backup snapshots.
pub const WAL_BACKUPS_REL: &str = ".heyho/wal_backups";

/// Metadata for a saved rolling snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub id: String,
    pub item_id: String,
    pub sha256: String,
    pub timestamp_secs: u64,
    pub bytes: usize,
    pub label: String,
}

/// Rolling snapshot store rooted at `<project>/.heyho/snapshots`.
#[derive(Clone, Debug)]
pub struct SnapshotStore {
    root: PathBuf,
    max_snapshots_per_item: usize,
}

impl SnapshotStore {
    /// Creates or opens a snapshot store at `root`.
    pub fn new(root: PathBuf, max_snapshots_per_item: usize) -> Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            max_snapshots_per_item: max_snapshots_per_item.max(1),
        })
    }

    /// Records a rolling snapshot of `content` for `item_id` and prunes oldest beyond retention.
    pub fn record(&self, item_id: &str, label: &str, content: &[u8]) -> Result<SnapshotMeta> {
        let safe_item = sanitize_id_checked(item_id)?;
        let item_dir = self.root.join(&safe_item);
        fs::create_dir_all(&item_dir)?;

        let ts = now_secs();
        let pid = std::process::id();
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_hex_nonce()?;
        let digest = sha256_hex(content);
        let id = format!("{ts:012}_{seq:06}_{pid}_{nonce}_{}", &digest[..12]);

        let data_path = item_dir.join(format!("{id}.snap"));
        let meta_path = item_dir.join(format!("{id}.json"));

        atomic_write_bytes(&data_path, content)?;
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(id.clone()));
        map.insert(
            "item_id".to_string(),
            JsonValue::String(item_id.to_string()),
        );
        map.insert("sha256".to_string(), JsonValue::String(digest.clone()));
        map.insert("timestamp_secs".to_string(), JsonValue::Number(ts as f64));
        map.insert("bytes".to_string(), JsonValue::Number(content.len() as f64));
        map.insert("label".to_string(), JsonValue::String(label.to_string()));
        atomic_write(&meta_path, &JsonValue::Object(map).to_pretty_string())?;

        self.prune_item(&item_dir)?;

        Ok(SnapshotMeta {
            id,
            item_id: item_id.to_string(),
            sha256: digest,
            timestamp_secs: ts,
            bytes: content.len(),
            label: label.to_string(),
        })
    }

    /// Lists snapshots for `item_id`, newest first. Skips individual corrupt metadata files
    /// instead of aborting recovery of healthy snapshots.
    pub fn list(&self, item_id: &str) -> Result<Vec<SnapshotMeta>> {
        let safe_item = sanitize_id_checked(item_id)?;
        let item_dir = self.root.join(safe_item);
        if !item_dir.exists() {
            return Ok(Vec::new());
        }
        let mut metas = Vec::new();
        for entry in fs::read_dir(&item_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let Ok(raw) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(val) = parse_json(&raw) else {
                    continue;
                };
                let Some(id) = val.get("id").and_then(JsonValue::as_str) else {
                    continue;
                };
                metas.push(SnapshotMeta {
                    id: id.to_string(),
                    item_id: val
                        .get("item_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    sha256: val
                        .get("sha256")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    timestamp_secs: val
                        .get("timestamp_secs")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0),
                    bytes: val.get("bytes").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                    label: val
                        .get("label")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
        }
        metas.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(metas)
    }

    /// Loads and SHA-256 verifies a snapshot by `item_id` and `snap_id`.
    pub fn restore(&self, item_id: &str, snap_id: &str) -> Result<Vec<u8>> {
        let safe_item = sanitize_id_checked(item_id)?;
        let clean_snap = sanitize_id_checked(snap_id)?;
        let item_dir = self.root.join(safe_item);
        let data = fs::read(item_dir.join(format!("{clean_snap}.snap")))?;
        let meta_raw = fs::read_to_string(item_dir.join(format!("{clean_snap}.json")))?;
        let meta = parse_json(&meta_raw)?;
        let expected = meta
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| HeyHoError::IntegrityError("snapshot missing sha256".into()))?;
        let actual = sha256_hex(&data);
        if actual != expected {
            return Err(HeyHoError::IntegrityError(format!(
                "snapshot '{snap_id}' corrupted: expected {expected}, got {actual}"
            )));
        }
        Ok(data)
    }

    fn prune_item(&self, item_dir: &Path) -> Result<()> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(item_dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    ids.push(stem.to_string());
                }
            }
        }
        ids.sort();
        while ids.len() > self.max_snapshots_per_item {
            let oldest = ids.remove(0);
            let _ = fs::remove_file(item_dir.join(format!("{oldest}.json")));
            let _ = fs::remove_file(item_dir.join(format!("{oldest}.snap")));
        }
        Ok(())
    }
}

/// Crash-recovery write-ahead journal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub tx_id: String,
    pub target_rel_path: String,
    pub sha256: String,
    pub payload: Vec<u8>,
}

/// Crash-recovery journal rooted at `<project>/.heyho/journal`.
#[derive(Clone, Debug)]
pub struct RecoveryJournal {
    root: PathBuf,
}

impl RecoveryJournal {
    /// Opens or creates a recovery journal directory.
    pub fn new(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    /// Stages a pending write transaction before modifying the primary target file.
    /// Includes process PID and OS CSPRNG nonce to eliminate multi-process transaction collisions.
    pub fn begin(&self, target_rel_path: &str, payload: &[u8]) -> Result<String> {
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = random_hex_nonce()?;
        let tx_id = format!("tx_{:012}_{pid}_{seq:06}_{nonce}", now_secs());
        let digest = sha256_hex(payload);

        let mut map = BTreeMap::new();
        map.insert("tx_id".to_string(), JsonValue::String(tx_id.clone()));
        map.insert("pid".to_string(), JsonValue::Number(f64::from(pid)));
        map.insert(
            "target_rel_path".to_string(),
            JsonValue::String(target_rel_path.to_string()),
        );
        map.insert("sha256".to_string(), JsonValue::String(digest));
        map.insert(
            "state".to_string(),
            JsonValue::String("pending".to_string()),
        );

        atomic_write_bytes(&self.root.join(format!("{tx_id}.bin")), payload)?;
        atomic_write(
            &self.root.join(format!("{tx_id}.json")),
            &JsonValue::Object(map).to_pretty_string(),
        )?;
        Ok(tx_id)
    }

    /// Commits (removes) a completed write transaction from the pending journal.
    pub fn commit(&self, tx_id: &str) -> Result<()> {
        let clean = sanitize_id_checked(tx_id)?;
        let _ = fs::remove_file(self.root.join(format!("{clean}.json")));
        let _ = fs::remove_file(self.root.join(format!("{clean}.bin")));
        Ok(())
    }

    /// Lists all uncommitted (crash-interrupted) journal entries whose payload passes SHA-256 check.
    /// Skips individual corrupt metadata JSON files rather than aborting recovery.
    pub fn pending_entries(&self) -> Result<Vec<JournalEntry>> {
        let mut out = Vec::new();
        for item in fs::read_dir(&self.root)? {
            let path = item?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = parse_json(&raw) else {
                continue;
            };
            let tx_id = val
                .get("tx_id")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            if tx_id.is_empty() {
                continue;
            }
            let target_rel_path = val
                .get("target_rel_path")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            let expected_sha = val
                .get("sha256")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            let Ok(clean_tx) = sanitize_id_checked(&tx_id) else {
                continue;
            };
            let bin_path = self.root.join(format!("{clean_tx}.bin"));
            if let Ok(payload) = fs::read(&bin_path) {
                if sha256_hex(&payload) == expected_sha {
                    out.push(JournalEntry {
                        tx_id,
                        target_rel_path,
                        sha256: expected_sha,
                        payload,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.tx_id.cmp(&b.tx_id));
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Crash-Safe Multi-File Write-Ahead Transaction Journal (WAL)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum WalOp {
    Write(Vec<u8>),
    Delete,
}

#[derive(Clone, Debug)]
struct WalStagedOp {
    rel_path: String,
    op: WalOp,
}

/// Summary report returned by [`recover_incomplete_wal`] on startup or explicit rollback.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalRecoveryReport {
    /// Relative paths of orphaned `*.tmp.*` / `*.heyho.tmp.*` files swept from the workspace.
    pub swept_tmp_files: Vec<String>,
    /// Transaction ID of an incomplete `IN_PROGRESS` WAL that was rolled back (if any).
    pub recovered_tx_id: Option<String>,
    /// Pre-existing files restored byte-for-byte from SHA-256-verified backup snapshots.
    pub rolled_back_files: Vec<String>,
    /// Newly created files removed during rollback because they did not exist prior to the crashed transaction.
    pub removed_created_files: Vec<String>,
    /// `true` when no incomplete WAL or orphaned temp files were found.
    pub was_clean: bool,
}

/// Crash-safe multi-file write-ahead transaction journal.
///
/// Protocol:
/// 1. Stage 1..N file writes or deletions (`stage_write` / `stage_delete`).
/// 2. `flush_wal()` (called automatically by `apply_all()` / `commit()`) records pre-mutation
///    SHA-256 digests and fsynced backup snapshots for EVERY staged target to
///    `.heyho/wal_backups/<tx_id>/` and fsyncs `.heyho/journal.wal.json` with `"state": "IN_PROGRESS"`
///    BEFORE modifying ANY target file.
/// 3. Apply staged mutations atomically to target paths.
/// 4. `commit()` atomically transitions `.heyho/journal.wal.json` to `"COMMITTED"` and cleans up backups.
///
/// If the process crashes at ANY point between Step 2 and Step 4, calling
/// [`recover_incomplete_wal`] on next startup sweeps orphaned `.tmp.*` files and rolls back
/// all modified/created files cleanly using SHA-256-verified backup snapshots with zero project corruption.
#[derive(Debug)]
pub struct WalTransaction {
    project_root: PathBuf,
    tx_id: String,
    ops: Vec<WalStagedOp>,
    wal_flushed: bool,
    applied_mask: Vec<bool>,
    finished: bool,
}

impl WalTransaction {
    /// Starts a new multi-file WAL transaction rooted at `project_root`.
    /// Fails if an uncommitted `IN_PROGRESS` `.heyho/journal.wal.json` already exists
    /// (call [`recover_incomplete_wal`] first).
    pub fn begin(project_root: &Path) -> Result<Self> {
        fs::create_dir_all(project_root.join(".heyho"))?;
        let journal_path = project_root.join(WAL_JOURNAL_REL);
        if journal_path.exists() {
            if let Ok(raw) = fs::read_to_string(&journal_path) {
                if let Ok(val) = parse_json(&raw) {
                    if val.get("state").and_then(JsonValue::as_str) == Some("IN_PROGRESS") {
                        return Err(HeyHoError::IntegrityError(
                            "an IN_PROGRESS WAL transaction exists; run recover_incomplete_wal first"
                                .into(),
                        ));
                    }
                }
            }
        }
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nonce = random_hex_nonce()?;
        let tx_id = format!("wal_{:012}_{pid}_{seq:06}_{nonce}", now_secs());
        Ok(Self {
            project_root: project_root.to_path_buf(),
            tx_id,
            ops: Vec::new(),
            wal_flushed: false,
            applied_mask: Vec::new(),
            finished: false,
        })
    }

    /// Returns the unique PID+nonce transaction identifier.
    #[must_use]
    pub fn tx_id(&self) -> &str {
        &self.tx_id
    }

    /// Stages a file write (`rel_path` validated via [`safe_join`]).
    pub fn stage_write(&mut self, rel_path: &str, new_content: &[u8]) -> Result<()> {
        if self.wal_flushed {
            return Err(HeyHoError::Other(
                "cannot stage additional operations after WAL has been flushed".into(),
            ));
        }
        let _ = safe_join(&self.project_root, rel_path)?;
        if let Some(existing) = self.ops.iter_mut().find(|o| o.rel_path == rel_path) {
            existing.op = WalOp::Write(new_content.to_vec());
        } else {
            self.ops.push(WalStagedOp {
                rel_path: rel_path.to_string(),
                op: WalOp::Write(new_content.to_vec()),
            });
            self.applied_mask.push(false);
        }
        Ok(())
    }

    /// Stages a file deletion (`rel_path` validated via [`safe_join`]).
    pub fn stage_delete(&mut self, rel_path: &str) -> Result<()> {
        if self.wal_flushed {
            return Err(HeyHoError::Other(
                "cannot stage additional operations after WAL has been flushed".into(),
            ));
        }
        let _ = safe_join(&self.project_root, rel_path)?;
        if let Some(existing) = self.ops.iter_mut().find(|o| o.rel_path == rel_path) {
            existing.op = WalOp::Delete;
        } else {
            self.ops.push(WalStagedOp {
                rel_path: rel_path.to_string(),
                op: WalOp::Delete,
            });
            self.applied_mask.push(false);
        }
        Ok(())
    }

    /// Captures pre-mutation SHA-256 hashes and fsynced backup snapshots for all staged files,
    /// then atomically writes and fsyncs `.heyho/journal.wal.json` with `"state": "IN_PROGRESS"`
    /// strictly BEFORE modifying any target file.
    pub fn flush_wal(&mut self) -> Result<()> {
        if self.wal_flushed {
            return Ok(());
        }
        let backup_dir_rel = format!("{WAL_BACKUPS_REL}/{}", self.tx_id);
        let backup_dir = safe_join(&self.project_root, &backup_dir_rel)?;
        fs::create_dir_all(&backup_dir)?;

        // SafeLedger WAL Write-Ahead Invariant: persist every pre-mutation backup and record its
        // SHA-256 in `.heyho/journal.wal.json` (`state = "IN_PROGRESS"`) BEFORE touching any live target.
        let mut json_entries = Vec::with_capacity(self.ops.len());
        for (idx, staged) in self.ops.iter().enumerate() {
            let target_path = safe_join(&self.project_root, &staged.rel_path)?;
            let existed = target_path.exists();
            let (pre_sha256, backup_rel) = if existed {
                let orig_bytes = fs::read(&target_path)?;
                let pre_sha = sha256_hex(&orig_bytes);
                let bak_rel = format!("{backup_dir_rel}/{idx:04}.bak");
                let bak_path = safe_join(&self.project_root, &bak_rel)?;
                atomic_write_bytes(&bak_path, &orig_bytes)?;
                (pre_sha, bak_rel)
            } else {
                (String::new(), String::new())
            };

            let (op_name, post_sha256) = match &staged.op {
                WalOp::Write(bytes) => ("write", sha256_hex(bytes)),
                WalOp::Delete => ("delete", String::new()),
            };

            let mut em = BTreeMap::new();
            em.insert(
                "rel_path".into(),
                JsonValue::String(staged.rel_path.clone()),
            );
            em.insert("op".into(), JsonValue::String(op_name.into()));
            em.insert("existed".into(), JsonValue::Bool(existed));
            em.insert("pre_sha256".into(), JsonValue::String(pre_sha256));
            em.insert("post_sha256".into(), JsonValue::String(post_sha256));
            em.insert("backup_rel".into(), JsonValue::String(backup_rel));
            json_entries.push(JsonValue::Object(em));
        }

        let mut root_map = BTreeMap::new();
        root_map.insert("schema".into(), JsonValue::String("heyho-wal-v1".into()));
        root_map.insert("tx_id".into(), JsonValue::String(self.tx_id.clone()));
        root_map.insert(
            "pid".into(),
            JsonValue::Number(f64::from(std::process::id())),
        );
        root_map.insert(
            "timestamp_secs".into(),
            JsonValue::Number(now_secs() as f64),
        );
        root_map.insert("state".into(), JsonValue::String("IN_PROGRESS".into()));
        root_map.insert("backup_dir".into(), JsonValue::String(backup_dir_rel));
        root_map.insert("entries".into(), JsonValue::Array(json_entries));

        let journal_path = self.project_root.join(WAL_JOURNAL_REL);
        atomic_write(
            &journal_path,
            &JsonValue::Object(root_map).to_pretty_string(),
        )?;
        self.wal_flushed = true;
        Ok(())
    }

    /// Applies a single staged operation by index (automatically flushing the WAL first if needed).
    /// Useful for incremental application and crash-recovery simulation tests.
    pub fn apply_step(&mut self, idx: usize) -> Result<()> {
        if !self.wal_flushed {
            self.flush_wal()?;
        }
        let staged = self.ops.get(idx).ok_or_else(|| {
            HeyHoError::NotFound(format!("WAL operation index {idx} out of range"))
        })?;
        if self.applied_mask[idx] {
            return Ok(());
        }
        let target_path = safe_join(&self.project_root, &staged.rel_path)?;
        match &staged.op {
            WalOp::Write(bytes) => atomic_write_bytes(&target_path, bytes)?,
            WalOp::Delete => {
                if target_path.exists() {
                    fs::remove_file(&target_path)?;
                }
            }
        }
        self.applied_mask[idx] = true;
        Ok(())
    }

    /// Flushes the WAL, applies all staged file mutations atomically, and commits the transaction.
    /// If any write fails mid-flight, automatically rolls back to the pre-mutation state before returning `Err`.
    pub fn commit(mut self) -> Result<()> {
        self.flush_wal()?;
        for idx in 0..self.ops.len() {
            if let Err(e) = self.apply_step(idx) {
                let _ = recover_incomplete_wal(&self.project_root);
                self.finished = true;
                return Err(e);
            }
        }

        // Transition journal state atomically to COMMITTED before cleanup: if power fails after
        // this atomic write, startup recovery sees `COMMITTED` and finishes removing backups
        // instead of erroneously rolling back a completed transaction.
        let journal_path = self.project_root.join(WAL_JOURNAL_REL);
        let mut committed = BTreeMap::new();
        committed.insert("schema".into(), JsonValue::String("heyho-wal-v1".into()));
        committed.insert("tx_id".into(), JsonValue::String(self.tx_id.clone()));
        committed.insert("state".into(), JsonValue::String("COMMITTED".into()));
        committed.insert(
            "timestamp_secs".into(),
            JsonValue::Number(now_secs() as f64),
        );
        atomic_write(
            &journal_path,
            &JsonValue::Object(committed).to_pretty_string(),
        )?;

        // Clean up backup snapshots and journal marker.
        let backup_dir_rel = format!("{WAL_BACKUPS_REL}/{}", self.tx_id);
        if let Ok(backup_dir) = safe_join(&self.project_root, &backup_dir_rel) {
            let _ = fs::remove_dir_all(backup_dir);
        }
        let _ = fs::remove_file(&journal_path);
        self.finished = true;
        Ok(())
    }

    /// Explicitly rolls back an uncommitted transaction using [`recover_incomplete_wal`].
    pub fn rollback(mut self) -> Result<WalRecoveryReport> {
        self.finished = true;
        recover_incomplete_wal(&self.project_root)
    }
}

/// Startup crash-recovery routine for a `hey-ho` project root:
/// 1. Recursively sweeps orphaned `*.tmp.*` / `*.heyho.tmp.*` temporary files (skipping `.git` and symlinks).
/// 2. Inspects `.heyho/journal.wal.json`:
///    - If `"COMMITTED"`: finishes cleaning up leftover backup snapshots and journal file.
///    - If `"IN_PROGRESS"`: verifies pre-mutation SHA-256 digests of every backup snapshot,
///      atomically restores all pre-existing files byte-for-byte, removes any files newly created
///      during the crashed transaction, and cleans up the WAL cleanly.
pub fn recover_incomplete_wal(project_root: &Path) -> Result<WalRecoveryReport> {
    let mut report = WalRecoveryReport::default();
    if !project_root.exists() {
        report.was_clean = true;
        return Ok(report);
    }

    // Step 1: Sweep orphaned temporary files across the project tree.
    sweep_orphaned_tmp_files(project_root, project_root, &mut report.swept_tmp_files)?;
    report.swept_tmp_files.sort();

    // Step 2: Inspect `.heyho/journal.wal.json`.
    let journal_path = project_root.join(WAL_JOURNAL_REL);
    if !journal_path.exists() {
        report.was_clean = report.swept_tmp_files.is_empty();
        return Ok(report);
    }

    let raw = fs::read_to_string(&journal_path)?;
    let val = parse_json(&raw)?;
    let state = val
        .get("state")
        .and_then(JsonValue::as_str)
        .unwrap_or("UNKNOWN");
    let tx_id = val
        .get("tx_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let backup_dir_rel = val
        .get("backup_dir")
        .and_then(JsonValue::as_str)
        .map(ToString::to_string);

    if state == "COMMITTED" {
        if let Some(ref bdir) = backup_dir_rel {
            if let Ok(full_bdir) = safe_join(project_root, bdir) {
                let _ = fs::remove_dir_all(full_bdir);
            }
        }
        let _ = fs::remove_file(&journal_path);
        report.was_clean = report.swept_tmp_files.is_empty();
        return Ok(report);
    }

    if state != "IN_PROGRESS" {
        return Err(HeyHoError::InvalidFormat(format!(
            "unrecognized WAL journal state '{state}' in {}",
            journal_path.display()
        )));
    }

    let entries = val
        .get("entries")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("WAL journal missing 'entries' array".into()))?;

    // SafeLedger Two-Phase Recovery Invariant:
    // Pass 1 verifies EVERY pre-mutation backup snapshot's SHA-256 digest in memory BEFORE
    // mutating any workspace file, ensuring a corrupted backup aborts loudly rather than leaving
    // a half-rolled-back project.
    let mut verified_restores: Vec<(String, bool, Option<Vec<u8>>)> =
        Vec::with_capacity(entries.len());
    for entry in entries {
        let rel_path = entry
            .get("rel_path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| HeyHoError::InvalidFormat("WAL entry missing 'rel_path'".into()))?
            .to_string();
        let _ = safe_join(project_root, &rel_path)?;
        let existed = entry
            .get("existed")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if existed {
            let expected_sha = entry
                .get("pre_sha256")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    HeyHoError::IntegrityError(format!("WAL entry '{rel_path}' missing pre_sha256"))
                })?;
            let backup_rel = entry
                .get("backup_rel")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    HeyHoError::IntegrityError(format!("WAL entry '{rel_path}' missing backup_rel"))
                })?;
            let backup_path = safe_join(project_root, backup_rel)?;
            let backup_bytes = fs::read(&backup_path).map_err(|e| {
                HeyHoError::IntegrityError(format!(
                    "WAL backup snapshot missing for '{rel_path}': {e}"
                ))
            })?;
            let actual_sha = sha256_hex(&backup_bytes);
            if actual_sha != expected_sha {
                return Err(HeyHoError::IntegrityError(format!(
                    "WAL backup snapshot SHA-256 mismatch for '{rel_path}': expected {expected_sha}, got {actual_sha}"
                )));
            }
            verified_restores.push((rel_path, true, Some(backup_bytes)));
        } else {
            verified_restores.push((rel_path, false, None));
        }
    }

    // Pass 2 replays verified rollback in reverse staging order so dependencies among multi-file
    // edits unwind symmetrically (restoring pre-existing files atomically and unlinking newly created ones).
    for (rel_path, existed, backup_bytes) in verified_restores.into_iter().rev() {
        let target_path = safe_join(project_root, &rel_path)?;
        if existed {
            if let Some(bytes) = backup_bytes {
                atomic_write_bytes(&target_path, &bytes)?;
                report.rolled_back_files.push(rel_path);
            }
        } else if target_path.exists() {
            fs::remove_file(&target_path)?;
            report.removed_created_files.push(rel_path);
        }
    }

    // Cleanup backup directory and journal file once all files are safely restored.
    if let Some(ref bdir) = backup_dir_rel {
        if let Ok(full_bdir) = safe_join(project_root, bdir) {
            let _ = fs::remove_dir_all(full_bdir);
        }
    }
    let _ = fs::remove_file(&journal_path);

    report.recovered_tx_id = Some(tx_id);
    report.was_clean = false;
    Ok(report)
}

fn sweep_orphaned_tmp_files(root: &Path, dir: &Path, swept: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if meta.is_dir() {
            if name == ".git" {
                continue;
            }
            sweep_orphaned_tmp_files(root, &path, swept)?;
        } else if meta.is_file() && is_orphaned_tmp_filename(&name) {
            let _ = fs::remove_file(&path);
            if let Ok(rel) = path.strip_prefix(root) {
                swept.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}

fn is_orphaned_tmp_filename(name: &str) -> bool {
    name.contains(".heyho.tmp.") || name.contains(".tmp.")
}

fn sanitize_id_checked(s: &str) -> Result<String> {
    if s.trim().is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "snapshot/journal id must not be empty".into(),
        ));
    }
    let mapped: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if mapped == s {
        Ok(mapped)
    } else {
        // Append deterministic SHA-256 suffix so non-ASCII IDs (e.g. "章1" vs "節1") never collide
        let suffix = &sha256_hex(s.as_bytes())[..8];
        Ok(format!("{mapped}_{suffix}"))
    }
}

fn random_hex_nonce() -> Result<String> {
    let bytes: [u8; 8] = random_bytes()?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("heyho_ver_{tag}_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rolling_snapshots_prune_and_verify() {
        let dir = temp_dir("snaps");
        let store = SnapshotStore::new(dir.join("snaps"), 2).unwrap();
        let _s1 = store.record("ch1", "v1", b"first").unwrap();
        let s2 = store.record("ch1", "v2", b"second").unwrap();
        let s3 = store.record("ch1", "v3", b"third").unwrap();

        let listed = store.list("ch1").unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, s3.id);
        assert_eq!(listed[1].id, s2.id);
        assert_eq!(store.restore("ch1", &s2.id).unwrap(), b"second");

        // Non-ASCII item IDs must not collide
        let sa = store.record("章1", "zh1", b"chapter one").unwrap();
        let sb = store.record("節1", "zh2", b"section one").unwrap();
        assert_eq!(store.restore("章1", &sa.id).unwrap(), b"chapter one");
        assert_eq!(store.restore("節1", &sb.id).unwrap(), b"section one");

        // Empty item ID rejected
        assert!(store.record("", "bad", b"x").is_err());

        let journal = RecoveryJournal::new(dir.join("journal")).unwrap();
        let tx = journal.begin("draft/ch1.md", b"uncommitted").unwrap();
        assert!(tx.contains(&format!("_{}_", std::process::id())));
        assert_eq!(journal.pending_entries().unwrap().len(), 1);
        journal.commit(&tx).unwrap();
        assert!(journal.pending_entries().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_transaction_commits_multi_file_updates_atomically() {
        let dir = temp_dir("wal_commit");
        fs::create_dir_all(dir.join("draft")).unwrap();
        fs::write(dir.join("draft/ch1.md"), "v1 chapter 1").unwrap();

        let mut wal = WalTransaction::begin(&dir).unwrap();
        wal.stage_write("draft/ch1.md", b"v2 chapter 1").unwrap();
        wal.stage_write("draft/ch2.md", b"brand new chapter 2")
            .unwrap();
        wal.commit().unwrap();

        assert_eq!(
            fs::read_to_string(dir.join("draft/ch1.md")).unwrap(),
            "v2 chapter 1"
        );
        assert_eq!(
            fs::read_to_string(dir.join("draft/ch2.md")).unwrap(),
            "brand new chapter 2"
        );
        assert!(!dir.join(WAL_JOURNAL_REL).exists());

        let report = recover_incomplete_wal(&dir).unwrap();
        assert!(report.was_clean);
        assert!(report.recovered_tx_id.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_crash_recovery_rolls_back_partial_writes_and_sweeps_orphaned_tmp_files() {
        let dir = temp_dir("wal_crash");
        fs::create_dir_all(dir.join("draft")).unwrap();
        let orig_ch1 = b"# Chapter 1\nOriginal verified manuscript text.";
        let orig_meta = b"{\"title\":\"Original\"}";
        fs::write(dir.join("draft/ch1.md"), orig_ch1).unwrap();
        fs::write(dir.join("project.json"), orig_meta).unwrap();

        // Simulate a 3-file transaction that flushes WAL, applies 2 of 3 steps,
        // leaves an orphaned `.tmp.` file on disk, and CRASHES before commit!
        let crashed_tx_id = {
            let mut wal = WalTransaction::begin(&dir).unwrap();
            let id = wal.tx_id().to_string();
            wal.stage_write("draft/ch1.md", b"PARTIALLY WRITTEN NEW CH1")
                .unwrap();
            wal.stage_write("draft/ch2_new.md", b"UNCOMMITTED NEW FILE")
                .unwrap();
            wal.stage_write("project.json", b"{\"title\":\"Updated\"}")
                .unwrap();
            wal.flush_wal().unwrap();

            // Verify WAL file is already on disk with IN_PROGRESS before target files are mutated
            assert!(dir.join(WAL_JOURNAL_REL).exists());

            // Apply only first two operations, leaving project.json untouched (partial crash!)
            wal.apply_step(0).unwrap();
            wal.apply_step(1).unwrap();
            // Simulate orphaned temp file left behind by mid-write crash
            fs::write(
                dir.join("draft/.project.json.heyho.tmp.9999.0.deadbeef"),
                b"partial",
            )
            .unwrap();
            fs::write(dir.join("stray.tmp.1234"), b"orphan").unwrap();
            // Drop `wal` without calling `commit()` -> simulated hard crash!
            id
        };

        // Confirm project is currently half-mutated before recovery
        assert_eq!(
            fs::read(dir.join("draft/ch1.md")).unwrap(),
            b"PARTIALLY WRITTEN NEW CH1"
        );
        assert!(dir.join("draft/ch2_new.md").exists());

        // Starting a new WAL before recovery must be refused
        assert!(matches!(
            WalTransaction::begin(&dir),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Run startup WAL recovery!
        let report = recover_incomplete_wal(&dir).unwrap();
        assert!(!report.was_clean);
        assert_eq!(
            report.recovered_tx_id.as_deref(),
            Some(crashed_tx_id.as_str())
        );
        assert_eq!(report.swept_tmp_files.len(), 2);
        assert!(report
            .rolled_back_files
            .contains(&"draft/ch1.md".to_string()));
        assert!(report
            .removed_created_files
            .contains(&"draft/ch2_new.md".to_string()));

        // Project must be 100% byte-for-byte restored to pre-transaction state with zero corruption!
        assert_eq!(fs::read(dir.join("draft/ch1.md")).unwrap(), orig_ch1);
        assert_eq!(fs::read(dir.join("project.json")).unwrap(), orig_meta);
        assert!(!dir.join("draft/ch2_new.md").exists());
        assert!(!dir.join(WAL_JOURNAL_REL).exists());
        assert!(!dir.join("stray.tmp.1234").exists());

        // Second recovery pass reports clean workspace
        let clean = recover_incomplete_wal(&dir).unwrap();
        assert!(clean.was_clean);
        let _ = fs::remove_dir_all(&dir);
    }
}
