//! Rolling SHA-256 snapshot versioning and crash-recovery write journal.

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, atomic_write_bytes};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SNAP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        let safe_item = sanitize_id(item_id);
        let item_dir = self.root.join(&safe_item);
        fs::create_dir_all(&item_dir)?;

        let ts = now_secs();
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let digest = sha256_hex(content);
        let id = format!("{ts:012}_{seq:06}_{}", &digest[..12]);

        let data_path = item_dir.join(format!("{id}.snap"));
        let meta_path = item_dir.join(format!("{id}.json"));

        atomic_write_bytes(&data_path, content)?;
        let mut map = BTreeMap::new();
        map.insert("id".to_string(), JsonValue::String(id.clone()));
        map.insert("item_id".to_string(), JsonValue::String(item_id.to_string()));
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

    /// Lists snapshots for `item_id`, newest first.
    pub fn list(&self, item_id: &str) -> Result<Vec<SnapshotMeta>> {
        let item_dir = self.root.join(sanitize_id(item_id));
        if !item_dir.exists() {
            return Ok(Vec::new());
        }
        let mut metas = Vec::new();
        for entry in fs::read_dir(&item_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let raw = fs::read_to_string(&path)?;
                let val = parse_json(&raw)?;
                metas.push(SnapshotMeta {
                    id: val
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string(),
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
        let item_dir = self.root.join(sanitize_id(item_id));
        let clean_snap = sanitize_id(snap_id);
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
    pub fn begin(&self, target_rel_path: &str, payload: &[u8]) -> Result<String> {
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tx_id = format!("tx_{:012}_{seq:06}", now_secs());
        let digest = sha256_hex(payload);

        let mut map = BTreeMap::new();
        map.insert("tx_id".to_string(), JsonValue::String(tx_id.clone()));
        map.insert(
            "target_rel_path".to_string(),
            JsonValue::String(target_rel_path.to_string()),
        );
        map.insert("sha256".to_string(), JsonValue::String(digest));
        map.insert("state".to_string(), JsonValue::String("pending".to_string()));

        atomic_write_bytes(&self.root.join(format!("{tx_id}.bin")), payload)?;
        atomic_write(
            &self.root.join(format!("{tx_id}.json")),
            &JsonValue::Object(map).to_pretty_string(),
        )?;
        Ok(tx_id)
    }

    /// Commits (removes) a completed write transaction from the pending journal.
    pub fn commit(&self, tx_id: &str) -> Result<()> {
        let clean = sanitize_id(tx_id);
        let _ = fs::remove_file(self.root.join(format!("{clean}.json")));
        let _ = fs::remove_file(self.root.join(format!("{clean}.bin")));
        Ok(())
    }

    /// Lists all uncommitted (crash-interrupted) journal entries whose payload passes SHA-256 check.
    pub fn pending_entries(&self) -> Result<Vec<JournalEntry>> {
        let mut out = Vec::new();
        for item in fs::read_dir(&self.root)? {
            let path = item?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            let val = parse_json(&raw)?;
            let tx_id = val
                .get("tx_id")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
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
            let bin_path = self.root.join(format!("{}.bin", sanitize_id(&tx_id)));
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

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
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

    #[test]
    fn rolling_snapshots_prune_and_verify() {
        let dir = std::env::temp_dir().join(format!(
            "heyho_ver_{}_{}",
            std::process::id(),
            now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = SnapshotStore::new(dir.join("snaps"), 2).unwrap();
        let _s1 = store.record("ch1", "v1", b"first").unwrap();
        let s2 = store.record("ch1", "v2", b"second").unwrap();
        let s3 = store.record("ch1", "v3", b"third").unwrap();

        let listed = store.list("ch1").unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, s3.id);
        assert_eq!(listed[1].id, s2.id);
        assert_eq!(store.restore("ch1", &s2.id).unwrap(), b"second");

        let journal = RecoveryJournal::new(dir.join("journal")).unwrap();
        let tx = journal.begin("draft/ch1.md", b"uncommitted").unwrap();
        assert_eq!(journal.pending_entries().unwrap().len(), 1);
        journal.commit(&tx).unwrap();
        assert!(journal.pending_entries().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
