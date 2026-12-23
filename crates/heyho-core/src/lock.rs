//! Exclusive `.heyho.lock` file guard with PID/timestamp metadata and stale lock detection.

use crate::error::{HeyHoError, Result};
use crate::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Lock filename placed at the root of an open project directory.
pub const LOCK_FILENAME: &str = ".heyho.lock";

/// Parsed metadata from an existing `.heyho.lock` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockInfo {
    pub pid: u32,
    pub timestamp_secs: u64,
    pub owner: String,
}

/// Exclusive project lock guard. Removes `.heyho.lock` automatically on drop.
#[derive(Debug)]
pub struct ProjectLock {
    lock_path: PathBuf,
    info: LockInfo,
}

impl ProjectLock {
    /// Atomically acquires `.heyho.lock` in `project_dir` using `create_new(true)`.
    /// Returns [`HeyHoError::LockHeld`] if a lock already exists.
    pub fn acquire(project_dir: &Path) -> Result<Self> {
        fs::create_dir_all(project_dir)?;
        let lock_path = project_dir.join(LOCK_FILENAME);
        let info = LockInfo {
            pid: std::process::id(),
            timestamp_secs: now_epoch_secs(),
            owner: std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "local".to_string()),
        };

        let mut map = BTreeMap::new();
        map.insert("pid".to_string(), JsonValue::Number(f64::from(info.pid)));
        map.insert(
            "timestamp_secs".to_string(),
            JsonValue::Number(info.timestamp_secs as f64),
        );
        map.insert("owner".to_string(), JsonValue::String(info.owner.clone()));
        let payload = JsonValue::Object(map).to_pretty_string();

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                file.write_all(payload.as_bytes())?;
                file.sync_all()?;
                Ok(Self { lock_path, info })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_lock_info(&lock_path).ok();
                let detail = match existing {
                    Some(ex) => format!(
                        "held by PID {} (owner '{}', epoch {}) at {}",
                        ex.pid,
                        ex.owner,
                        ex.timestamp_secs,
                        lock_path.display()
                    ),
                    None => format!("lock file already exists at {}", lock_path.display()),
                };
                Err(HeyHoError::LockHeld(detail))
            }
            Err(e) => Err(HeyHoError::Io(e)),
        }
    }

    /// Acquires `.heyho.lock`, automatically reclaiming a stale lock if the owning
    /// process is dead or the lock is older than `stale_after_secs`.
    pub fn acquire_with_stale_recovery(project_dir: &Path, stale_after_secs: u64) -> Result<Self> {
        match Self::acquire(project_dir) {
            Ok(guard) => Ok(guard),
            Err(HeyHoError::LockHeld(msg)) => {
                let lock_path = project_dir.join(LOCK_FILENAME);
                if is_lock_stale(&lock_path, stale_after_secs) {
                    let _ = fs::remove_file(&lock_path);
                    Self::acquire(project_dir)
                } else {
                    Err(HeyHoError::LockHeld(msg))
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Returns metadata for the currently held lock.
    #[must_use]
    pub fn info(&self) -> &LockInfo {
        &self.info
    }

    /// Path to the active `.heyho.lock` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Reads and parses lock metadata from `.heyho.lock`.
pub fn read_lock_info(lock_path: &Path) -> Result<LockInfo> {
    let raw = fs::read_to_string(lock_path)?;
    let val = parse_json(&raw)?;
    let pid = val
        .get("pid")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| HeyHoError::InvalidFormat("lock missing pid".into()))? as u32;
    let timestamp_secs = val
        .get("timestamp_secs")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| HeyHoError::InvalidFormat("lock missing timestamp_secs".into()))?;
    let owner = val
        .get("owner")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    Ok(LockInfo {
        pid,
        timestamp_secs,
        owner,
    })
}

/// Returns `true` if `lock_path` is stale (owning PID is no longer alive on Linux,
/// or lock timestamp exceeds `max_age_secs`, or the lock file is corrupt).
#[must_use]
pub fn is_lock_stale(lock_path: &Path, max_age_secs: u64) -> bool {
    let Ok(info) = read_lock_info(lock_path) else {
        return true;
    };
    let now = now_epoch_secs();
    if now.saturating_sub(info.timestamp_secs) >= max_age_secs {
        return true;
    }
    !process_appears_alive(info.pid)
}

#[cfg(target_os = "linux")]
fn process_appears_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn process_appears_alive(pid: u32) -> bool {
    pid != 0
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_blocks_second_holder_and_reclaims_stale() {
        let dir = std::env::temp_dir().join(format!(
            "heyho_lock_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        {
            let _guard = ProjectLock::acquire(&dir).unwrap();
            let err = ProjectLock::acquire(&dir).unwrap_err();
            assert!(matches!(err, HeyHoError::LockHeld(_)));
        }
        // Dropped cleanly
        assert!(!dir.join(LOCK_FILENAME).exists());

        // Write a stale lock referencing dead PID 9999999 and old timestamp
        fs::write(
            dir.join(LOCK_FILENAME),
            r#"{"pid": 9999999, "timestamp_secs": 1000, "owner": "ghost"}"#,
        )
        .unwrap();
        assert!(is_lock_stale(&dir.join(LOCK_FILENAME), 3600));
        let recovered = ProjectLock::acquire_with_stale_recovery(&dir, 3600).unwrap();
        assert_eq!(recovered.info().pid, std::process::id());
        drop(recovered);
        let _ = fs::remove_dir_all(&dir);
    }
}
