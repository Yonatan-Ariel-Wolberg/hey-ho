//! **`SafeLedger` Exclusive Project Lock** — Atomic `.heyho.lock` Guard & Stale Recovery.
//!
//! - **Crate / Layer:** `heyho-core` (Concurrency & Crash-Recovery Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Scoped `unsafe` restricted solely to non-Linux POSIX
//!   `kill(pid, 0)` and Win32 `OpenProcess`/`GetExitCodeProcess` liveness probes (0 `unsafe` on
//!   Linux, which inspects `/proc/<pid>/status`); zero privileged operations.
//! - **Key Public APIs:** `LOCK_FILENAME`, `LockInfo`, `ProjectLock`, `read_lock_info`, `is_lock_stale`.
//!
//! Publishes `.heyho.lock` atomically via pre-synced sibling temp file + `hard_link` (eliminating
//! empty-file race windows), verifies owner PID + 128-bit CSPRNG nonce + Unix inode on `Drop`,
//! and serializes stale-lock reclamation through an exclusive gate file to defeat TOCTOU races.

use crate::error::{HeyHoError, Result};
use crate::json::{parse_json, JsonValue};
use crate::vault::random_bytes;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Lock filename placed at the root of an open project directory.
pub const LOCK_FILENAME: &str = ".heyho.lock";
const RECLAIM_GATE_FILENAME: &str = ".heyho.lock.reclaim";
const EMPTY_LOCK_GRACE_SECS: u64 = 2;

#[cfg(all(unix, not(target_os = "linux")))]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_process_id: u32,
    ) -> *mut core::ffi::c_void;
    fn GetExitCodeProcess(h_process: *mut core::ffi::c_void, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
}

/// Parsed metadata from an existing `.heyho.lock` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockInfo {
    pub pid: u32,
    pub timestamp_secs: u64,
    pub owner: String,
    pub nonce: String,
    pub hostname: String,
}

/// Exclusive project lock guard. Verifies unique owner nonce before unlinking `.heyho.lock` on drop.
#[derive(Debug)]
pub struct ProjectLock {
    lock_path: PathBuf,
    info: LockInfo,
    #[cfg(unix)]
    inode: Option<u64>,
}

impl ProjectLock {
    /// Atomically acquires `.heyho.lock` in `project_dir` with zero empty-file race window:
    /// 1. Writes complete JSON metadata (including CSPRNG 128-bit `nonce`) to a unique sibling temp file and calls `sync_all()`.
    /// 2. Atomically publishes it via `fs::hard_link(&tmp_path, &lock_path)` (fails with `AlreadyExists` if locked).
    /// 3. Cleans up the sibling temp link.
    ///
    /// Returns [`HeyHoError::LockHeld`] if a lock already exists.
    pub fn acquire(project_dir: &Path) -> Result<Self> {
        fs::create_dir_all(project_dir)?;
        let lock_path = project_dir.join(LOCK_FILENAME);
        let nonce_bytes: [u8; 16] = random_bytes()?;
        let nonce = bytes_to_hex(&nonce_bytes);
        let info = LockInfo {
            pid: std::process::id(),
            timestamp_secs: now_epoch_secs(),
            owner: std::env::var("USER")
                .or_else(|_| std::env::var("USERNAME"))
                .unwrap_or_else(|_| "local".to_string()),
            nonce: nonce.clone(),
            hostname: local_hostname(),
        };

        let mut map = BTreeMap::new();
        map.insert("pid".to_string(), JsonValue::Number(f64::from(info.pid)));
        map.insert(
            "timestamp_secs".to_string(),
            JsonValue::Number(info.timestamp_secs as f64),
        );
        map.insert("owner".to_string(), JsonValue::String(info.owner.clone()));
        map.insert("nonce".to_string(), JsonValue::String(info.nonce.clone()));
        map.insert(
            "hostname".to_string(),
            JsonValue::String(info.hostname.clone()),
        );
        let payload = JsonValue::Object(map).to_pretty_string();

        // Populate a sibling temp file BEFORE making `.heyho.lock` visible via hard_link.
        let tmp_path = project_dir.join(format!(".heyho.lock.tmp.{}.{}", info.pid, nonce));
        let create_tmp_res = (|| -> Result<()> {
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            tmp_file.write_all(payload.as_bytes())?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = create_tmp_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        // Atomically link the fully populated temp file into `.heyho.lock` so readers never observe
        // a 0-byte or partially written JSON lock file, then unconditionally unlink the temp name.
        let link_res = fs::hard_link(&tmp_path, &lock_path);
        let _ = fs::remove_file(&tmp_path);

        match link_res {
            Ok(()) => {
                #[cfg(unix)]
                let inode = lock_inode(&lock_path);
                Ok(Self {
                    lock_path,
                    info,
                    #[cfg(unix)]
                    inode,
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(lock_held_error(&lock_path))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                // Fallback for filesystems that do not support hard links (e.g., FAT32/exFAT).
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                {
                    Ok(mut file) => {
                        file.write_all(payload.as_bytes())?;
                        file.sync_all()?;
                        #[cfg(unix)]
                        let inode = lock_inode(&lock_path);
                        Ok(Self {
                            lock_path,
                            info,
                            #[cfg(unix)]
                            inode,
                        })
                    }
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                        Err(lock_held_error(&lock_path))
                    }
                    Err(ce) => Err(HeyHoError::Io(ce)),
                }
            }
            Err(e) => Err(HeyHoError::Io(e)),
        }
    }

    /// Acquires `.heyho.lock`, automatically reclaiming a stale lock if the owning
    /// process is dead or the lock is older than `stale_after_secs`.
    /// Serializes stale-lock reclamation via an atomic gate file so two racing callers
    /// cannot delete a newly acquired live lock.
    pub fn acquire_with_stale_recovery(project_dir: &Path, stale_after_secs: u64) -> Result<Self> {
        match Self::acquire(project_dir) {
            Ok(guard) => Ok(guard),
            Err(HeyHoError::LockHeld(msg)) => {
                let lock_path = project_dir.join(LOCK_FILENAME);
                if !is_lock_stale(&lock_path, stale_after_secs) {
                    return Err(HeyHoError::LockHeld(msg));
                }

                // Serialize stale reclamation via an exclusive gate file to eliminate TOCTOU races.
                let gate_path = project_dir.join(RECLAIM_GATE_FILENAME);
                let _gate = match acquire_reclaim_gate(&gate_path) {
                    Some(g) => g,
                    None => return Err(HeyHoError::LockHeld(msg)),
                };

                // Re-check staleness inside the reclaim critical section!
                if is_lock_stale(&lock_path, stale_after_secs) {
                    let _ = fs::remove_file(&lock_path);
                    Self::acquire(project_dir)
                } else {
                    Err(lock_held_error(&lock_path))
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
        // Strictly verify we still own `.heyho.lock` (matching nonce + pid + inode on Unix)
        // before unlinking, so dropping a reclaimed lock NEVER deletes a new live owner's lock!
        let Ok(current) = read_lock_info(&self.lock_path) else {
            return;
        };
        if current.nonce != self.info.nonce || current.pid != self.info.pid {
            return;
        }
        #[cfg(unix)]
        if let (Some(expected_ino), Some(actual_ino)) = (self.inode, lock_inode(&self.lock_path)) {
            if expected_ino != actual_ino {
                return;
            }
        }
        let _ = fs::remove_file(&self.lock_path);
    }
}

struct ReclaimGate {
    path: PathBuf,
}

impl Drop for ReclaimGate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_reclaim_gate(gate_path: &Path) -> Option<ReclaimGate> {
    // Expire an abandoned reclaim gate after 15 s in case a prior reclaimer crashed mid-recovery.
    if let Ok(meta) = fs::metadata(gate_path) {
        if let Ok(modified) = meta.modified() {
            if SystemTime::now()
                .duration_since(modified)
                .unwrap_or(Duration::ZERO)
                > Duration::from_secs(15)
            {
                let _ = fs::remove_file(gate_path);
            }
        }
    }
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(gate_path)
    {
        Ok(mut f) => {
            let _ = write!(f, "{}", std::process::id());
            Some(ReclaimGate {
                path: gate_path.to_path_buf(),
            })
        }
        Err(_) => None,
    }
}

fn lock_held_error(lock_path: &Path) -> HeyHoError {
    let existing = read_lock_info(lock_path).ok();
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
    HeyHoError::LockHeld(detail)
}

#[cfg(unix)]
fn lock_inode(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| m.ino())
}

/// Reads and parses lock metadata from `.heyho.lock`.
pub fn read_lock_info(lock_path: &Path) -> Result<LockInfo> {
    let raw = fs::read_to_string(lock_path)?;
    let val = parse_json(&raw)?;
    let pid_u64 = val
        .get("pid")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| HeyHoError::InvalidFormat("lock missing pid".into()))?;
    let pid = u32::try_from(pid_u64)
        .map_err(|_| HeyHoError::InvalidFormat("lock pid exceeds u32::MAX".into()))?;
    let timestamp_secs = val
        .get("timestamp_secs")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| HeyHoError::InvalidFormat("lock missing timestamp_secs".into()))?;
    let owner = val
        .get("owner")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown")
        .to_string();
    let nonce = val
        .get("nonce")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let hostname = val
        .get("hostname")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    Ok(LockInfo {
        pid,
        timestamp_secs,
        owner,
        nonce,
        hostname,
    })
}

/// Returns `true` if `lock_path` is stale (owning local PID is no longer alive,
/// lock timestamp exceeds `max_age_secs`, or lock file is corrupt and older than the creation grace window).
#[must_use]
pub fn is_lock_stale(lock_path: &Path, max_age_secs: u64) -> bool {
    let info = match read_lock_info(lock_path) {
        Ok(i) => i,
        Err(_) => {
            // Guard against deleting a freshly created lock on non-hardlink filesystems
            if let Ok(meta) = fs::metadata(lock_path) {
                if let Ok(modified) = meta.modified() {
                    if SystemTime::now()
                        .duration_since(modified)
                        .unwrap_or(Duration::ZERO)
                        < Duration::from_secs(EMPTY_LOCK_GRACE_SECS)
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    };
    let now = now_epoch_secs();
    if now.saturating_sub(info.timestamp_secs) >= max_age_secs {
        return true;
    }
    // If lock carries a different hostname (shared NFS/SMB), rely on max_age_secs rather than local PID.
    let local_host = local_hostname();
    if !info.hostname.is_empty() && !local_host.is_empty() && info.hostname != local_host {
        return false;
    }
    !process_appears_alive(info.pid)
}

#[cfg(target_os = "linux")]
fn process_appears_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if !proc_dir.exists() {
        return false;
    }
    // Check for zombie ('Z') or dead ('X') state in /proc/<pid>/status
    if let Ok(status) = fs::read_to_string(proc_dir.join("status")) {
        for line in status.lines() {
            if let Some(state_val) = line.strip_prefix("State:") {
                let st = state_val.trim();
                if st.starts_with('Z') || st.starts_with('X') {
                    return false;
                }
                break;
            }
        }
    }
    true
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_appears_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: POSIX `kill(pid, 0)` performs a signal-0 existence check without delivering a signal.
    let rc = unsafe { kill(pid_i32, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM (1) means the process exists under another user; ESRCH means dead.
    std::io::Error::last_os_error().raw_os_error() == Some(1)
}

#[cfg(windows)]
fn process_appears_alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;
    if pid == 0 {
        return false;
    }
    // SAFETY: Win32 OpenProcess/GetExitCodeProcess/CloseHandle with valid pointers and handle check.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(not(any(unix, windows)))]
fn process_appears_alive(pid: u32) -> bool {
    pid != 0
}

fn local_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    String::new()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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
            let guard = ProjectLock::acquire(&dir).unwrap();
            assert_eq!(guard.info().nonce.len(), 32);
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

    #[test]
    fn drop_verifies_owner_nonce_and_does_not_unlink_reclaimed_lock() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("heyho_lock_owner_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let original_guard = ProjectLock::acquire(&dir).unwrap();
        let original_nonce = original_guard.info().nonce.clone();

        // Simulate external stale reclamation: another live process replaces `.heyho.lock`
        fs::remove_file(dir.join(LOCK_FILENAME)).unwrap();
        let new_owner = ProjectLock::acquire(&dir).unwrap();
        let new_nonce = new_owner.info().nonce.clone();
        assert_ne!(original_nonce, new_nonce);

        // Dropping the old guard MUST NOT delete the new owner's lock!
        drop(original_guard);
        assert!(dir.join(LOCK_FILENAME).exists());
        let on_disk = read_lock_info(&dir.join(LOCK_FILENAME)).unwrap();
        assert_eq!(on_disk.nonce, new_nonce);

        // Dropping the real current owner cleans up cleanly
        drop(new_owner);
        assert!(!dir.join(LOCK_FILENAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fresh_unparseable_lock_is_not_treated_as_stale_immediately() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("heyho_lock_grace_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join(LOCK_FILENAME);
        fs::write(&lock_path, "").unwrap();
        // Brand-new empty lock file must NOT be treated as stale within grace window
        assert!(!is_lock_stale(&lock_path, 3600));
        let _ = fs::remove_dir_all(&dir);
    }
}
