//! Crash-safe atomic file I/O and strict path-traversal / symlink containment.

use crate::error::{HeyHoError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Safely joins `rel` onto `root`, strictly blocking:
/// - null bytes,
/// - absolute paths or Windows drive prefixes,
/// - parent-directory traversal (`..`),
/// - symlink escapes outside `root`.
pub fn safe_join(root: &Path, rel: impl AsRef<Path>) -> Result<PathBuf> {
    let rel = rel.as_ref();
    let rel_str = rel.to_string_lossy();
    if rel_str.contains('\0') {
        return Err(HeyHoError::SecurityViolation(
            "path contains NUL byte".into(),
        ));
    }
    if rel_str.contains('\\') {
        return Err(HeyHoError::SecurityViolation(
            "backslash path separator disallowed in portable relative path".into(),
        ));
    }
    if rel.is_absolute() {
        return Err(HeyHoError::SecurityViolation(format!(
            "absolute path rejected: {}",
            rel.display()
        )));
    }

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut current = canon_root.clone();

    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if seg_str.contains(':') {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "drive or colon prefix rejected in path segment: {seg_str}"
                    )));
                }
                current.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        let resolved = fs::canonicalize(&current).map_err(|e| {
                            HeyHoError::SecurityViolation(format!(
                                "dangling or unreadable symlink rejected: {} ({e})",
                                current.display()
                            ))
                        })?;
                        if !resolved.starts_with(&canon_root) {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "symlink escape outside workspace root: {} -> {}",
                                current.display(),
                                resolved.display()
                            )));
                        }
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "path traversal component rejected: {}",
                    rel.display()
                )));
            }
        }
    }

    if !current.starts_with(&canon_root) {
        return Err(HeyHoError::SecurityViolation(format!(
            "resolved path escaped root: {}",
            current.display()
        )));
    }
    Ok(current)
}

/// Atomically writes `data` to `path`:
/// 1. Creates a unique temporary file in the same parent directory via `create_new(true)`.
/// 2. Writes all bytes and calls `File::sync_all()`.
/// 3. Atomically replaces `path` with `fs::rename`.
/// 4. Calls `sync_all()` on the parent directory (POSIX durability).
pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{file_name}.heyho.tmp.{pid}.{seq}.{nanos}"));

    let write_res = (|| -> Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)?;
        sync_parent_dir(parent);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Atomically writes UTF-8 string `content` to `path`.
pub fn atomic_write(path: &Path, content: &str) -> Result<()> {
    atomic_write_bytes(path, content.as_bytes())
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "heyho_fs_safe_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_write_roundtrip_leaves_no_temp_files() {
        let dir = temp_dir("atomic");
        let target = dir.join("doc.md");
        atomic_write(&target, "hello atomic").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "hello atomic");
        atomic_write(&target, "updated atomically").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "updated atomically");
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["doc.md"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_join_blocks_traversal_and_absolute() {
        let dir = temp_dir("join");
        assert!(safe_join(&dir, "../etc/passwd").is_err());
        assert!(safe_join(&dir, "a/../../b").is_err());
        assert!(safe_join(&dir, "/etc/passwd").is_err());
        assert!(safe_join(&dir, "sub/ok.md").is_ok());

        #[cfg(unix)]
        {
            let outside = temp_dir("outside");
            let link = dir.join("escape_link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            let err = safe_join(&dir, "escape_link/secret.txt").unwrap_err();
            assert!(matches!(err, HeyHoError::SecurityViolation(_)));
            let _ = fs::remove_dir_all(&outside);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
