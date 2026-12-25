//! **`SafeLedger` / `Atlas Explorer` Safe Filesystem I/O** — Atomic Writes & Workspace Path Jail.
//!
//! - **Crate / Layer:** `heyho-core` (Crash-Safe Storage & Containment Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Scoped `unsafe` restricted exclusively to Win32 `MoveFileExW`
//!   on Windows targets (0 `unsafe` on Linux/macOS); blocks `..` traversal, NUL/backslash/drive
//!   injection, Windows reserved device names (`CON`, `NUL`, `COM1`..`LPT9`), and symlink escapes.
//! - **Key Public APIs:** `safe_join`, `atomic_write_bytes`, `atomic_write`.
//!
//! Provides POSIX/Windows crash-safe write-sync-rename durability and canonical segment-by-segment
//! path containment enforced across every workspace read/write, archive unpack, and HTTP route.

use crate::error::{HeyHoError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn MoveFileExW(
        lp_existing_file_name: *const u16,
        lp_new_file_name: *const u16,
        dw_flags: u32,
    ) -> i32;
}

/// Checks if a path segment matches a Windows reserved device name (case-insensitive stem).
fn is_windows_reserved_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    WINDOWS_RESERVED_NAMES.contains(&upper.as_str())
}

/// Canonicalizes the nearest existing ancestor of `root` and appends remaining normalized
/// components, ensuring symlinked OS paths (e.g. macOS `/var` -> `/private/var`) match cleanly
/// even when `root` does not yet exist on disk.
fn canonicalize_root(root: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(root) {
        return c;
    }
    let mut tail = Vec::new();
    let mut cur = root.to_path_buf();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if !cur.pop() {
            return root.to_path_buf();
        }
    }
    let mut base = fs::canonicalize(&cur).unwrap_or(cur);
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

/// Safely joins `rel` onto `root`, strictly blocking:
/// - empty or current-directory (`"."`) paths,
/// - null bytes and backslashes,
/// - absolute paths or Windows drive prefixes,
/// - parent-directory traversal (`..`),
/// - Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1`..`9`, `LPT1`..`9`)
///   and trailing dots/spaces,
/// - symlink escapes outside `root`.
pub fn safe_join(root: &Path, rel: impl AsRef<Path>) -> Result<PathBuf> {
    let rel = rel.as_ref();
    let rel_str = rel.to_string_lossy();
    if rel.as_os_str().is_empty() || rel_str.trim().is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "empty relative path rejected".into(),
        ));
    }
    if rel_str.contains('\0') {
        return Err(HeyHoError::SecurityViolation(
            "path contains NUL byte".into(),
        ));
    }
    if rel_str.chars().any(char::is_control) {
        return Err(HeyHoError::SecurityViolation(
            "path contains disallowed control character".into(),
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

    let canon_root = canonicalize_root(root);
    let mut current = canon_root.clone();
    let mut normal_segments = 0usize;

    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                normal_segments += 1;
                let seg_str = seg.to_string_lossy();
                if seg_str.contains(':') {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "drive or colon prefix rejected in path segment: {seg_str}"
                    )));
                }
                if seg_str.ends_with('.') || seg_str.ends_with(' ') {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "trailing dot or space rejected in portable path segment: {seg_str}"
                    )));
                }
                if is_windows_reserved_name(&seg_str) {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "Windows reserved device name rejected in path segment: {seg_str}"
                    )));
                }
                current.push(seg);
                // Inspect every existing prefix via `symlink_metadata` (non-following) so an
                // intermediate symlink cannot silently redirect subsequent segments outside
                // `canon_root` or mask protected dot-directories (e.g. `sub/link_git -> ../.git`).
                if let Ok(meta) = fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        if matches!(
                            seg_str.to_ascii_lowercase().as_str(),
                            ".heyho-gate.json"
                                | ".heyho.lock"
                                | ".heyho.lock.reclaim"
                                | ".heyho-wal"
                        ) {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "security-critical workspace metadata path must not be a symlink: {}",
                                current.display()
                            )));
                        }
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
                        current = resolved;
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

    // Re-canonicalize the deepest existing ancestor of `current` and re-attach any non-existent
    // leaf components so callers ALWAYS receive the true canonical target path inside `canon_root`.
    let mut non_existent_tail = Vec::new();
    let mut probe = current.clone();
    loop {
        match fs::symlink_metadata(&probe) {
            Ok(_) => {
                let canon_base = fs::canonicalize(&probe).map_err(|e| {
                    HeyHoError::SecurityViolation(format!(
                        "dangling or unreadable path rejected: {} ({e})",
                        probe.display()
                    ))
                })?;
                let mut rebuilt = canon_base;
                for seg in non_existent_tail.into_iter().rev() {
                    rebuilt.push(seg);
                }
                current = rebuilt;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if probe == canon_root {
                    break;
                }
                if let Some(name) = probe.file_name() {
                    non_existent_tail.push(name.to_os_string());
                }
                if !probe.pop() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    if normal_segments == 0 || current == canon_root {
        return Err(HeyHoError::SecurityViolation(format!(
            "current-directory or root-alias path rejected: {}",
            rel.display()
        )));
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
/// 1. Creates a unique temporary file in the same parent directory via `create_new(true)` with CSPRNG suffix.
/// 2. Writes all bytes and calls `File::sync_all()`.
/// 3. Atomically replaces `path` (`fs::rename` on Unix; `MoveFileExW` + backoff retry on Windows).
/// 4. Calls `sync_all()` on the parent directory (POSIX durability).
pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());

    // Stage into a sibling temp file in the SAME parent directory so the final rename stays on
    // a single filesystem mount (atomic POSIX `rename` / Win32 `MoveFileExW`) and never leaves
    // a truncated destination if the process crashes mid-write.
    let mut chosen_tmp: Option<(PathBuf, File)> = None;
    for _ in 0..8 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let rand_suffix = crate::vault::random_bytes::<6>()
            .map(|b| hex_encode(&b))
            .unwrap_or_else(|_| format!("{nanos:x}"));
        let candidate = parent.join(format!(".{file_name}.heyho.tmp.{pid}.{seq}.{rand_suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                chosen_tmp = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(HeyHoError::Io(e)),
        }
    }

    let (tmp_path, mut tmp_file) = chosen_tmp.ok_or_else(|| {
        HeyHoError::Other("failed to allocate unique temporary file for atomic write".into())
    })?;

    let write_res = (|| -> Result<()> {
        tmp_file.write_all(data)?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        replace_file_atomic(&tmp_path, path)?;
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

#[cfg(not(windows))]
fn replace_file_atomic(tmp_path: &Path, dst_path: &Path) -> Result<()> {
    fs::rename(tmp_path, dst_path)?;
    Ok(())
}

#[cfg(windows)]
fn replace_file_atomic(tmp_path: &Path, dst_path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::thread;
    use std::time::Duration;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    let src_w: Vec<u16> = tmp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut last_err = None;
    for attempt in 0..5u32 {
        // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 buffers valid for the call duration.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        // Retry transiently on ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32)
        if matches!(raw, 5 | 32) && attempt < 4 {
            thread::sleep(Duration::from_millis(10u64 << attempt));
            last_err = Some(err);
            continue;
        }
        return Err(HeyHoError::Io(err));
    }
    Err(HeyHoError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::Other, "MoveFileExW failed")
    })))
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

fn hex_encode(bytes: &[u8]) -> String {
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

        // Reject empty and "." paths
        assert!(matches!(
            safe_join(&dir, ""),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            safe_join(&dir, "."),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            safe_join(&dir, "./."),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Block Windows reserved device names and trailing dots/spaces
        for bad in [
            "CON",
            "nul",
            "PRN.md",
            "draft/aux.txt",
            "COM1",
            "com9.json",
            "LPT1",
            "sub/lpt9.docx",
            "file.",
            "file ",
        ] {
            assert!(
                matches!(safe_join(&dir, bad), Err(HeyHoError::SecurityViolation(_))),
                "expected safe_join to reject '{bad}'"
            );
        }

        // Valid names that merely start with reserved prefixes must still pass
        assert!(safe_join(&dir, "draft/conclusion.md").is_ok());
        assert!(safe_join(&dir, "draft/auxiliary.md").is_ok());
        assert!(safe_join(&dir, "draft/com10.md").is_ok());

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

    #[cfg(unix)]
    #[test]
    fn rt2_safe_join_returns_canonical_path_for_internal_symlinks() {
        let dir = temp_dir("rt2_internal_symlink");
        let canon_dir = fs::canonicalize(&dir).unwrap();
        let git_dir = dir.join(".git");
        let sub_dir = dir.join("sub");
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(git_dir.join("config"), "[core]\n").unwrap();

        // Internal symlink inside workspace pointing to `../.git`
        std::os::unix::fs::symlink(Path::new("../.git"), sub_dir.join("link_git_dir")).unwrap();
        // Internal symlink pointing directly to workspace root
        std::os::unix::fs::symlink(Path::new(".."), sub_dir.join("link_root")).unwrap();

        // 1. Existing target through internal symlink MUST resolve to true canonical `.git/config`
        let resolved_existing = safe_join(&dir, "sub/link_git_dir/config").unwrap();
        assert_eq!(resolved_existing, canon_dir.join(".git/config"));
        let rel_existing = resolved_existing.strip_prefix(&canon_dir).unwrap();
        assert_eq!(rel_existing, Path::new(".git/config"));

        // 2. Non-existent leaf under internal symlink MUST still expose true canonical `.git/hooks/pre-commit`
        let resolved_new = safe_join(&dir, "sub/link_git_dir/hooks/pre-commit").unwrap();
        assert_eq!(resolved_new, canon_dir.join(".git/hooks/pre-commit"));
        let rel_new = resolved_new.strip_prefix(&canon_dir).unwrap();
        assert_eq!(rel_new, Path::new(".git/hooks/pre-commit"));

        // 3. Internal symlink aliasing workspace root itself MUST be rejected as root-alias
        let root_alias = safe_join(&dir, "sub/link_root");
        assert!(matches!(root_alias, Err(HeyHoError::SecurityViolation(_))));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt3_safe_join_rejects_control_characters() {
        let dir = temp_dir("rt3_ctrl");
        for bad in [
            "bad\nname.md",
            "bad\rname.md",
            "bad\tname.md",
            "bad\0name.md",
            "sub/esc\x1b[31m.md",
            "sub/del\x7f.md",
            "sub/c1\u{0085}.md",
        ] {
            assert!(
                matches!(safe_join(&dir, bad), Err(HeyHoError::SecurityViolation(_))),
                "expected safe_join to reject control-char path {bad:?}"
            );
        }
        assert!(safe_join(&dir, "sub/clean_name-1.md").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
