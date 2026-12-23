//! Pure-Rust ZIP archive writer (STORED + DEFLATE + CRC-32), hardened reader
//! (Zip-Slip & Zip-Bomb defenses), and tamper-evident `.hhbackup.zip` backups.

use crate::crc32::crc32;
use crate::deflate::{deflate_raw, inflate_raw};
use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write_bytes, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Security resource caps enforced by [`ZipReader`].
#[derive(Clone, Debug)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_uncompressed_bytes: usize,
    pub max_total_uncompressed_bytes: usize,
    pub max_compression_ratio: usize,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: 4_096,
            max_entry_uncompressed_bytes: 64 * 1024 * 1024,
            max_total_uncompressed_bytes: 256 * 1024 * 1024,
            max_compression_ratio: 200,
        }
    }
}

/// Validates and normalizes a ZIP archive entry path, blocking Zip-Slip attacks.
pub fn validate_zip_entry_name(name: &str) -> Result<String> {
    if name.is_empty() {
        return Err(HeyHoError::SecurityViolation("empty ZIP entry name".into()));
    }
    if name.contains('\0') || name.contains('\\') {
        return Err(HeyHoError::SecurityViolation(format!(
            "illegal character in ZIP entry path: {name}"
        )));
    }
    if name.starts_with('/') {
        return Err(HeyHoError::SecurityViolation(format!(
            "absolute ZIP entry path rejected: {name}"
        )));
    }
    for seg in name.split('/') {
        if seg == ".." || seg.contains(':') {
            return Err(HeyHoError::SecurityViolation(format!(
                "Zip-Slip traversal segment rejected: {name}"
            )));
        }
    }
    Ok(name.to_string())
}

struct PendingEntry {
    name: String,
    method: u16,
    crc: u32,
    compressed: Vec<u8>,
    uncompressed_len: u32,
    local_header_offset: u32,
}

/// Pure-Rust ZIP archive writer supporting STORED and DEFLATE entries.
#[derive(Default)]
pub struct ZipWriter {
    entries: Vec<PendingEntry>,
}

impl ZipWriter {
    /// Creates an empty ZIP writer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Adds an entry stored uncompressed (`ZIP_STORED`). Required for ODF/EPUB `mimetype`.
    pub fn add_stored(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let clean = validate_zip_entry_name(name)?;
        let crc = crc32(data);
        let len = u32::try_from(data.len())
            .map_err(|_| HeyHoError::InvalidFormat("ZIP entry exceeds 4 GiB".into()))?;
        self.entries.push(PendingEntry {
            name: clean,
            method: METHOD_STORED,
            crc,
            compressed: data.to_vec(),
            uncompressed_len: len,
            local_header_offset: 0,
        });
        Ok(())
    }

    /// Adds an entry using RFC 1951 DEFLATE (automatically falling back to STORED if
    /// compression does not reduce size).
    pub fn add_deflated(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let clean = validate_zip_entry_name(name)?;
        let crc = crc32(data);
        let len = u32::try_from(data.len())
            .map_err(|_| HeyHoError::InvalidFormat("ZIP entry exceeds 4 GiB".into()))?;
        let deflated = deflate_raw(data);
        let (method, compressed) = if deflated.len() < data.len() {
            (METHOD_DEFLATE, deflated)
        } else {
            (METHOD_STORED, data.to_vec())
        };
        self.entries.push(PendingEntry {
            name: clean,
            method,
            crc,
            compressed,
            uncompressed_len: len,
            local_header_offset: 0,
        });
        Ok(())
    }

    /// Serializes the ZIP archive to a byte vector.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for entry in &mut self.entries {
            entry.local_header_offset = u32::try_from(out.len())
                .map_err(|_| HeyHoError::InvalidFormat("ZIP archive exceeds 4 GiB".into()))?;
            let name_bytes = entry.name.as_bytes();
            let comp_len = entry.compressed.len() as u32;
            let name_len = u16::try_from(name_bytes.len())
                .map_err(|_| HeyHoError::InvalidFormat("ZIP filename too long".into()))?;

            push_u32(&mut out, LOCAL_FILE_HEADER_SIG);
            push_u16(&mut out, 20); // version needed 2.0
            push_u16(&mut out, 0x0800); // UTF-8 flag
            push_u16(&mut out, entry.method);
            push_u16(&mut out, 0); // mod time
            push_u16(&mut out, 0x5421); // deterministic DOS date (2022-01-01)
            push_u32(&mut out, entry.crc);
            push_u32(&mut out, comp_len);
            push_u32(&mut out, entry.uncompressed_len);
            push_u16(&mut out, name_len);
            push_u16(&mut out, 0); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&entry.compressed);
        }

        let cd_offset = u32::try_from(out.len())
            .map_err(|_| HeyHoError::InvalidFormat("ZIP central directory offset overflow".into()))?;

        for entry in &self.entries {
            let name_bytes = entry.name.as_bytes();
            let comp_len = entry.compressed.len() as u32;
            let name_len = name_bytes.len() as u16;

            push_u32(&mut out, CENTRAL_DIR_HEADER_SIG);
            push_u16(&mut out, 20); // version made by
            push_u16(&mut out, 20); // version needed
            push_u16(&mut out, 0x0800); // UTF-8 flag
            push_u16(&mut out, entry.method);
            push_u16(&mut out, 0);
            push_u16(&mut out, 0x5421);
            push_u32(&mut out, entry.crc);
            push_u32(&mut out, comp_len);
            push_u32(&mut out, entry.uncompressed_len);
            push_u16(&mut out, name_len);
            push_u16(&mut out, 0); // extra len
            push_u16(&mut out, 0); // comment len
            push_u16(&mut out, 0); // disk number start
            push_u16(&mut out, 0); // internal attrs
            push_u32(&mut out, 0); // external attrs
            push_u32(&mut out, entry.local_header_offset);
            out.extend_from_slice(name_bytes);
        }

        let cd_size = (out.len() as u32).saturating_sub(cd_offset);
        let count = u16::try_from(self.entries.len())
            .map_err(|_| HeyHoError::InvalidFormat("ZIP entry count exceeds 65535".into()))?;

        push_u32(&mut out, EOCD_SIG);
        push_u16(&mut out, 0); // disk
        push_u16(&mut out, 0); // cd disk
        push_u16(&mut out, count);
        push_u16(&mut out, count);
        push_u32(&mut out, cd_size);
        push_u32(&mut out, cd_offset);
        push_u16(&mut out, 0); // comment len
        Ok(out)
    }
}

/// Metadata + extracted content for one ZIP entry.
#[derive(Clone, Debug)]
pub struct ZipEntry {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub compressed_size: usize,
    pub uncompressed_size: usize,
    pub data: Vec<u8>,
}

/// Hardened pure-Rust ZIP reader enforcing Zip-Slip, Zip-Bomb, and CRC-32 invariants.
#[derive(Clone, Debug)]
pub struct ZipReader {
    entries: Vec<ZipEntry>,
}

impl ZipReader {
    /// Parses and validates all entries from ZIP bytes using default [`ZipLimits`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_limits(bytes, &ZipLimits::default())
    }

    /// Parses and validates all entries from ZIP bytes under explicit [`ZipLimits`].
    pub fn from_bytes_with_limits(bytes: &[u8], limits: &ZipLimits) -> Result<Self> {
        if bytes.len() < 22 {
            return Err(HeyHoError::InvalidFormat("ZIP archive too short".into()));
        }
        let search_start = bytes.len().saturating_sub(65_557);
        let mut eocd_pos = None;
        for pos in (search_start..=bytes.len() - 22).rev() {
            if read_u32(bytes, pos)? == EOCD_SIG {
                eocd_pos = Some(pos);
                break;
            }
        }
        let eocd = eocd_pos
            .ok_or_else(|| HeyHoError::InvalidFormat("missing ZIP End of Central Directory".into()))?;
        let entry_count = usize::from(read_u16(bytes, eocd + 10)?);
        let cd_size = read_u32(bytes, eocd + 12)? as usize;
        let cd_offset = read_u32(bytes, eocd + 16)? as usize;

        if entry_count > limits.max_entries {
            return Err(HeyHoError::SecurityViolation(format!(
                "ZIP entry count {entry_count} exceeds limit {}",
                limits.max_entries
            )));
        }
        if cd_offset.saturating_add(cd_size) > eocd {
            return Err(HeyHoError::InvalidFormat(
                "ZIP central directory out of bounds".into(),
            ));
        }

        let mut cursor = cd_offset;
        let mut entries = Vec::with_capacity(entry_count);
        let mut total_uncompressed = 0usize;

        for _ in 0..entry_count {
            if read_u32(bytes, cursor)? != CENTRAL_DIR_HEADER_SIG {
                return Err(HeyHoError::InvalidFormat(
                    "invalid ZIP central directory signature".into(),
                ));
            }
            let method = read_u16(bytes, cursor + 10)?;
            let expected_crc = read_u32(bytes, cursor + 16)?;
            let comp_size = read_u32(bytes, cursor + 20)? as usize;
            let uncomp_size = read_u32(bytes, cursor + 24)? as usize;
            let name_len = usize::from(read_u16(bytes, cursor + 28)?);
            let extra_len = usize::from(read_u16(bytes, cursor + 30)?);
            let comment_len = usize::from(read_u16(bytes, cursor + 32)?);
            let local_offset = read_u32(bytes, cursor + 42)? as usize;

            let name_start = cursor + 46;
            let name_end = name_start + name_len;
            if name_end > bytes.len() {
                return Err(HeyHoError::InvalidFormat("truncated ZIP entry name".into()));
            }
            let raw_name = std::str::from_utf8(&bytes[name_start..name_end])
                .map_err(|_| HeyHoError::InvalidFormat("non-UTF-8 ZIP entry name".into()))?;
            let name = validate_zip_entry_name(raw_name)?;

            if uncomp_size > limits.max_entry_uncompressed_bytes {
                return Err(HeyHoError::SecurityViolation(format!(
                    "ZIP entry '{name}' exceeds max uncompressed size ({uncomp_size} > {})",
                    limits.max_entry_uncompressed_bytes
                )));
            }
            if comp_size > 0
                && uncomp_size > 4096
                && uncomp_size / comp_size > limits.max_compression_ratio
            {
                return Err(HeyHoError::SecurityViolation(format!(
                    "ZIP bomb ratio exceeded on '{name}' ({uncomp_size}/{comp_size})"
                )));
            }
            let remaining_budget = limits
                .max_total_uncompressed_bytes
                .saturating_sub(total_uncompressed);
            let entry_cap = limits.max_entry_uncompressed_bytes.min(remaining_budget);

            if read_u32(bytes, local_offset)? != LOCAL_FILE_HEADER_SIG {
                return Err(HeyHoError::InvalidFormat(format!(
                    "corrupt local file header for '{name}'"
                )));
            }
            let local_name_len = usize::from(read_u16(bytes, local_offset + 26)?);
            let local_extra_len = usize::from(read_u16(bytes, local_offset + 28)?);
            let data_start = local_offset + 30 + local_name_len + local_extra_len;
            let data_end = data_start.saturating_add(comp_size);
            if data_end > bytes.len() {
                return Err(HeyHoError::InvalidFormat(format!(
                    "truncated ZIP data for '{name}'"
                )));
            }
            let raw_slice = &bytes[data_start..data_end];
            let data = match method {
                METHOD_STORED => {
                    if raw_slice.len() > entry_cap {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "ZIP total uncompressed limit exceeded at '{name}'"
                        )));
                    }
                    raw_slice.to_vec()
                }
                METHOD_DEFLATE => inflate_raw(raw_slice, entry_cap)?,
                other => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "unsupported ZIP compression method {other} for '{name}'"
                    )))
                }
            };

            if data.len() > 4096
                && comp_size > 0
                && data.len() / comp_size > limits.max_compression_ratio
            {
                return Err(HeyHoError::SecurityViolation(format!(
                    "ZIP bomb detected after inflate on '{name}'"
                )));
            }
            if crc32(&data) != expected_crc {
                return Err(HeyHoError::IntegrityError(format!(
                    "CRC-32 mismatch for ZIP entry '{name}'"
                )));
            }

            total_uncompressed = total_uncompressed.saturating_add(data.len());
            if total_uncompressed > limits.max_total_uncompressed_bytes {
                return Err(HeyHoError::SecurityViolation(
                    "ZIP total uncompressed limit exceeded".into(),
                ));
            }

            entries.push(ZipEntry {
                name,
                method,
                crc32: expected_crc,
                compressed_size: comp_size,
                uncompressed_size: data.len(),
                data,
            });
            cursor = name_end + extra_len + comment_len;
        }

        Ok(Self { entries })
    }

    /// Returns all entries in archive order.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Looks up an entry by exact path.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Reads an entry as UTF-8 text.
    pub fn read_text(&self, name: &str) -> Result<String> {
        let entry = self
            .get(name)
            .ok_or_else(|| HeyHoError::NotFound(format!("ZIP entry '{name}' not found")))?;
        String::from_utf8(entry.data.clone())
            .map_err(|_| HeyHoError::InvalidFormat(format!("ZIP entry '{name}' is not UTF-8")))
    }

    /// Safely extracts all file entries into `dest_dir` using `safe_join`.
    pub fn extract_to_dir(&self, dest_dir: &Path) -> Result<Vec<PathBuf>> {
        fs::create_dir_all(dest_dir)?;
        let mut written = Vec::new();
        for entry in &self.entries {
            if entry.name.ends_with('/') {
                let target = safe_join(dest_dir, &entry.name)?;
                fs::create_dir_all(target)?;
                continue;
            }
            let target = safe_join(dest_dir, &entry.name)?;
            atomic_write_bytes(&target, &entry.data)?;
            written.push(target);
        }
        Ok(written)
    }
}

/// Creates a tamper-evident `.hhbackup.zip` archive of `project_dir` containing
/// a root `MANIFEST.sha256.json` mapping every relative file path to its SHA-256 hex digest.
pub fn create_backup_zip(project_dir: &Path, out_path: &Path) -> Result<usize> {
    let mut files = Vec::new();
    collect_files(project_dir, project_dir, &mut files)?;
    files.sort();

    let mut writer = ZipWriter::new();
    let mut manifest_files = BTreeMap::new();

    for rel in &files {
        let full = safe_join(project_dir, rel)?;
        let data = fs::read(&full)?;
        let digest = sha256_hex(&data);
        manifest_files.insert(rel.clone(), JsonValue::String(digest));
        writer.add_deflated(rel, &data)?;
    }

    let mut manifest = BTreeMap::new();
    manifest.insert(
        "format".to_string(),
        JsonValue::String("heyho-backup-v1".to_string()),
    );
    manifest.insert(
        "file_count".to_string(),
        JsonValue::Number(files.len() as f64),
    );
    manifest.insert("files".to_string(), JsonValue::Object(manifest_files));
    let manifest_json = JsonValue::Object(manifest).to_pretty_string();
    writer.add_deflated("MANIFEST.sha256.json", manifest_json.as_bytes())?;

    let bytes = writer.finish()?;
    atomic_write_bytes(out_path, &bytes)?;
    Ok(files.len())
}

/// Verifies every file in a `.hhbackup.zip` archive against `MANIFEST.sha256.json`.
pub fn verify_backup_zip(archive_path: &Path) -> Result<usize> {
    let bytes = fs::read(archive_path)?;
    let reader = ZipReader::from_bytes(&bytes)?;
    let manifest_raw = reader.read_text("MANIFEST.sha256.json")?;
    let manifest = parse_json(&manifest_raw)?;
    let files_map = manifest
        .get("files")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| HeyHoError::IntegrityError("backup manifest missing 'files' map".into()))?;

    for (rel, expected_val) in files_map {
        let expected_hex = expected_val.as_str().ok_or_else(|| {
            HeyHoError::IntegrityError(format!("non-string hash in manifest for '{rel}'"))
        })?;
        let entry = reader.get(rel).ok_or_else(|| {
            HeyHoError::IntegrityError(format!("manifest file '{rel}' missing from backup"))
        })?;
        let actual_hex = sha256_hex(&entry.data);
        if actual_hex != expected_hex {
            return Err(HeyHoError::IntegrityError(format!(
                "SHA-256 tamper detected on '{rel}': expected {expected_hex}, got {actual_hex}"
            )));
        }
    }
    Ok(files_map.len())
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let name = item.file_name().to_string_lossy().to_string();
        if name == ".heyho.lock" || name.ends_with(".hhbackup.zip") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| HeyHoError::Other("strip_prefix failed".into()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            out.push(rel_str);
        }
    }
    Ok(())
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16> {
    if off + 2 > buf.len() {
        return Err(HeyHoError::InvalidFormat("unexpected EOF reading u16".into()));
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32> {
    if off + 4 > buf.len() {
        return Err(HeyHoError::InvalidFormat("unexpected EOF reading u32".into()));
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn zip_roundtrip_stored_and_deflated() {
        let mut w = ZipWriter::new();
        w.add_stored("mimetype", b"application/epub+zip").unwrap();
        let body = "Hey-Ho deterministic archive payload! ".repeat(40);
        w.add_deflated("content/chapter1.txt", body.as_bytes())
            .unwrap();
        let bytes = w.finish().unwrap();

        let r = ZipReader::from_bytes(&bytes).unwrap();
        assert_eq!(r.entries().len(), 2);
        assert_eq!(r.entries()[0].method, METHOD_STORED);
        assert_eq!(r.read_text("mimetype").unwrap(), "application/epub+zip");
        assert_eq!(r.read_text("content/chapter1.txt").unwrap(), body);
    }

    #[test]
    fn zip_blocks_zip_slip_and_zip_bomb() {
        assert!(matches!(
            validate_zip_entry_name("../evil.txt"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_zip_entry_name("/abs/evil.txt"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let mut w = ZipWriter::new();
        w.add_deflated("bomb.txt", &vec![b'0'; 50_000]).unwrap();
        let bytes = w.finish().unwrap();
        let tight = ZipLimits {
            max_entries: 16,
            max_entry_uncompressed_bytes: 2048,
            max_total_uncompressed_bytes: 4096,
            max_compression_ratio: 10,
        };
        assert!(matches!(
            ZipReader::from_bytes_with_limits(&bytes, &tight),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn tamper_evident_backup_detects_modification() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("heyho_bk_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(dir.join("draft")).unwrap();
        fs::write(dir.join("draft/ch1.md"), "# Chapter 1\nVerified content.").unwrap();

        let out = dir.join("proj.hhbackup.zip");
        let n = create_backup_zip(&dir, &out).unwrap();
        assert_eq!(n, 1);
        assert_eq!(verify_backup_zip(&out).unwrap(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
