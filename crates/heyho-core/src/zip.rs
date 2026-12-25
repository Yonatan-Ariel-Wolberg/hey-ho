//! **`SafeLedger` / `PolyMorph` Hardened ZIP Archive Engine** — Writer, Reader & Tamper-Evident Backups.
//!
//! - **Crate / Layer:** `heyho-core` (Archive & Backup Storage Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; enforces Zip-Slip path rejection,
//!   per-entry & aggregate Zip-Bomb caps (`ZipLimits`), duplicate-entry rejection (closing parser
//!   differentials), CRC-32 verification, ZIP64 support, and 1:1 `MANIFEST.sha256.json` backup parity.
//! - **Key Public APIs:** `ZipLimits`, `ZipWriter`, `ZipEntry`, `ZipReader`,
//!   `validate_zip_entry_name`, `create_backup_zip`, `verify_backup_zip`.
//!
//! Powers all container-based publishing formats (`.docx`, `.odt`, `.pptx`, `.xlsx`, `.epub`,
//! `.apkg`) and tamper-evident `.hhbackup.zip` workspace backups.

use crate::crc32::crc32;
use crate::deflate::{deflate_raw, inflate_raw};
use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write_bytes, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// CP437 high-byte (0x80..=0xFF) Unicode lookup table for legacy non-UTF-8 ZIP filenames.
const CP437_HIGH: [char; 128] = [
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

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

/// Validates and normalizes a ZIP archive entry path, blocking Zip-Slip attacks,
/// empty path segments (`//`), current-directory segments (`.`, `./`, `/./`, `/.`),
/// absolute paths, drive prefixes, and illegal separators.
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
    // Allow at most a single trailing `/` for standard ZIP directory entries (e.g. `word/`),
    // while strictly rejecting empty segments (`word//document.xml`, `word//`), `.` segments
    // (`./word/document.xml`, `word/./document.xml`, `word/.`, `.`, `./`), `..`, and `:`.
    let check_path = name.strip_suffix('/').unwrap_or(name);
    if check_path.is_empty() {
        return Err(HeyHoError::SecurityViolation(format!(
            "empty or root ZIP entry path rejected: {name}"
        )));
    }
    for seg in check_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(HeyHoError::SecurityViolation(format!(
                "invalid or Zip-Slip traversal segment rejected: {name}"
            )));
        }
    }
    Ok(name.to_string())
}

/// Canonical case-folded, trailing-slash-stripped key used to reject case/normalization
/// duplicate entries inside ZIP archives (preventing parser & case-insensitive FS differentials).
fn zip_entry_dedup_key(name: &str) -> String {
    name.trim_end_matches('/').to_lowercase()
}

fn contains_ascii_ci(haystack: &[u8], needle_upper: &[u8]) -> bool {
    if needle_upper.is_empty() || needle_upper.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle_upper.len()).any(|w| {
        w.iter()
            .zip(needle_upper)
            .all(|(a, b)| a.to_ascii_uppercase() == *b)
    })
}

fn has_dtd_or_entity_ascii_ci(bytes: &[u8]) -> bool {
    contains_ascii_ci(bytes, b"<!DOCTYPE") || contains_ascii_ci(bytes, b"<!ENTITY")
}

fn check_utf16_dtd_or_entity(bytes: &[u8], little_endian: bool) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    for offset in 0..2 {
        let slice = &bytes[offset..];
        let units = slice.chunks_exact(2).map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        });
        let decoded: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
        if has_dtd_or_entity_ascii_ci(decoded.as_bytes()) {
            return true;
        }
    }
    false
}

fn check_utf32_dtd_or_entity(bytes: &[u8], little_endian: bool) -> bool {
    if bytes.len() < 32 {
        return false;
    }
    for offset in 0..4 {
        let slice = &bytes[offset..];
        let decoded: String = slice
            .chunks_exact(4)
            .map(|c| {
                let cp = if little_endian {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                };
                char::from_u32(cp).unwrap_or('\u{FFFD}')
            })
            .collect();
        if has_dtd_or_entity_ascii_ci(decoded.as_bytes()) {
            return true;
        }
    }
    false
}

/// Fail-closed XXE/DTD gate for XML-family archive members and manifests (`.xml`, `.rels`,
/// `.xhtml`, `.opf`, `.ncx`, `.scrivx`).
///
/// Rejects `<!DOCTYPE` and `<!ENTITY` (case-insensitive) across raw bytes, NUL-stripped ASCII,
/// UTF-16LE, UTF-16BE, UTF-32LE, and UTF-32BE decodes with [`HeyHoError::SecurityViolation`].
pub fn reject_xml_dtd_and_entities(bytes: &[u8], context: &str) -> Result<()> {
    if has_dtd_or_entity_ascii_ci(bytes) {
        return Err(HeyHoError::SecurityViolation(format!(
            "XXE/DTD construct (<!DOCTYPE / <!ENTITY) rejected in '{context}'"
        )));
    }
    let maybe_wide =
        bytes.contains(&0) || bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    if maybe_wide {
        let stripped: Vec<u8> = bytes.iter().copied().filter(|&b| b != 0).collect();
        if has_dtd_or_entity_ascii_ci(&stripped)
            || check_utf16_dtd_or_entity(bytes, true)
            || check_utf16_dtd_or_entity(bytes, false)
            || check_utf32_dtd_or_entity(bytes, true)
            || check_utf32_dtd_or_entity(bytes, false)
        {
            return Err(HeyHoError::SecurityViolation(format!(
                "XXE/DTD construct (<!DOCTYPE / <!ENTITY) rejected in '{context}'"
            )));
        }
    }
    Ok(())
}

struct PendingEntry {
    name: String,
    method: u16,
    crc: u32,
    compressed: Vec<u8>,
    uncompressed_len: u32,
    local_header_offset: u32,
}

/// Pure-Rust ZIP archive writer supporting STORED and DEFLATE entries (rejects duplicate entry names).
#[derive(Default)]
pub struct ZipWriter {
    entries: Vec<PendingEntry>,
    seen_names: HashSet<String>,
}

impl ZipWriter {
    /// Creates an empty ZIP writer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            seen_names: HashSet::new(),
        }
    }

    /// Adds an entry stored uncompressed (`ZIP_STORED`). Required for ODF/EPUB `mimetype`.
    pub fn add_stored(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let clean = validate_zip_entry_name(name)?;
        if !self.seen_names.insert(zip_entry_dedup_key(&clean)) {
            return Err(HeyHoError::SecurityViolation(format!(
                "duplicate or case-colliding ZIP entry '{clean}' rejected"
            )));
        }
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
        if !self.seen_names.insert(zip_entry_dedup_key(&clean)) {
            return Err(HeyHoError::SecurityViolation(format!(
                "duplicate or case-colliding ZIP entry '{clean}' rejected"
            )));
        }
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
            let comp_len = u32::try_from(entry.compressed.len()).map_err(|_| {
                HeyHoError::InvalidFormat("ZIP compressed entry exceeds 4 GiB".into())
            })?;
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

        let cd_offset = u32::try_from(out.len()).map_err(|_| {
            HeyHoError::InvalidFormat("ZIP central directory offset overflow".into())
        })?;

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

        let cd_end = u32::try_from(out.len())
            .map_err(|_| HeyHoError::InvalidFormat("ZIP archive exceeds 4 GiB".into()))?;
        let cd_size = cd_end.checked_sub(cd_offset).ok_or_else(|| {
            HeyHoError::InvalidFormat("ZIP central directory size underflow".into())
        })?;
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

/// Hardened pure-Rust ZIP reader enforcing Zip-Slip, Zip-Bomb, duplicate-entry rejection,
/// ZIP64 support, EOCD comment-length validation, and CRC-32 invariants.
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
        // Scan backward within the max 64 KiB ZIP comment window and verify the declared
        // `comment_len` lands cleanly on `bytes.len()`, defeating spoofed EOCD signatures inside entry payloads.
        let search_start = bytes.len().saturating_sub(65_557);
        let mut eocd_pos = None;
        for pos in (search_start..=bytes.len() - 22).rev() {
            if read_u32(bytes, pos)? == EOCD_SIG {
                let comment_len = usize::from(read_u16(bytes, pos + 20)?);
                if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(bytes.len())
                {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let eocd = eocd_pos.ok_or_else(|| {
            HeyHoError::InvalidFormat("missing valid ZIP End of Central Directory".into())
        })?;
        let mut entry_count = usize::from(read_u16(bytes, eocd + 10)?);
        let mut cd_size = read_u32(bytes, eocd + 12)? as usize;
        let mut cd_offset = read_u32(bytes, eocd + 16)? as usize;

        // Parse ZIP64 EOCD Locator + ZIP64 EOCD when sentinel values appear.
        if (entry_count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff)
            && eocd >= 20
            && read_u32(bytes, eocd - 20)? == ZIP64_LOCATOR_SIG
        {
            let z64_offset_u64 = read_u64(bytes, eocd - 12)?;
            let z64_offset = usize::try_from(z64_offset_u64)
                .map_err(|_| HeyHoError::InvalidFormat("ZIP64 EOCD offset overflow".into()))?;
            if read_u32(bytes, z64_offset)? != ZIP64_EOCD_SIG {
                return Err(HeyHoError::InvalidFormat(
                    "invalid ZIP64 EOCD signature".into(),
                ));
            }
            let z64_entries = read_u64(bytes, z64_offset + 32)?;
            let z64_cd_size = read_u64(bytes, z64_offset + 40)?;
            let z64_cd_offset = read_u64(bytes, z64_offset + 48)?;
            entry_count = usize::try_from(z64_entries)
                .map_err(|_| HeyHoError::SecurityViolation("ZIP64 entry count overflow".into()))?;
            cd_size = usize::try_from(z64_cd_size).map_err(|_| {
                HeyHoError::InvalidFormat("ZIP64 central directory size overflow".into())
            })?;
            cd_offset = usize::try_from(z64_cd_offset).map_err(|_| {
                HeyHoError::InvalidFormat("ZIP64 central directory offset overflow".into())
            })?;
        }

        if entry_count > limits.max_entries {
            return Err(HeyHoError::SecurityViolation(format!(
                "ZIP entry count {entry_count} exceeds limit {}",
                limits.max_entries
            )));
        }
        let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
            HeyHoError::InvalidFormat("ZIP central directory range overflow".into())
        })?;
        if cd_end > eocd {
            return Err(HeyHoError::InvalidFormat(
                "ZIP central directory out of bounds".into(),
            ));
        }

        let mut cursor = cd_offset;
        let mut entries = Vec::with_capacity(entry_count);
        let mut seen_names: HashSet<String> = HashSet::with_capacity(entry_count);
        let mut total_uncompressed = 0usize;
        let mut total_compressed = 0usize;

        for _ in 0..entry_count {
            if read_u32(bytes, cursor)? != CENTRAL_DIR_HEADER_SIG {
                return Err(HeyHoError::InvalidFormat(
                    "invalid ZIP central directory signature".into(),
                ));
            }
            let flags = read_u16(bytes, cursor + 8)?;
            let method = read_u16(bytes, cursor + 10)?;
            let expected_crc = read_u32(bytes, cursor + 16)?;
            let comp_size_32 = read_u32(bytes, cursor + 20)?;
            let uncomp_size_32 = read_u32(bytes, cursor + 24)?;
            let name_len = usize::from(read_u16(bytes, cursor + 28)?);
            let extra_len = usize::from(read_u16(bytes, cursor + 30)?);
            let comment_len = usize::from(read_u16(bytes, cursor + 32)?);
            let local_offset_32 = read_u32(bytes, cursor + 42)?;

            let name_start = cursor
                .checked_add(46)
                .ok_or_else(|| HeyHoError::InvalidFormat("ZIP header offset overflow".into()))?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| HeyHoError::InvalidFormat("ZIP filename length overflow".into()))?;
            let extra_end = name_end
                .checked_add(extra_len)
                .ok_or_else(|| HeyHoError::InvalidFormat("ZIP extra field overflow".into()))?;
            let next_cursor = extra_end
                .checked_add(comment_len)
                .ok_or_else(|| HeyHoError::InvalidFormat("ZIP comment length overflow".into()))?;
            if next_cursor > bytes.len() {
                return Err(HeyHoError::InvalidFormat(
                    "truncated ZIP central directory entry".into(),
                ));
            }

            let raw_name = decode_zip_filename(&bytes[name_start..name_end], flags)?;
            let name = validate_zip_entry_name(&raw_name)?;

            if (flags & 0x0001) != 0 {
                return Err(HeyHoError::InvalidFormat(format!(
                    "encrypted ZIP entry '{name}' is not supported"
                )));
            }

            // Strictly reject duplicate or case/normalization-colliding entry names
            // (prevents get() vs extract_to_dir() parser differentials and case-insensitive FS clashes!)
            if !seen_names.insert(zip_entry_dedup_key(&name)) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "duplicate or case-colliding ZIP entry '{name}' rejected"
                )));
            }

            let (mut uncomp_size, mut comp_size, mut local_offset) = (
                uncomp_size_32 as usize,
                comp_size_32 as usize,
                local_offset_32 as usize,
            );
            if uncomp_size_32 == 0xffff_ffff
                || comp_size_32 == 0xffff_ffff
                || local_offset_32 == 0xffff_ffff
            {
                parse_zip64_extra(
                    &bytes[name_end..extra_end],
                    uncomp_size_32 == 0xffff_ffff,
                    comp_size_32 == 0xffff_ffff,
                    local_offset_32 == 0xffff_ffff,
                    &mut uncomp_size,
                    &mut comp_size,
                    &mut local_offset,
                )?;
            }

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
            // Enforce both the per-entry cap and the remaining archive-wide budget BEFORE
            // inflating so a Zip-Bomb aborts in bounded memory rather than exhausting RAM first.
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
            let data_start = local_offset
                .checked_add(30)
                .and_then(|v| v.checked_add(local_name_len))
                .and_then(|v| v.checked_add(local_extra_len))
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("ZIP data offset overflow for '{name}'"))
                })?;
            let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("ZIP data range overflow for '{name}'"))
            })?;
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
            total_compressed = total_compressed.saturating_add(comp_size);
            if total_uncompressed > limits.max_total_uncompressed_bytes {
                return Err(HeyHoError::SecurityViolation(
                    "ZIP total uncompressed limit exceeded".into(),
                ));
            }
            // Aggregate archive-level ratio guard (prevents many small high-ratio entries slipping past per-entry floor)
            if total_uncompressed > 16_384
                && total_compressed > 0
                && total_uncompressed / total_compressed > limits.max_compression_ratio
            {
                return Err(HeyHoError::SecurityViolation(format!(
                    "aggregate ZIP bomb compression ratio exceeded ({total_uncompressed}/{total_compressed})"
                )));
            }

            entries.push(ZipEntry {
                name,
                method,
                crc32: expected_crc,
                compressed_size: comp_size,
                uncompressed_size: data.len(),
                data,
            });
            cursor = next_cursor;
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
/// Automatically skips `out_path` itself even if placed inside `project_dir`.
pub fn create_backup_zip(project_dir: &Path, out_path: &Path) -> Result<usize> {
    let skip_out = resolve_comparable_path(out_path);
    let mut files = Vec::new();
    collect_files(project_dir, project_dir, Some(&skip_out), &mut files)?;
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
/// Enforces exact 1:1 set equality between ZIP entries and manifest keys — rejecting missing files,
/// SHA-256 mismatches, duplicate entries, and unlisted extra injected files!
pub fn verify_backup_zip(archive_path: &Path) -> Result<usize> {
    let bytes = fs::read(archive_path)?;
    let reader = ZipReader::from_bytes(&bytes)?;
    let manifest_raw = reader.read_text("MANIFEST.sha256.json")?;
    let manifest = parse_json(&manifest_raw)?;
    let files_map = manifest
        .get("files")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| HeyHoError::IntegrityError("backup manifest missing 'files' map".into()))?;

    if let Some(declared_count) = manifest.get("file_count").and_then(JsonValue::as_u64) {
        if declared_count as usize != files_map.len() {
            return Err(HeyHoError::IntegrityError(format!(
                "backup manifest file_count ({declared_count}) does not match files map length ({})",
                files_map.len()
            )));
        }
    }

    // Reject ANY unlisted extra file present in the archive (closes extra-file injection bypass!)
    for entry in reader.entries() {
        if entry.name == "MANIFEST.sha256.json" || entry.name.ends_with('/') {
            continue;
        }
        if !files_map.contains_key(&entry.name) {
            return Err(HeyHoError::IntegrityError(format!(
                "unlisted extra file '{}' present in backup archive (not in MANIFEST.sha256.json)",
                entry.name
            )));
        }
    }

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

fn decode_zip_filename(raw: &[u8], flags: u16) -> Result<String> {
    if (flags & 0x0800) != 0 {
        return std::str::from_utf8(raw)
            .map(ToString::to_string)
            .map_err(|_| {
                HeyHoError::InvalidFormat("non-UTF-8 ZIP entry name with UTF-8 flag".into())
            });
    }
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return Ok(utf8.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if b < 0x80 {
            out.push(b as char);
        } else {
            out.push(CP437_HIGH[usize::from(b - 0x80)]);
        }
    }
    Ok(out)
}

fn parse_zip64_extra(
    extra: &[u8],
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
    uncomp_size: &mut usize,
    comp_size: &mut usize,
    local_offset: &mut usize,
) -> Result<()> {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = read_u16(extra, pos)?;
        let data_size = usize::from(read_u16(extra, pos + 2)?);
        let start = pos + 4;
        let end = start
            .checked_add(data_size)
            .ok_or_else(|| HeyHoError::InvalidFormat("ZIP64 extra field length overflow".into()))?;
        if end > extra.len() {
            return Err(HeyHoError::InvalidFormat(
                "truncated ZIP extra field".into(),
            ));
        }
        if header_id == 0x0001 {
            let mut off = start;
            if need_uncomp {
                *uncomp_size = usize::try_from(read_u64(extra, off)?).map_err(|_| {
                    HeyHoError::SecurityViolation("ZIP64 uncompressed size overflow".into())
                })?;
                off += 8;
            }
            if need_comp {
                *comp_size = usize::try_from(read_u64(extra, off)?).map_err(|_| {
                    HeyHoError::InvalidFormat("ZIP64 compressed size overflow".into())
                })?;
                off += 8;
            }
            if need_offset {
                *local_offset = usize::try_from(read_u64(extra, off)?)
                    .map_err(|_| HeyHoError::InvalidFormat("ZIP64 local offset overflow".into()))?;
            }
            return Ok(());
        }
        pos = end;
    }
    Err(HeyHoError::InvalidFormat(
        "ZIP64 sentinel set without ZIP64 extra field".into(),
    ))
}

fn resolve_comparable_path(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}

fn collect_files(
    root: &Path,
    dir: &Path,
    skip_path: Option<&Path>,
    out: &mut Vec<String>,
) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let name = item.file_name().to_string_lossy().to_string();
        if name == ".heyho.lock" || name.ends_with(".hhbackup.zip") {
            continue;
        }
        if let Some(skip) = skip_path {
            if resolve_comparable_path(&path) == skip {
                continue;
            }
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files(root, &path, skip_path, out)?;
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
    let end = off
        .checked_add(2)
        .ok_or_else(|| HeyHoError::InvalidFormat("offset overflow reading u16".into()))?;
    if end > buf.len() {
        return Err(HeyHoError::InvalidFormat(
            "unexpected EOF reading u16".into(),
        ));
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| HeyHoError::InvalidFormat("offset overflow reading u32".into()))?;
    if end > buf.len() {
        return Err(HeyHoError::InvalidFormat(
            "unexpected EOF reading u32".into(),
        ));
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| HeyHoError::InvalidFormat("offset overflow reading u64".into()))?;
    if end > buf.len() {
        return Err(HeyHoError::InvalidFormat(
            "unexpected EOF reading u64".into(),
        ));
    }
    Ok(u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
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
    fn zip_rejects_duplicate_entries_in_writer_and_reader() {
        let mut w = ZipWriter::new();
        w.add_stored("doc.txt", b"first").unwrap();
        assert!(matches!(
            w.add_stored("doc.txt", b"second"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Craft raw ZIP with duplicate central-directory entry names and verify ZipReader rejects it
        let mut raw = Vec::new();
        let name = b"dup.txt";
        let data = b"hello";
        let crc = crc32(data);
        let off1 = raw.len() as u32;
        for _ in 0..2 {
            push_u32(&mut raw, LOCAL_FILE_HEADER_SIG);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 0x0800);
            push_u16(&mut raw, METHOD_STORED);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0x5421);
            push_u32(&mut raw, crc);
            push_u32(&mut raw, data.len() as u32);
            push_u32(&mut raw, data.len() as u32);
            push_u16(&mut raw, name.len() as u16);
            push_u16(&mut raw, 0);
            raw.extend_from_slice(name);
            raw.extend_from_slice(data);
        }
        let off2 = (30 + name.len() + data.len()) as u32;
        let cd_offset = raw.len() as u32;
        for off in [off1, off2] {
            push_u32(&mut raw, CENTRAL_DIR_HEADER_SIG);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 0x0800);
            push_u16(&mut raw, METHOD_STORED);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0x5421);
            push_u32(&mut raw, crc);
            push_u32(&mut raw, data.len() as u32);
            push_u32(&mut raw, data.len() as u32);
            push_u16(&mut raw, name.len() as u16);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u32(&mut raw, 0);
            push_u32(&mut raw, off);
            raw.extend_from_slice(name);
        }
        let cd_size = (raw.len() as u32) - cd_offset;
        push_u32(&mut raw, EOCD_SIG);
        push_u16(&mut raw, 0);
        push_u16(&mut raw, 0);
        push_u16(&mut raw, 2);
        push_u16(&mut raw, 2);
        push_u32(&mut raw, cd_size);
        push_u32(&mut raw, cd_offset);
        push_u16(&mut raw, 0);

        assert!(matches!(
            ZipReader::from_bytes(&raw),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn tamper_evident_backup_detects_modification_and_unlisted_extra_files() {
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

        // Regression test: injecting an unlisted extra file into the backup ZIP MUST fail verification!
        let mut tampered_w = ZipWriter::new();
        let orig_reader = ZipReader::from_bytes(&fs::read(&out).unwrap()).unwrap();
        for e in orig_reader.entries() {
            tampered_w.add_deflated(&e.name, &e.data).unwrap();
        }
        tampered_w
            .add_deflated("injected_trojan.md", b"unlisted extra payload")
            .unwrap();
        let tampered_path = dir.join("tampered.hhbackup.zip");
        atomic_write_bytes(&tampered_path, &tampered_w.finish().unwrap()).unwrap();
        assert!(matches!(
            verify_backup_zip(&tampered_path),
            Err(HeyHoError::IntegrityError(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt2_zip_rejects_empty_dot_segments_case_duplicates_and_wide_xxe() {
        for bad in [
            "./word/document.xml",
            "word/./document.xml",
            "word/.",
            "word/./",
            ".",
            "./",
            "word//document.xml",
            "word//",
            "a///b.xml",
        ] {
            assert!(
                matches!(
                    validate_zip_entry_name(bad),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected validate_zip_entry_name to reject '{bad}'"
            );
        }
        // Valid standard directory and dotfile entries must still pass
        assert_eq!(validate_zip_entry_name("word/").unwrap(), "word/");
        assert_eq!(
            validate_zip_entry_name("_rels/.rels").unwrap(),
            "_rels/.rels"
        );

        // Case-colliding duplicates rejected in ZipWriter
        let mut w = ZipWriter::new();
        w.add_stored("word/document.xml", b"<doc/>").unwrap();
        assert!(matches!(
            w.add_stored("WORD/Document.XML", b"<doc/>"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            w.add_deflated("word/document.xml/", b""),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Raw ZIP with case-colliding entries rejected in ZipReader
        let mut raw = Vec::new();
        let names: [&[u8]; 2] = [b"word/document.xml", b"WORD/DOCUMENT.XML"];
        let data = b"<ok/>";
        let crc = crc32(data);
        let mut offsets = [0u32; 2];
        for (idx, nm) in names.iter().enumerate() {
            offsets[idx] = raw.len() as u32;
            push_u32(&mut raw, LOCAL_FILE_HEADER_SIG);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 0x0800);
            push_u16(&mut raw, METHOD_STORED);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0x5421);
            push_u32(&mut raw, crc);
            push_u32(&mut raw, data.len() as u32);
            push_u32(&mut raw, data.len() as u32);
            push_u16(&mut raw, nm.len() as u16);
            push_u16(&mut raw, 0);
            raw.extend_from_slice(nm);
            raw.extend_from_slice(data);
        }
        let cd_offset = raw.len() as u32;
        for (idx, nm) in names.iter().enumerate() {
            push_u32(&mut raw, CENTRAL_DIR_HEADER_SIG);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 20);
            push_u16(&mut raw, 0x0800);
            push_u16(&mut raw, METHOD_STORED);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0x5421);
            push_u32(&mut raw, crc);
            push_u32(&mut raw, data.len() as u32);
            push_u32(&mut raw, data.len() as u32);
            push_u16(&mut raw, nm.len() as u16);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u16(&mut raw, 0);
            push_u32(&mut raw, 0);
            push_u32(&mut raw, offsets[idx]);
            raw.extend_from_slice(nm);
        }
        let cd_size = (raw.len() as u32) - cd_offset;
        push_u32(&mut raw, EOCD_SIG);
        push_u16(&mut raw, 0);
        push_u16(&mut raw, 0);
        push_u16(&mut raw, 2);
        push_u16(&mut raw, 2);
        push_u32(&mut raw, cd_size);
        push_u32(&mut raw, cd_offset);
        push_u16(&mut raw, 0);
        assert!(matches!(
            ZipReader::from_bytes(&raw),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // reject_xml_dtd_and_entities catches UTF-8, UTF-16LE, UTF-16BE, UTF-32LE, UTF-32BE
        let xxe_str =
            r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><r/>"#;
        assert!(matches!(
            reject_xml_dtd_and_entities(xxe_str.as_bytes(), "utf8.xml"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let mut utf16le = vec![0xFF, 0xFE];
        for u in xxe_str.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        assert!(matches!(
            reject_xml_dtd_and_entities(&utf16le, "utf16le.xml"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let mut utf16be = vec![0xFE, 0xFF];
        for u in xxe_str.encode_utf16() {
            utf16be.extend_from_slice(&u.to_be_bytes());
        }
        assert!(matches!(
            reject_xml_dtd_and_entities(&utf16be, "utf16be.xml"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let mut utf32le = vec![0xFF, 0xFE, 0x00, 0x00];
        for ch in xxe_str.chars() {
            utf32le.extend_from_slice(&(ch as u32).to_le_bytes());
        }
        assert!(matches!(
            reject_xml_dtd_and_entities(&utf32le, "utf32le.xml"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let mut utf32be = vec![0x00, 0x00, 0xFE, 0xFF];
        for ch in xxe_str.chars() {
            utf32be.extend_from_slice(&(ch as u32).to_be_bytes());
        }
        assert!(matches!(
            reject_xml_dtd_and_entities(&utf32be, "utf32be.xml"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(reject_xml_dtd_and_entities(b"<root><ok/></root>", "clean.xml").is_ok());
    }
}
