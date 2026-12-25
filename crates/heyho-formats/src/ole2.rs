//! **PolyMorph** — Hardened MS-CFB OLE2 `.doc` / `.dot` container and `[MS-DOC]` text reader.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict MS-CFB v3 (512 B) / v4 (4096 B) header & sector-offset validation; `HashSet<u32>` cycle guards on DIFAT, FAT, and MiniFAT chains; hard `32 MiB` memory ceiling (`MAX_OLE2_MEMORY_BYTES`); fail-closed `SecurityViolation` on encrypted containers (`fEncrypted`, `fObfuscated`, `EncryptedPackage`, `EncryptionInfo`)
//! - **Key Public APIs:** `OLE2_MAGIC`, `MAX_OLE2_MEMORY_BYTES`, `MAXREGSECT`, `DIFSECT`, `FATSECT`, `ENDOFCHAIN`, `FREESECT`, `OBJ_UNKNOWN`, `OBJ_STORAGE`, `OBJ_STREAM`, `OBJ_ROOT`, `CfbHeader`, `DirectoryEntry`, `WordFibInfo`, `Ole2CompoundFile`, `parse_word_fib`, `extract_ole2_word_text`, `decode_cp1252`, `cp1252_byte_to_char`
//!
//! Reads legacy binary `.doc`/`.dot` compound files without external libraries, decoding `[MS-CFB]` DIFAT/FAT/Directory/MiniFAT/MiniStream structures and `[MS-DOC]` `Fib`/`Clx`/`PlcPcd` piece tables across compressed 8-bit CP1252 and 16-bit UTF-16LE runs.

use heyho_core::error::{HeyHoError, Result};
use std::collections::HashSet;

/// Standard 8-byte MS-CFB / OLE2 Compound File Binary magic header.
pub const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Hard memory cap (`32 MiB`) enforced across FAT/DIFAT/Directory/MiniStream and stream extractions.
pub const MAX_OLE2_MEMORY_BYTES: usize = 32 * 1024 * 1024;

/// Special MS-CFB sector IDs (`[MS-CFB]` §2.1).
pub const MAXREGSECT: u32 = 0xFFFF_FFFA;
pub const DIFSECT: u32 = 0xFFFF_FFFC;
pub const FATSECT: u32 = 0xFFFF_FFFD;
pub const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
pub const FREESECT: u32 = 0xFFFF_FFFF;

/// MS-CFB Directory Entry object types (`[MS-CFB]` §2.6.1).
pub const OBJ_UNKNOWN: u8 = 0x00;
pub const OBJ_STORAGE: u8 = 0x01;
pub const OBJ_STREAM: u8 = 0x02;
pub const OBJ_ROOT: u8 = 0x05;

const HEADER_DIFAT_ENTRIES: usize = 109;
const DIR_ENTRY_SIZE: usize = 128;

/// Parsed MS-CFB v3/v4 Compound File header (`[MS-CFB]` §2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CfbHeader {
    pub minor_version: u16,
    pub major_version: u16,
    pub sector_size: usize,
    pub mini_sector_size: usize,
    pub num_dir_sectors: u32,
    pub num_fat_sectors: u32,
    pub first_dir_sector: u32,
    pub mini_stream_cutoff: u32,
    pub first_minifat_sector: u32,
    pub num_minifat_sectors: u32,
    pub first_difat_sector: u32,
    pub num_difat_sectors: u32,
}

/// One 128-byte MS-CFB Directory Entry (`[MS-CFB]` §2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub name: String,
    pub object_type: u8,
    pub start_sector: u32,
    pub stream_size: u64,
}

/// Parsed `[MS-DOC]` File Information Block (`Fib`) metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WordFibInfo {
    pub w_ident: u16,
    pub n_fib: u16,
    pub is_template: bool,
    pub is_encrypted: bool,
    pub is_obfuscated: bool,
    pub use_1table: bool,
    pub ccp_text: u32,
    pub fc_clx: u32,
    pub lcb_clx: u32,
    pub fc_min: u32,
    pub fc_mac: u32,
}

/// Pure-Rust, hardened MS-CFB (OLE2) Compound File reader supporting v3 (512 B) and v4 (4096 B).
#[derive(Clone, Debug)]
pub struct Ole2CompoundFile<'a> {
    data: &'a [u8],
    header: CfbHeader,
    fat: Vec<u32>,
    minifat: Vec<u32>,
    ministream: Vec<u8>,
    entries: Vec<DirectoryEntry>,
}

impl<'a> Ole2CompoundFile<'a> {
    /// Parses and validates an MS-CFB v3 or v4 compound file buffer.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 512 {
            return Err(HeyHoError::InvalidFormat(format!(
                "OLE2/CFB buffer too short for 512-byte header ({} bytes)",
                data.len()
            )));
        }
        if !data.starts_with(&OLE2_MAGIC) {
            return Err(HeyHoError::InvalidFormat(
                "missing OLE2/MS-CFB magic signature (D0 CF 11 E0 A1 B1 1A E1)".into(),
            ));
        }

        let minor_version = read_u16_le(data, 24)?;
        let major_version = read_u16_le(data, 26)?;
        let byte_order = read_u16_le(data, 28)?;
        if byte_order != 0xFFFE {
            return Err(HeyHoError::InvalidFormat(format!(
                "invalid OLE2 byte order marker: 0x{byte_order:04X} (expected 0xFFFE)"
            )));
        }

        let sector_shift = read_u16_le(data, 30)?;
        let mini_sector_shift = read_u16_le(data, 32)?;
        // `[MS-CFB]` §2.2 mandates exactly 512 B sectors (`2^9`) for v3 and 4096 B sectors (`2^12`) for v4.
        let sector_size: usize = match (major_version, sector_shift) {
            (3, 9) => 512,
            (4, 12) => 4096,
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unsupported MS-CFB version/sector_shift combination: v{major_version}, shift={sector_shift}"
                )));
            }
        };
        if data.len() < sector_size {
            return Err(HeyHoError::InvalidFormat(format!(
                "MS-CFB v{major_version} file shorter than header sector ({} < {sector_size})",
                data.len()
            )));
        }
        if mini_sector_shift != 6 {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported MS-CFB mini sector shift: {mini_sector_shift} (expected 6)"
            )));
        }
        let mini_sector_size = 1usize << mini_sector_shift; // 64 bytes

        let num_dir_sectors = read_u32_le(data, 40)?;
        let num_fat_sectors = read_u32_le(data, 44)?;
        let first_dir_sector = read_u32_le(data, 48)?;
        let mini_stream_cutoff = read_u32_le(data, 56)?;
        let first_minifat_sector = read_u32_le(data, 60)?;
        let num_minifat_sectors = read_u32_le(data, 64)?;
        let first_difat_sector = read_u32_le(data, 68)?;
        let num_difat_sectors = read_u32_le(data, 72)?;

        let header = CfbHeader {
            minor_version,
            major_version,
            sector_size,
            mini_sector_size,
            num_dir_sectors,
            num_fat_sectors,
            first_dir_sector,
            mini_stream_cutoff,
            first_minifat_sector,
            num_minifat_sectors,
            first_difat_sector,
            num_difat_sectors,
        };

        // Bound FAT sector count against memory cap and file size
        let max_fat_sectors_by_mem = MAX_OLE2_MEMORY_BYTES / sector_size;
        if (num_fat_sectors as usize) > max_fat_sectors_by_mem {
            return Err(HeyHoError::SecurityViolation(format!(
                "OLE2 FAT table ({num_fat_sectors} sectors) exceeds 32 MiB memory cap"
            )));
        }

        // 1. Collect FAT sector IDs from Header DIFAT (109 entries) + DIFAT chain
        let mut fat_sector_ids: Vec<u32> =
            Vec::with_capacity((num_fat_sectors as usize).min(HEADER_DIFAT_ENTRIES * 4));
        for i in 0..HEADER_DIFAT_ENTRIES {
            let sid = read_u32_le(data, 76 + i * 4)?;
            if sid == FREESECT || sid == ENDOFCHAIN {
                continue;
            }
            if sid > MAXREGSECT {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid sector ID 0x{sid:08X} in header DIFAT"
                )));
            }
            fat_sector_ids.push(sid);
            if num_fat_sectors > 0 && fat_sector_ids.len() >= num_fat_sectors as usize {
                break;
            }
        }

        // Follow external DIFAT sectors if present: each DIFAT sector holds `(sector_size / 4) - 1`
        // FAT sector IDs followed by a trailing next-DIFAT pointer; guard against loops via `visited_difat`.
        if first_difat_sector != ENDOFCHAIN && first_difat_sector != FREESECT {
            let mut visited_difat = HashSet::new();
            let mut cur_difat = first_difat_sector;
            let entries_per_difat = (sector_size / 4) - 1;
            let max_difat_steps = (num_difat_sectors as usize)
                .max(1)
                .min(max_fat_sectors_by_mem);

            while cur_difat != ENDOFCHAIN && cur_difat != FREESECT {
                if cur_difat > MAXREGSECT {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "invalid DIFAT sector ID 0x{cur_difat:08X}"
                    )));
                }
                if !visited_difat.insert(cur_difat) {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "cyclic DIFAT sector chain detected at sector {cur_difat}"
                    )));
                }
                if visited_difat.len() > max_difat_steps
                    || fat_sector_ids.len() > max_fat_sectors_by_mem
                {
                    return Err(HeyHoError::SecurityViolation(
                        "OLE2 DIFAT chain exceeded safety limit".into(),
                    ));
                }
                let sec = sector_slice_raw(data, sector_size, cur_difat)?;
                for idx in 0..entries_per_difat {
                    let sid = read_u32_le(sec, idx * 4)?;
                    if sid == FREESECT || sid == ENDOFCHAIN {
                        continue;
                    }
                    if sid > MAXREGSECT {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "invalid FAT sector ID 0x{sid:08X} in DIFAT sector {cur_difat}"
                        )));
                    }
                    if fat_sector_ids.len() >= max_fat_sectors_by_mem {
                        return Err(HeyHoError::SecurityViolation(
                            "OLE2 FAT exceeds 32 MiB memory cap".into(),
                        ));
                    }
                    fat_sector_ids.push(sid);
                }
                cur_difat = read_u32_le(sec, entries_per_difat * 4)?;
            }
        }

        if fat_sector_ids.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "OLE2 header contains zero FAT sectors".into(),
            ));
        }

        // 2. Build FAT array
        let entries_per_fat_sector = sector_size / 4;
        let total_fat_bytes = fat_sector_ids
            .len()
            .checked_mul(sector_size)
            .ok_or_else(|| HeyHoError::SecurityViolation("OLE2 FAT size overflow".into()))?;
        if total_fat_bytes > MAX_OLE2_MEMORY_BYTES {
            return Err(HeyHoError::SecurityViolation(format!(
                "OLE2 FAT table ({total_fat_bytes} bytes) exceeds 32 MiB memory cap"
            )));
        }

        let mut fat = Vec::with_capacity(fat_sector_ids.len() * entries_per_fat_sector);
        for &fat_sid in &fat_sector_ids {
            let sec = sector_slice_raw(data, sector_size, fat_sid)?;
            for i in 0..entries_per_fat_sector {
                fat.push(read_u32_le(sec, i * 4)?);
            }
        }

        let mut cfb = Self {
            data,
            header,
            fat,
            minifat: Vec::new(),
            ministream: Vec::new(),
            entries: Vec::new(),
        };

        // 3. Parse Directory stream (with strict FAT cycle detection + 32 MiB cap)
        let dir_bytes = cfb.read_fat_chain(first_dir_sector, MAX_OLE2_MEMORY_BYTES)?;
        if dir_bytes.len() < DIR_ENTRY_SIZE {
            return Err(HeyHoError::InvalidFormat(
                "OLE2 directory stream is empty or truncated".into(),
            ));
        }
        let dir_count = dir_bytes.len() / DIR_ENTRY_SIZE;
        let mut entries = Vec::with_capacity(dir_count);
        for idx in 0..dir_count {
            let chunk = &dir_bytes[idx * DIR_ENTRY_SIZE..(idx + 1) * DIR_ENTRY_SIZE];
            let entry = parse_directory_entry(chunk, major_version)?;
            entries.push(entry);
        }
        cfb.entries = entries;

        // 4. Parse MiniFAT (if present)
        if first_minifat_sector != ENDOFCHAIN
            && first_minifat_sector != FREESECT
            && num_minifat_sectors > 0
        {
            let minifat_bytes = cfb.read_fat_chain(first_minifat_sector, MAX_OLE2_MEMORY_BYTES)?;
            let count = minifat_bytes.len() / 4;
            let mut minifat = Vec::with_capacity(count);
            for i in 0..count {
                minifat.push(read_u32_le(&minifat_bytes, i * 4)?);
            }
            cfb.minifat = minifat;
        }

        // 5. Load Root Entry MiniStream (if present)
        if let Some(root) = cfb.entries.first() {
            if root.object_type == OBJ_ROOT
                && root.start_sector != ENDOFCHAIN
                && root.start_sector != FREESECT
                && root.stream_size > 0
            {
                if root.stream_size > MAX_OLE2_MEMORY_BYTES as u64 {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "OLE2 Root MiniStream size ({} bytes) exceeds 32 MiB memory cap",
                        root.stream_size
                    )));
                }
                let mut ms = cfb.read_fat_chain(root.start_sector, MAX_OLE2_MEMORY_BYTES)?;
                let want = root.stream_size as usize;
                if ms.len() > want {
                    ms.truncate(want);
                }
                cfb.ministream = ms;
            }
        }

        Ok(cfb)
    }

    /// Returns the parsed MS-CFB header.
    #[must_use]
    pub fn header(&self) -> &CfbHeader {
        &self.header
    }

    /// Returns all parsed directory entries (including Root Entry at index 0).
    #[must_use]
    pub fn entries(&self) -> &[DirectoryEntry] {
        &self.entries
    }

    /// Case-insensitive check for whether a directory entry with `name` exists.
    #[must_use]
    pub fn has_entry(&self, name: &str) -> bool {
        self.find_entry(name).is_some()
    }

    /// Finds the first non-unknown directory entry matching `name` (case-insensitive).
    #[must_use]
    pub fn find_entry(&self, name: &str) -> Option<&DirectoryEntry> {
        self.entries
            .iter()
            .find(|e| e.object_type != OBJ_UNKNOWN && e.name.eq_ignore_ascii_case(name))
    }

    /// Reads an entire named stream from either the MiniStream (via MiniFAT) or regular FAT,
    /// enforcing strict cycle detection and the 32 MiB safety cap.
    pub fn read_stream(&self, name: &str) -> Result<Vec<u8>> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.object_type == OBJ_STREAM && e.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| HeyHoError::NotFound(format!("OLE2 stream '{name}' not found")))?;

        if entry.stream_size == 0 {
            return Ok(Vec::new());
        }
        if entry.stream_size > MAX_OLE2_MEMORY_BYTES as u64 {
            return Err(HeyHoError::SecurityViolation(format!(
                "OLE2 stream '{}' size ({} bytes) exceeds 32 MiB memory cap",
                entry.name, entry.stream_size
            )));
        }

        let want = entry.stream_size as usize;
        // Per `[MS-CFB]` §2.1, streams strictly smaller than `mini_stream_cutoff` (typically 4096 B)
        // live in 64-byte MiniSectors inside the Root Entry MiniStream; larger streams use regular FAT sectors.
        let mut raw = if entry.stream_size < u64::from(self.header.mini_stream_cutoff) {
            self.read_minifat_chain(entry.start_sector, MAX_OLE2_MEMORY_BYTES)?
        } else {
            self.read_fat_chain(entry.start_sector, MAX_OLE2_MEMORY_BYTES)?
        };

        if raw.len() < want {
            return Err(HeyHoError::InvalidFormat(format!(
                "OLE2 stream '{}' truncated ({} bytes read < {} declared)",
                entry.name,
                raw.len(),
                want
            )));
        }
        raw.truncate(want);
        Ok(raw)
    }

    /// Follows a regular FAT sector chain with strict cycle detection and bounded memory cap.
    pub fn read_fat_chain(&self, start_sector: u32, max_bytes: usize) -> Result<Vec<u8>> {
        let cap = max_bytes.min(MAX_OLE2_MEMORY_BYTES);
        if start_sector == ENDOFCHAIN || start_sector == FREESECT {
            return Ok(Vec::new());
        }
        let max_sectors = cap.div_ceil(self.header.sector_size).max(1);
        let mut visited: HashSet<u32> = HashSet::new();
        let mut out: Vec<u8> = Vec::new();
        let mut cur = start_sector;

        while cur != ENDOFCHAIN {
            if cur == FREESECT || cur > MAXREGSECT {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid sector ID 0x{cur:08X} in FAT chain"
                )));
            }
            // Cycle check runs BEFORE step/memory limit so short self-loops always report as cycles
            if !visited.insert(cur) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "cyclic FAT sector chain detected at sector {cur}"
                )));
            }
            if visited.len() > max_sectors {
                return Err(HeyHoError::SecurityViolation(format!(
                    "OLE2 FAT chain exceeded memory cap ({cap} bytes)"
                )));
            }
            let slice = sector_slice_raw(self.data, self.header.sector_size, cur)?;
            out.extend_from_slice(slice);
            cur = *self.fat.get(cur as usize).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "FAT index {cur} out of bounds (FAT len={})",
                    self.fat.len()
                ))
            })?;
        }
        if out.len() > MAX_OLE2_MEMORY_BYTES {
            return Err(HeyHoError::SecurityViolation(format!(
                "OLE2 FAT stream exceeded {MAX_OLE2_MEMORY_BYTES}-byte cap"
            )));
        }
        Ok(out)
    }

    /// Follows a MiniFAT chain inside the Root MiniStream with strict cycle detection and 32 MiB cap.
    pub fn read_minifat_chain(&self, start_mini_sector: u32, max_bytes: usize) -> Result<Vec<u8>> {
        let cap = max_bytes.min(MAX_OLE2_MEMORY_BYTES);
        if start_mini_sector == ENDOFCHAIN || start_mini_sector == FREESECT {
            return Ok(Vec::new());
        }
        let mini_sz = self.header.mini_sector_size;
        let max_sectors = cap.div_ceil(mini_sz).max(1);
        let mut visited: HashSet<u32> = HashSet::new();
        let mut out: Vec<u8> = Vec::new();
        let mut cur = start_mini_sector;

        while cur != ENDOFCHAIN {
            if cur == FREESECT || cur > MAXREGSECT {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid mini-sector ID 0x{cur:08X} in MiniFAT chain"
                )));
            }
            if !visited.insert(cur) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "cyclic MiniFAT sector chain detected at mini-sector {cur}"
                )));
            }
            if visited.len() > max_sectors {
                return Err(HeyHoError::SecurityViolation(format!(
                    "OLE2 MiniFAT chain exceeded memory cap ({cap} bytes)"
                )));
            }
            let offset = (cur as usize)
                .checked_mul(mini_sz)
                .ok_or_else(|| HeyHoError::InvalidFormat("MiniStream offset overflow".into()))?;
            let end = offset
                .checked_add(mini_sz)
                .ok_or_else(|| HeyHoError::InvalidFormat("MiniStream end overflow".into()))?;
            let slice = if end <= self.ministream.len() {
                &self.ministream[offset..end]
            } else if offset < self.ministream.len() {
                // Final mini-sector may be unpadded if Root Entry stream_size is not a multiple of 64
                &self.ministream[offset..]
            } else {
                return Err(HeyHoError::InvalidFormat(format!(
                    "mini-sector {cur} (offset {offset}) out of bounds of MiniStream ({} bytes)",
                    self.ministream.len()
                )));
            };
            out.extend_from_slice(slice);
            cur = *self.minifat.get(cur as usize).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "MiniFAT index {cur} out of bounds (MiniFAT len={})",
                    self.minifat.len()
                ))
            })?;
        }
        if out.len() > MAX_OLE2_MEMORY_BYTES {
            return Err(HeyHoError::SecurityViolation(format!(
                "OLE2 MiniStream read exceeded {MAX_OLE2_MEMORY_BYTES}-byte cap"
            )));
        }
        Ok(out)
    }
}

fn sector_slice_raw(data: &[u8], sector_size: usize, sector_id: u32) -> Result<&[u8]> {
    // `[MS-CFB]` §2.1 sector addressing: sector 0 immediately follows the header sector, so
    // `byte_offset = (sector_id + 1) * sector_size` computed via checked arithmetic against overflow.
    let idx = (sector_id as u64)
        .checked_add(1)
        .ok_or_else(|| HeyHoError::InvalidFormat("sector ID overflow".into()))?;
    let offset_u64 = idx
        .checked_mul(sector_size as u64)
        .ok_or_else(|| HeyHoError::InvalidFormat("sector offset overflow".into()))?;
    let offset = usize::try_from(offset_u64)
        .map_err(|_| HeyHoError::InvalidFormat("sector offset exceeds usize".into()))?;
    let end = offset
        .checked_add(sector_size)
        .ok_or_else(|| HeyHoError::InvalidFormat("sector end overflow".into()))?;
    data.get(offset..end).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!(
            "OLE2 sector {sector_id} (bytes {offset}..{end}) out of bounds (file len={})",
            data.len()
        ))
    })
}

fn parse_directory_entry(chunk: &[u8], major_version: u16) -> Result<DirectoryEntry> {
    if chunk.len() < DIR_ENTRY_SIZE {
        return Err(HeyHoError::InvalidFormat(
            "directory entry shorter than 128 bytes".into(),
        ));
    }
    let name_byte_len = usize::from(read_u16_le(chunk, 64)?).min(64);
    let u16_count = name_byte_len / 2;
    let mut units = Vec::with_capacity(u16_count);
    for i in 0..u16_count {
        let u = read_u16_le(chunk, i * 2)?;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let name = String::from_utf16_lossy(&units);
    let object_type = chunk[66];
    let start_sector = read_u32_le(chunk, 116)?;
    // Per [MS-CFB] §2.6.1, v3 writers may leave garbage in the upper 32 bits of stream_size.
    let stream_size = if major_version == 3 {
        u64::from(read_u32_le(chunk, 120)?)
    } else {
        read_u64_le(chunk, 120)?
    };
    Ok(DirectoryEntry {
        name,
        object_type,
        start_sector,
        stream_size,
    })
}

/// Parses the `[MS-DOC]` File Information Block (`Fib`) from the start of a `WordDocument` stream.
pub fn parse_word_fib(word_doc: &[u8]) -> Result<WordFibInfo> {
    if word_doc.len() < 32 {
        return Err(HeyHoError::InvalidFormat(format!(
            "WordDocument stream too short for 32-byte FibBase ({} bytes)",
            word_doc.len()
        )));
    }
    let w_ident = read_u16_le(word_doc, 0)?;
    if w_ident != 0xA5EC && w_ident != 0xA5DC {
        return Err(HeyHoError::InvalidFormat(format!(
            "unexpected Word FIB magic wIdent=0x{w_ident:04X} (expected 0xA5EC or 0xA5DC)"
        )));
    }
    let n_fib = read_u16_le(word_doc, 2)?;
    // `[MS-DOC]` FibBase bitflags at offset 10: bit 0 (`fDot`), bit 8 (`fEncrypted`),
    // bit 9 (`fWhichTblStm`: 0 -> `0Table`, 1 -> `1Table`), bit 15 (`fObfuscated`).
    let flags = read_u16_le(word_doc, 10)?;
    let is_template = (flags & 0x0001) != 0;
    let is_encrypted = (flags & 0x0100) != 0;
    let use_1table = (flags & 0x0200) != 0;
    let is_obfuscated = (flags & 0x8000) != 0;

    let fc_min = read_u32_le(word_doc, 24)?;
    let fc_mac = read_u32_le(word_doc, 28)?;

    let mut ccp_text = 0u32;
    let mut fc_clx = 0u32;
    let mut lcb_clx = 0u32;

    // Word 97+ variable-length FIB sections (FibRgW, FibRgLw, FibRgFcLcb)
    if w_ident == 0xA5EC && word_doc.len() >= 34 {
        let csw = usize::from(read_u16_le(word_doc, 32)?);
        let cslw_pos = 34usize.saturating_add(csw.saturating_mul(2));
        if cslw_pos + 2 <= word_doc.len() {
            let cslw = usize::from(read_u16_le(word_doc, cslw_pos)?);
            let lw_start = cslw_pos + 2;
            // ccpText is index 3 (byte offset +12) in FibRgLw97
            if cslw >= 4 && lw_start + 16 <= word_doc.len() {
                ccp_text = read_u32_le(word_doc, lw_start + 12)?;
            }
            let cb_fc_lcb_pos = lw_start.saturating_add(cslw.saturating_mul(4));
            if cb_fc_lcb_pos + 2 <= word_doc.len() {
                let cb_rg_fc_lcb = usize::from(read_u16_le(word_doc, cb_fc_lcb_pos)?);
                let fc_lcb_start = cb_fc_lcb_pos + 2;
                // Pair index 33 in FibRgFcLcb97 is (fcClx, lcbClx) — byte offset 0x01A2 when csw=14, cslw=22
                let clx_pair_offset = fc_lcb_start.saturating_add(33 * 8);
                if cb_rg_fc_lcb > 33 && clx_pair_offset + 8 <= word_doc.len() {
                    fc_clx = read_u32_le(word_doc, clx_pair_offset)?;
                    lcb_clx = read_u32_le(word_doc, clx_pair_offset + 4)?;
                }
            }
        }
    }

    Ok(WordFibInfo {
        w_ident,
        n_fib,
        is_template,
        is_encrypted,
        is_obfuscated,
        use_1table,
        ccp_text,
        fc_clx,
        lcb_clx,
        fc_min,
        fc_mac,
    })
}

/// Extracts clean Unicode text from an MS-CFB OLE2 `.doc` or `.dot` binary file.
///
/// - Parses MS-CFB v3 (512 B) and v4 (4096 B) containers including DIFAT, FAT, Directory,
///   MiniFAT, and MiniStream with strict cycle detection and 32 MiB memory cap.
/// - Fails closed with [`HeyHoError::SecurityViolation`] if the file is encrypted
///   (`EncryptedPackage`, `EncryptionInfo`, FIB `fEncrypted`, or FIB `fObfuscated`).
/// - Parses `[MS-DOC]` `WordDocument` + `0Table`/`1Table` `Clx`/`PlcPcd` piece tables
///   supporting both compressed 8-bit CP1252 and 16-bit UTF-16LE runs, with graceful
///   fallback for simple non-piece-table Word streams.
pub fn extract_ole2_word_text(bytes: &[u8]) -> Result<String> {
    let cfb = Ole2CompoundFile::parse(bytes)?;

    // Fail closed immediately on MS-OFFCRYPTO encrypted containers inside OLE2
    if cfb.has_entry("EncryptedPackage") || cfb.has_entry("EncryptionInfo") {
        return Err(HeyHoError::SecurityViolation(
            "encrypted .doc/.dot file cannot be imported without decryption (EncryptedPackage/EncryptionInfo detected)".into(),
        ));
    }

    let word_doc = cfb.read_stream("WordDocument").map_err(|e| match e {
        HeyHoError::NotFound(_) => HeyHoError::InvalidFormat(
            "OLE2 container does not contain a WordDocument stream".into(),
        ),
        other => other,
    })?;

    let fib = parse_word_fib(&word_doc)?;
    if fib.is_encrypted || fib.is_obfuscated {
        return Err(HeyHoError::SecurityViolation(
            "encrypted .doc/.dot file cannot be imported without decryption (FIB fEncrypted flag set)".into(),
        ));
    }

    // Primary path: parse Clx / PlcPcd piece table from 1Table or 0Table
    if fib.lcb_clx > 0 {
        let table_name = if fib.use_1table { "1Table" } else { "0Table" };
        if let Ok(table_stream) = cfb.read_stream(table_name) {
            let start = fib.fc_clx as usize;
            let len = fib.lcb_clx as usize;
            if let Some(end) = start.checked_add(len) {
                if let Some(clx_slice) = table_stream.get(start..end) {
                    if let Some(raw_text) =
                        parse_clx_piece_table(clx_slice, &word_doc, fib.ccp_text)?
                    {
                        let cleaned = clean_word_control_chars(&raw_text);
                        if !cleaned.trim().is_empty() {
                            return Ok(cleaned);
                        }
                    }
                }
            }
        }
    }

    // Graceful fallback 1: simple non-piece-table Word stream using [fcMin..fcMac] range
    let fc_min = fib.fc_min as usize;
    let fc_mac = fib.fc_mac as usize;
    if fc_min >= 32 && fc_mac > fc_min && fc_mac <= word_doc.len() {
        let slice = &word_doc[fc_min..fc_mac];
        let raw = decode_simple_word_slice(slice);
        let cleaned = clean_word_control_chars(&raw);
        if !cleaned.trim().is_empty() {
            return Ok(cleaned);
        }
    }

    // Graceful fallback 2: extract readable text runs directly from WordDocument payload after FIB
    let payload_start = 512usize.min(word_doc.len());
    let fallback_slice = if payload_start < word_doc.len() {
        &word_doc[payload_start..]
    } else {
        &word_doc[32.min(word_doc.len())..]
    };
    let fallback = extract_readable_word_runs(fallback_slice);
    if !fallback.trim().is_empty() {
        return Ok(fallback);
    }

    Ok(String::new())
}

/// Parses an `[MS-DOC]` `Clx` structure (`Prc*` + `Pcdt` -> `PlcPcd`) and reconstructs
/// all CP1252 (compressed 8-bit) and UTF-16LE (uncompressed 16-bit) text pieces in order.
fn parse_clx_piece_table(clx: &[u8], word_doc: &[u8], ccp_text: u32) -> Result<Option<String>> {
    let mut pos = 0usize;
    let mut plc_pcd: Option<&[u8]> = None;

    while pos < clx.len() {
        let clxt = clx[pos];
        match clxt {
            0x01 => {
                // Prc record: 1 byte clxt + 2-byte signed/unsigned cbGrpprl + GrpPrl
                if pos + 3 > clx.len() {
                    return Err(HeyHoError::InvalidFormat(
                        "truncated Prc record in Word Clx table".into(),
                    ));
                }
                let cb_grpprl = i16::from_le_bytes([clx[pos + 1], clx[pos + 2]]);
                if cb_grpprl < 0 {
                    return Err(HeyHoError::InvalidFormat(
                        "negative cbGrpprl in Word Clx Prc record".into(),
                    ));
                }
                let advance = 3usize.saturating_add(cb_grpprl as usize);
                pos = pos
                    .checked_add(advance)
                    .ok_or_else(|| HeyHoError::InvalidFormat("Clx Prc offset overflow".into()))?;
                if pos > clx.len() {
                    return Err(HeyHoError::InvalidFormat(
                        "Clx Prc record extends past end of Clx".into(),
                    ));
                }
            }
            0x02 => {
                // Pcdt record: 1 byte clxt + 4-byte lcb + PlcPcd
                if pos + 5 > clx.len() {
                    return Err(HeyHoError::InvalidFormat(
                        "truncated Pcdt header in Word Clx table".into(),
                    ));
                }
                let lcb = read_u32_le(clx, pos + 1)? as usize;
                let data_start = pos + 5;
                let data_end = data_start
                    .checked_add(lcb)
                    .ok_or_else(|| HeyHoError::InvalidFormat("Clx Pcdt length overflow".into()))?;
                let slice = clx.get(data_start..data_end).ok_or_else(|| {
                    HeyHoError::InvalidFormat("Clx Pcdt PlcPcd extends past end of Clx".into())
                })?;
                plc_pcd = Some(slice);
                break;
            }
            other => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unexpected clxt tag 0x{other:02X} in Word Clx table"
                )));
            }
        }
    }

    let Some(plc) = plc_pcd else {
        return Ok(None);
    };

    // PlcPcd has (n+1) * 4-byte CP entries + n * 8-byte Pcd entries => len = 12*n + 4
    if plc.len() < 4 || (plc.len() - 4) % 12 != 0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid PlcPcd byte length {} (must satisfy (len - 4) % 12 == 0)",
            plc.len()
        )));
    }
    let piece_count = (plc.len() - 4) / 12;
    let pcd_array_start = (piece_count + 1) * 4;

    let mut out = String::new();
    for i in 0..piece_count {
        let cp_start = read_u32_le(plc, i * 4)?;
        let cp_end = read_u32_le(plc, (i + 1) * 4)?;
        if cp_end <= cp_start {
            continue;
        }
        if ccp_text > 0 && cp_start >= ccp_text {
            break;
        }
        let effective_end = if ccp_text > 0 {
            cp_end.min(ccp_text)
        } else {
            cp_end
        };
        if effective_end <= cp_start {
            break;
        }
        let char_count = (effective_end - cp_start) as usize;

        // Enforce 32 MiB output cap
        if out.len().saturating_add(char_count) > MAX_OLE2_MEMORY_BYTES {
            return Err(HeyHoError::SecurityViolation(
                "Word piece-table decoded text exceeded 32 MiB memory cap".into(),
            ));
        }

        // Pcd layout: [0..2] flags, [2..6] FcCompressed, [6..8] Prm.
        // `[MS-DOC]` §2.8.35: bit 30 (`0x4000_0000`) marks 8-bit CP1252 compressed text stored at
        // byte offset `(fc & 0x3FFF_FFFF) / 2`; clear bit 30 marks 16-bit UTF-16LE at offset `fc`.
        let pcd_off = pcd_array_start + i * 8;
        let fc_compressed = read_u32_le(plc, pcd_off + 2)?;
        let is_compressed = (fc_compressed & 0x4000_0000) != 0;
        let fc_val = (fc_compressed & 0x3FFF_FFFF) as usize;

        if is_compressed {
            // 8-bit CP1252 compressed text: byte offset in WordDocument is fc / 2
            let byte_start = fc_val / 2;
            let byte_end = byte_start
                .checked_add(char_count)
                .ok_or_else(|| HeyHoError::InvalidFormat("CP1252 piece offset overflow".into()))?;
            let slice = word_doc.get(byte_start..byte_end).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "CP1252 piece {i} (bytes {byte_start}..{byte_end}) out of WordDocument bounds ({})",
                    word_doc.len()
                ))
            })?;
            out.push_str(&decode_cp1252(slice));
        } else {
            // 16-bit UTF-16LE text: byte offset in WordDocument is fc, 2 bytes per code unit
            let byte_len = char_count.checked_mul(2).ok_or_else(|| {
                HeyHoError::InvalidFormat("UTF-16LE piece byte length overflow".into())
            })?;
            let byte_end = fc_val.checked_add(byte_len).ok_or_else(|| {
                HeyHoError::InvalidFormat("UTF-16LE piece offset overflow".into())
            })?;
            let slice = word_doc.get(fc_val..byte_end).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "UTF-16LE piece {i} (bytes {fc_val}..{byte_end}) out of WordDocument bounds ({})",
                    word_doc.len()
                ))
            })?;
            out.push_str(&decode_utf16le(slice));
        }
    }

    Ok(Some(out))
}

/// Decodes a Windows-1252 (CP1252) byte slice into a Rust UTF-8 [`String`].
#[must_use]
pub fn decode_cp1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(cp1252_byte_to_char(b));
    }
    out
}

/// Maps a single Windows-1252 / WinAnsi byte to its Unicode scalar value.
#[must_use]
pub fn cp1252_byte_to_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}', // €
        0x82 => '\u{201A}', // ‚
        0x83 => '\u{0192}', // ƒ
        0x84 => '\u{201E}', // „
        0x85 => '\u{2026}', // …
        0x86 => '\u{2020}', // †
        0x87 => '\u{2021}', // ‡
        0x88 => '\u{02C6}', // ˆ
        0x89 => '\u{2030}', // ‰
        0x8A => '\u{0160}', // Š
        0x8B => '\u{2039}', // ‹
        0x8C => '\u{0152}', // Œ
        0x8E => '\u{017D}', // Ž
        0x91 => '\u{2018}', // ‘
        0x92 => '\u{2019}', // ’
        0x93 => '\u{201C}', // “
        0x94 => '\u{201D}', // ”
        0x95 => '\u{2022}', // •
        0x96 => '\u{2013}', // –
        0x97 => '\u{2014}', // —
        0x98 => '\u{02DC}', // ˜
        0x99 => '\u{2122}', // ™
        0x9A => '\u{0161}', // š
        0x9B => '\u{203A}', // ›
        0x9C => '\u{0153}', // œ
        0x9E => '\u{017E}', // ž
        0x9F => '\u{0178}', // Ÿ
        other => char::from(other),
    }
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

fn decode_simple_word_slice(slice: &[u8]) -> String {
    // Heuristic: if slice has even length >= 4 and >= 35% of odd-indexed bytes are 0x00, treat as UTF-16LE
    if slice.len() >= 4 && slice.len() % 2 == 0 {
        let zero_hi = slice.chunks_exact(2).filter(|p| p[1] == 0).count();
        if zero_hi * 3 >= slice.len() / 2 {
            return decode_utf16le(slice);
        }
    }
    decode_cp1252(slice)
}

fn extract_readable_word_runs(slice: &[u8]) -> String {
    let mut utf16_runs = Vec::new();
    let mut cur = String::new();
    for pair in slice.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        let printable = matches!(
            u,
            0x0009 | 0x000A | 0x000D | 0x0020..=0x007E | 0x00A0..=0x024F | 0x2010..=0x2027
        );
        if printable {
            if let Some(ch) = char::from_u32(u32::from(u)) {
                cur.push(if ch == '\r' { '\n' } else { ch });
            }
        } else {
            let t = cur.trim();
            if t.chars().count() >= 4 && t.chars().any(char::is_alphabetic) {
                utf16_runs.push(t.to_string());
            }
            cur.clear();
        }
    }
    let t = cur.trim();
    if t.chars().count() >= 4 && t.chars().any(char::is_alphabetic) {
        utf16_runs.push(t.to_string());
    }
    if !utf16_runs.is_empty() {
        return utf16_runs.join("\n\n") + "\n";
    }

    let mut cp_runs = Vec::new();
    let mut acur = String::new();
    for &b in slice {
        if matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E | 0x80..=0xFF) {
            let ch = cp1252_byte_to_char(b);
            acur.push(if ch == '\r' { '\n' } else { ch });
        } else {
            let t = acur.trim();
            if t.chars().count() >= 4 && t.chars().any(char::is_alphabetic) {
                cp_runs.push(t.to_string());
            }
            acur.clear();
        }
    }
    let t = acur.trim();
    if t.chars().count() >= 4 && t.chars().any(char::is_alphabetic) {
        cp_runs.push(t.to_string());
    }
    if cp_runs.is_empty() {
        String::new()
    } else {
        cp_runs.join("\n\n") + "\n"
    }
}

/// Normalizes Microsoft Word internal control codes (`0x0D`, `0x0B`, `0x0C`, `0x07`,
/// field blocks `0x13..0x14..0x15`, non-breaking/optional hyphens) into clean Markdown prose.
fn clean_word_control_chars(raw: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FieldPhase {
        Instruction,
        Result,
    }

    // Field state stack tracks nested `[MS-DOC]` field delimiters (`0x13` begin instruction,
    // `0x14` separator to visible result, `0x15` end field) so hidden instructions never leak into prose.
    let mut out = String::with_capacity(raw.len());
    let mut field_stack: Vec<FieldPhase> = Vec::new();
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\u{0013}' => {
                field_stack.push(FieldPhase::Instruction);
                continue;
            }
            '\u{0014}' => {
                if let Some(top) = field_stack.last_mut() {
                    *top = FieldPhase::Result;
                }
                continue;
            }
            '\u{0015}' => {
                field_stack.pop();
                continue;
            }
            _ => {}
        }

        // Skip field code instructions (e.g. `HYPERLINK "..."`, `TOC \o "1-3"`)
        if field_stack.contains(&FieldPhase::Instruction) {
            continue;
        }

        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("\n\n");
            }
            '\u{000B}' => out.push('\n'),
            '\u{000C}' => out.push_str("\n\n"),
            '\u{0007}' => {
                // Table cell / end-of-row marker
                if chars.peek() == Some(&'\u{0007}') {
                    chars.next();
                    out.push('\n');
                } else {
                    out.push('\t');
                }
            }
            '\u{001E}' => out.push('-'), // Non-breaking hyphen
            '\u{001F}' => {}             // Optional hyphen
            '\u{00A0}' => out.push(' '), // Non-breaking space
            '\n' | '\t' => out.push(ch),
            c if (c as u32) < 0x20 => {} // Strip 0x01 picture, 0x02 footnote, 0x08 drawn object, etc.
            c => out.push(c),
        }
    }

    // Collapse excessive blank lines while preserving clean paragraph boundaries
    let mut paragraphs: Vec<String> = Vec::new();
    let mut cur_para = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !cur_para.is_empty() {
                paragraphs.push(cur_para.join("\n"));
                cur_para.clear();
            }
        } else {
            cur_para.push(trimmed.to_string());
        }
    }
    if !cur_para.is_empty() {
        paragraphs.push(cur_para.join("\n"));
    }
    if paragraphs.is_empty() {
        String::new()
    } else {
        paragraphs.join("\n\n") + "\n"
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let b = buf.get(off..off + 2).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("unexpected EOF reading u16 at offset {off}"))
    })?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let b = buf.get(off..off + 4).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("unexpected EOF reading u32 at offset {off}"))
    })?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let b = buf.get(off..off + 8).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("unexpected EOF reading u64 at offset {off}"))
    })?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    /// Encodes a 128-byte MS-CFB directory entry.
    pub fn build_dir_entry(
        name: &str,
        object_type: u8,
        start_sector: u32,
        stream_size: u64,
    ) -> [u8; 128] {
        let mut entry = [0u8; 128];
        let mut units: Vec<u16> = name.encode_utf16().collect();
        units.push(0);
        let max_units = units.len().min(32);
        for (i, &u) in units.iter().take(max_units).enumerate() {
            entry[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        let name_bytes = (max_units * 2) as u16;
        entry[64..66].copy_from_slice(&name_bytes.to_le_bytes());
        entry[66] = object_type;
        entry[67] = 1; // Black node
        entry[68..72].copy_from_slice(&FREESECT.to_le_bytes());
        entry[72..76].copy_from_slice(&FREESECT.to_le_bytes());
        entry[76..80].copy_from_slice(&FREESECT.to_le_bytes());
        entry[116..120].copy_from_slice(&start_sector.to_le_bytes());
        entry[120..128].copy_from_slice(&stream_size.to_le_bytes());
        entry
    }

    /// Builds a valid MS-CFB container (v3 with 512-byte sectors or v4 with 4096-byte sectors)
    /// placing streams `< 4096` bytes into the MiniStream/MiniFAT and `>= 4096` bytes into the regular FAT.
    pub fn build_cfb_container(major_version: u16, streams: &[(&str, &[u8])]) -> Vec<u8> {
        let sector_size: usize = if major_version == 4 { 4096 } else { 512 };
        let sector_shift: u16 = if major_version == 4 { 12 } else { 9 };
        let mini_cutoff: usize = 4096;
        let mini_sz: usize = 64;

        let mut sectors: Vec<Vec<u8>> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();

        let alloc_chain = |data: &[u8], sectors: &mut Vec<Vec<u8>>, fat: &mut Vec<u32>| -> u32 {
            if data.is_empty() {
                return ENDOFCHAIN;
            }
            let first = sectors.len() as u32;
            let chunks: Vec<&[u8]> = data.chunks(sector_size).collect();
            for (idx, chunk) in chunks.iter().enumerate() {
                let mut sec = vec![0u8; sector_size];
                sec[..chunk.len()].copy_from_slice(chunk);
                let sid = sectors.len() as u32;
                sectors.push(sec);
                let next = if idx + 1 < chunks.len() {
                    sid + 1
                } else {
                    ENDOFCHAIN
                };
                fat.push(next);
            }
            first
        };

        // Allocate MiniStream and MiniFAT for streams < 4096 bytes
        let mut ministream: Vec<u8> = Vec::new();
        let mut minifat: Vec<u32> = Vec::new();
        let mut dir_entries: Vec<[u8; 128]> = Vec::new();
        // Placeholder for Root Entry at index 0
        dir_entries.push([0u8; 128]);

        for &(name, payload) in streams {
            if payload.is_empty() {
                dir_entries.push(build_dir_entry(name, OBJ_STREAM, ENDOFCHAIN, 0));
            } else if payload.len() < mini_cutoff {
                let first_mini = (ministream.len() / mini_sz) as u32;
                let chunks: Vec<&[u8]> = payload.chunks(mini_sz).collect();
                for (idx, chunk) in chunks.iter().enumerate() {
                    let cur_mini = (ministream.len() / mini_sz) as u32;
                    let mut m = [0u8; 64];
                    m[..chunk.len()].copy_from_slice(chunk);
                    ministream.extend_from_slice(&m);
                    let next = if idx + 1 < chunks.len() {
                        cur_mini + 1
                    } else {
                        ENDOFCHAIN
                    };
                    minifat.push(next);
                }
                dir_entries.push(build_dir_entry(
                    name,
                    OBJ_STREAM,
                    first_mini,
                    payload.len() as u64,
                ));
            } else {
                let start = alloc_chain(payload, &mut sectors, &mut fat);
                dir_entries.push(build_dir_entry(
                    name,
                    OBJ_STREAM,
                    start,
                    payload.len() as u64,
                ));
            }
        }

        // Write MiniStream into regular FAT sectors (owned by Root Entry)
        let (root_start, root_size) = if ministream.is_empty() {
            (ENDOFCHAIN, 0u64)
        } else {
            let s = alloc_chain(&ministream, &mut sectors, &mut fat);
            (s, ministream.len() as u64)
        };
        dir_entries[0] = build_dir_entry("Root Entry", OBJ_ROOT, root_start, root_size);

        // Write MiniFAT into regular FAT sectors
        let (first_minifat, num_minifat) = if minifat.is_empty() {
            (ENDOFCHAIN, 0u32)
        } else {
            let mut mf_bytes = Vec::with_capacity(minifat.len() * 4);
            for &entry in &minifat {
                mf_bytes.extend_from_slice(&entry.to_le_bytes());
            }
            let n_sec = mf_bytes.len().div_ceil(sector_size) as u32;
            let s = alloc_chain(&mf_bytes, &mut sectors, &mut fat);
            (s, n_sec)
        };

        // Write Directory stream into regular FAT sectors
        let mut dir_bytes = Vec::with_capacity(dir_entries.len() * 128);
        for e in &dir_entries {
            dir_bytes.extend_from_slice(e);
        }
        let num_dir_sectors = if major_version == 4 {
            dir_bytes.len().div_ceil(sector_size) as u32
        } else {
            0
        };
        let first_dir_sector = alloc_chain(&dir_bytes, &mut sectors, &mut fat);

        // Now allocate FAT sectors themselves
        let entries_per_fat = sector_size / 4;
        let mut num_fat_sectors = 1usize;
        loop {
            let total_entries_needed = sectors.len() + num_fat_sectors;
            let needed = total_entries_needed.div_ceil(entries_per_fat);
            if needed <= num_fat_sectors {
                break;
            }
            num_fat_sectors = needed;
        }
        let mut fat_sector_ids = Vec::with_capacity(num_fat_sectors);
        for _ in 0..num_fat_sectors {
            let sid = sectors.len() as u32;
            fat_sector_ids.push(sid);
            sectors.push(vec![0u8; sector_size]);
            fat.push(FATSECT);
        }
        // Pad FAT to full sector boundary with FREESECT
        let padded_fat_len = num_fat_sectors * entries_per_fat;
        fat.resize(padded_fat_len, FREESECT);
        for (idx, &fat_sid) in fat_sector_ids.iter().enumerate() {
            let sec = &mut sectors[fat_sid as usize];
            for j in 0..entries_per_fat {
                let val = fat[idx * entries_per_fat + j];
                sec[j * 4..j * 4 + 4].copy_from_slice(&val.to_le_bytes());
            }
        }

        // Assemble Header
        let mut header = vec![0u8; sector_size];
        header[0..8].copy_from_slice(&OLE2_MAGIC);
        header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        header[26..28].copy_from_slice(&major_version.to_le_bytes());
        header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        header[30..32].copy_from_slice(&sector_shift.to_le_bytes());
        header[32..34].copy_from_slice(&6u16.to_le_bytes());
        header[40..44].copy_from_slice(&num_dir_sectors.to_le_bytes());
        header[44..48].copy_from_slice(&(num_fat_sectors as u32).to_le_bytes());
        header[48..52].copy_from_slice(&first_dir_sector.to_le_bytes());
        header[56..60].copy_from_slice(&(mini_cutoff as u32).to_le_bytes());
        header[60..64].copy_from_slice(&first_minifat.to_le_bytes());
        header[64..68].copy_from_slice(&num_minifat.to_le_bytes());
        header[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        header[72..76].copy_from_slice(&0u32.to_le_bytes());
        for i in 0..HEADER_DIFAT_ENTRIES {
            let sid = fat_sector_ids.get(i).copied().unwrap_or(FREESECT);
            header[76 + i * 4..76 + (i + 1) * 4].copy_from_slice(&sid.to_le_bytes());
        }

        let mut out = Vec::with_capacity(sector_size * (1 + sectors.len()));
        out.extend_from_slice(&header);
        for sec in sectors {
            out.extend_from_slice(&sec);
        }
        out
    }

    /// Builds a valid synthetic `[MS-DOC]` `.doc`/`.dot` file with mixed CP1252 and UTF-16LE piece table runs.
    pub fn build_synthetic_word_doc(
        major_version: u16,
        pieces: &[(bool, &[u8])], // (is_cp1252_compressed, raw_encoded_bytes)
        use_1table: bool,
        encrypted: bool,
        pad_word_stream_to: usize,
    ) -> Vec<u8> {
        // Build WordDocument stream: 512-byte FIB area followed by text pieces
        let mut word_doc = vec![0u8; 512];
        // FibBase
        word_doc[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes()); // wIdent
        word_doc[2..4].copy_from_slice(&0x00C1u16.to_le_bytes()); // nFib (Word 97)
        let mut flags: u16 = 0;
        if encrypted {
            flags |= 0x0100; // fEncrypted
        }
        if use_1table {
            flags |= 0x0200; // fWhichTblStm
        }
        word_doc[10..12].copy_from_slice(&flags.to_le_bytes());
        // csw = 14
        word_doc[32..34].copy_from_slice(&14u16.to_le_bytes());
        // cslw = 22 at offset 62
        word_doc[62..64].copy_from_slice(&22u16.to_le_bytes());
        // cbRgFcLcb = 93 at offset 152
        word_doc[152..154].copy_from_slice(&93u16.to_le_bytes());

        // Append pieces to word_doc and build PlcPcd
        let mut cps: Vec<u32> = vec![0];
        let mut pcds: Vec<[u8; 8]> = Vec::new();
        let mut total_chars: u32 = 0;

        for &(is_cp1252, raw_bytes) in pieces {
            // Ensure even offset for CP1252 (since fc = byte_offset * 2) and alignment for UTF-16LE
            if word_doc.len() % 2 != 0 {
                word_doc.push(0);
            }
            let byte_off = word_doc.len() as u32;
            word_doc.extend_from_slice(raw_bytes);
            let char_len = if is_cp1252 {
                raw_bytes.len() as u32
            } else {
                (raw_bytes.len() / 2) as u32
            };
            total_chars += char_len;
            cps.push(total_chars);

            let fc_compressed = if is_cp1252 {
                (byte_off * 2) | 0x4000_0000
            } else {
                byte_off
            };
            let mut pcd = [0u8; 8];
            pcd[2..6].copy_from_slice(&fc_compressed.to_le_bytes());
            pcds.push(pcd);
        }

        if word_doc.len() < pad_word_stream_to {
            word_doc.resize(pad_word_stream_to, 0);
        }

        // Write ccpText into FibRgLw[3] at offset 76 (0x004C)
        word_doc[76..80].copy_from_slice(&total_chars.to_le_bytes());

        // Build Clx: optional Prc (0x01, cbGrpprl=2, 2 dummy bytes) + Pcdt (0x02, lcb, PlcPcd)
        let mut plc = Vec::new();
        for cp in &cps {
            plc.extend_from_slice(&cp.to_le_bytes());
        }
        for pcd in &pcds {
            plc.extend_from_slice(pcd);
        }

        let mut clx = Vec::new();
        // Include a valid Prc prefix record to exercise Clx skipping!
        clx.push(0x01);
        clx.extend_from_slice(&2i16.to_le_bytes());
        clx.extend_from_slice(&[0x00, 0x00]);
        // Pcdt record
        clx.push(0x02);
        clx.extend_from_slice(&(plc.len() as u32).to_le_bytes());
        clx.extend_from_slice(&plc);

        // Place Clx at offset 64 inside 0Table or 1Table
        let fc_clx: u32 = 64;
        let lcb_clx: u32 = clx.len() as u32;
        let mut table_stream = vec![0u8; fc_clx as usize];
        table_stream.extend_from_slice(&clx);

        // Write (fcClx, lcbClx) at 0x01A2 (418)
        word_doc[0x01A2..0x01A6].copy_from_slice(&fc_clx.to_le_bytes());
        word_doc[0x01A6..0x01AA].copy_from_slice(&lcb_clx.to_le_bytes());

        let tbl_name = if use_1table { "1Table" } else { "0Table" };
        build_cfb_container(
            major_version,
            &[("WordDocument", &word_doc), (tbl_name, &table_stream)],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn ole2_parses_v3_and_v4_doc_with_cp1252_and_utf16le_pieces_across_fat_and_ministream() {
        // Piece 1: CP1252 with em-dash (0x97), smart quotes (0x93/0x94), euro (0x80), and Word CR (0x0D)
        let mut cp1252_bytes: Vec<u8> = b"Chapter One ".to_vec();
        cp1252_bytes.push(0x97); // —
        cp1252_bytes.extend_from_slice(b" ");
        cp1252_bytes.push(0x93); // “
        cp1252_bytes.extend_from_slice(b"Clean CP1252");
        cp1252_bytes.push(0x94); // ”
        cp1252_bytes.extend_from_slice(b" budget ");
        cp1252_bytes.push(0x80); // €
        cp1252_bytes.extend_from_slice(b"500\r");

        // Piece 2: UTF-16LE with accented names, Greek/math, and field code suppression (0x13..0x14..0x15)
        let utf16_str = "Unicode run: Zan\u{00E9} & \u{03B1}-level \u{0013}HYPERLINK \"http://example.org\"\u{0014}Visible Link\u{0015}.\r";
        let mut utf16_bytes = Vec::new();
        for u in utf16_str.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        // Case A: MS-CFB v3 (512-byte sectors), small streams (< 4096 B) -> exercised via MiniFAT + MiniStream!
        let doc_v3_mini = build_synthetic_word_doc(
            3,
            &[(true, &cp1252_bytes), (false, &utf16_bytes)],
            true,
            false,
            0,
        );
        let cfb_v3 = Ole2CompoundFile::parse(&doc_v3_mini).unwrap();
        assert_eq!(cfb_v3.header().major_version, 3);
        assert_eq!(cfb_v3.header().sector_size, 512);
        let text_v3 = extract_ole2_word_text(&doc_v3_mini).unwrap();
        assert!(text_v3
            .contains("Chapter One \u{2014} \u{201C}Clean CP1252\u{201D} budget \u{20AC}500"));
        assert!(text_v3.contains("Unicode run: Zan\u{00E9} & \u{03B1}-level Visible Link."));
        assert!(
            !text_v3.contains("HYPERLINK"),
            "Word field instruction must be stripped"
        );

        // Case B: MS-CFB v4 (4096-byte sectors), large WordDocument (>= 4096 B) -> exercised via regular FAT + 0Table!
        let doc_v4_fat = build_synthetic_word_doc(
            4,
            &[(true, &cp1252_bytes), (false, &utf16_bytes)],
            false,
            false,
            5_000,
        );
        let cfb_v4 = Ole2CompoundFile::parse(&doc_v4_fat).unwrap();
        assert_eq!(cfb_v4.header().major_version, 4);
        assert_eq!(cfb_v4.header().sector_size, 4096);
        let text_v4 = extract_ole2_word_text(&doc_v4_fat).unwrap();
        assert_eq!(text_v3, text_v4);
    }

    #[test]
    fn ole2_gracefully_handles_simple_non_piece_table_word_stream() {
        let mut word_doc = vec![0u8; 600];
        word_doc[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
        word_doc[2..4].copy_from_slice(&0x00C1u16.to_le_bytes());
        let body = b"Simple non-piece-table Word text body.\rSecond paragraph.";
        let fc_min: u32 = 512;
        let fc_mac: u32 = fc_min + body.len() as u32;
        word_doc[24..28].copy_from_slice(&fc_min.to_le_bytes());
        word_doc[28..32].copy_from_slice(&fc_mac.to_le_bytes());
        word_doc[512..512 + body.len()].copy_from_slice(body);

        let doc = build_cfb_container(3, &[("WordDocument", &word_doc)]);
        let text = extract_ole2_word_text(&doc).unwrap();
        assert!(text.contains("Simple non-piece-table Word text body."));
        assert!(text.contains("Second paragraph."));
    }

    #[test]
    fn ole2_fails_closed_on_encrypted_fib_and_encrypted_package_streams() {
        // 1. FIB fEncrypted flag set (bit 8 = 0x0100)
        let enc_fib = build_synthetic_word_doc(3, &[(true, b"Secret\r")], true, true, 0);
        let err = extract_ole2_word_text(&enc_fib).unwrap_err();
        assert!(
            matches!(err, HeyHoError::SecurityViolation(ref m) if m.contains("encrypted .doc/.dot")),
            "expected SecurityViolation for encrypted FIB, got: {err:?}"
        );

        // 2. MS-OFFCRYPTO EncryptedPackage / EncryptionInfo streams inside OLE2
        let enc_pkg = build_cfb_container(
            3,
            &[
                ("EncryptionInfo", b"\x04\x00\x04\x00dummy"),
                ("EncryptedPackage", b"ciphertext-bytes"),
            ],
        );
        let err2 = extract_ole2_word_text(&enc_pkg).unwrap_err();
        assert!(
            matches!(err2, HeyHoError::SecurityViolation(ref m) if m.contains("encrypted .doc/.dot")),
            "expected SecurityViolation for EncryptedPackage, got: {err2:?}"
        );
    }

    #[test]
    fn ole2_rejects_cyclic_fat_loop_and_oversized_stream() {
        // 1. Build a valid v3 doc with a >= 4096 B stream (so it uses regular FAT), then corrupt its FAT into a cycle!
        let mut cyclic = build_synthetic_word_doc(3, &[(true, b"Loop test\r")], true, false, 5_000);
        // Header DIFAT[0] at bytes 76..80 holds the first FAT sector ID
        let fat_sid = u32::from_le_bytes(cyclic[76..80].try_into().unwrap()) as usize;
        let fat_byte_off = (fat_sid + 1) * 512;
        // Sector 0 starts the WordDocument chain (sectors 0 -> 1 -> 2 -> ...); corrupt fat[1] = 0 creating 0 <-> 1 cycle!
        cyclic[fat_byte_off + 4..fat_byte_off + 8].copy_from_slice(&0u32.to_le_bytes());

        let err = extract_ole2_word_text(&cyclic).unwrap_err();
        assert!(
            matches!(err, HeyHoError::SecurityViolation(ref m) if m.to_ascii_lowercase().contains("cyclic")),
            "expected SecurityViolation on cyclic FAT loop, got: {err:?}"
        );

        // 2. Oversized stream (> 32 MiB declared in directory entry) must be rejected without allocating 33 MiB
        let mut oversized = build_synthetic_word_doc(4, &[(true, b"Small\r")], true, false, 5_000);
        let first_dir_sid = u32::from_le_bytes(oversized[48..52].try_into().unwrap()) as usize;
        let dir_byte_off = (first_dir_sid + 1) * 4096;
        // Entry 1 (WordDocument) is at dir_byte_off + 128; stream_size is at +120..+128
        let huge_size: u64 = (MAX_OLE2_MEMORY_BYTES as u64) + 1_048_576; // 33 MiB
        oversized[dir_byte_off + 128 + 120..dir_byte_off + 128 + 128]
            .copy_from_slice(&huge_size.to_le_bytes());

        let err2 = extract_ole2_word_text(&oversized).unwrap_err();
        assert!(
            matches!(err2, HeyHoError::SecurityViolation(ref m) if m.contains("32 MiB")),
            "expected SecurityViolation for oversized stream, got: {err2:?}"
        );
    }

    #[test]
    fn ole2_rejects_cyclic_difat_chain() {
        let mut doc = build_synthetic_word_doc(3, &[(true, b"DIFAT test\r")], true, false, 0);
        // Append one extra sector to serve as a self-referencing DIFAT sector
        let difat_sid = ((doc.len() / 512) - 1) as u32;
        let mut difat_sec = vec![0xFFu8; 512]; // FREESECT entries
                                               // Last u32 points right back to difat_sid -> cycle!
        difat_sec[508..512].copy_from_slice(&difat_sid.to_le_bytes());
        doc.extend_from_slice(&difat_sec);
        // Point header first_difat_sector (68..72) & num_difat_sectors (72..76) at it
        doc[68..72].copy_from_slice(&difat_sid.to_le_bytes());
        doc[72..76].copy_from_slice(&2u32.to_le_bytes());

        let err = Ole2CompoundFile::parse(&doc).unwrap_err();
        assert!(
            matches!(err, HeyHoError::SecurityViolation(ref m) if m.to_ascii_lowercase().contains("cyclic")),
            "expected SecurityViolation on cyclic DIFAT, got: {err:?}"
        );
    }
}
