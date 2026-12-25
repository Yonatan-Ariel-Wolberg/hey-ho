// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **CiteVault** — Read-Only Snapshot Reference-DB Importer, Deterministic Deduplicator & 7-Style CSL Engine.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; verifies 16-byte SQLite magic header and clones external databases into an RAII temp snapshot so live DBs are never locked or mutated; queries strictly via `sqlite3 -readonly` + percent-encoded `file:...?mode=ro&immutable=1` URI, zero shell interpolation, 30 s timeout, and 32 MiB output cap.
//! - **Key Public APIs:** `LibrarySourceKind`, `CiteVaultStyle`, `AuthorName`, `CiteVaultRecord`, `normalize_doi`, `normalize_pmid`, `extract_year`, `MergedDuplicate`, `DeduplicationReport`, `deduplicate_records`, `CiteVaultImporter`, `import_bibtex_str`, `import_ris_str`, `import_csl_json_str`, `export_records_bibtex`, `export_records_csl_json`, `format_in_text`, `format_reference`, `format_bibliography`
//!
//! Imports external Zotero v6/v7/v8 (`zotero.sqlite`) and legacy Mendeley SQLite libraries via
//! isolated snapshots plus pure-Rust `.bib`/`.ris`/CSL-JSON feeds, deduplicates by DOI/PMID/Title+Year
//! with richest-field merge, and formats 7 styles (`Harvard`, `Apa7`, `Vancouver`, `Ieee`, `Chicago`, `Nature`, `Mla`).

use crate::bibtex::{
    clean_mendeley_bibtex, parse_bibtex, parse_csl_json, parse_ris, to_bibtex, to_csl_json,
    Citation,
};
use crate::data::{encode_sqlite_ro_uri, verify_sqlite_header, CsvTable};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SNAPSHOT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const SNAPSHOT_MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supported external library source formats for **CiteVault** import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibrarySourceKind {
    ZoteroSqlite,
    MendeleySqlite,
    BibTex,
    Ris,
    CslJson,
}

impl LibrarySourceKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZoteroSqlite => "zotero_sqlite",
            Self::MendeleySqlite => "mendeley_sqlite",
            Self::BibTex => "bibtex",
            Self::Ris => "ris",
            Self::CslJson => "csl_json",
        }
    }
}

/// All 7 supported academic bibliography & in-text styles in **CiteVault**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiteVaultStyle {
    Harvard,
    Apa7,
    Vancouver,
    Ieee,
    Chicago,
    Nature,
    Mla,
}

impl CiteVaultStyle {
    /// Complete ordered list of all 7 supported citation styles.
    pub const ALL: [CiteVaultStyle; 7] = [
        Self::Harvard,
        Self::Apa7,
        Self::Vancouver,
        Self::Ieee,
        Self::Chicago,
        Self::Nature,
        Self::Mla,
    ];

    /// Parses a style name string cleanly.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "harvard" => Ok(Self::Harvard),
            "apa" | "apa7" | "apa_7" => Ok(Self::Apa7),
            "vancouver" | "icmje" => Ok(Self::Vancouver),
            "ieee" => Ok(Self::Ieee),
            "chicago" | "chicago_author_date" => Ok(Self::Chicago),
            "nature" => Ok(Self::Nature),
            "mla" | "mla9" | "mla_9" => Ok(Self::Mla),
            other => Err(HeyHoError::InvalidFormat(format!(
                "CiteVault unknown bibliography style '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Harvard => "harvard",
            Self::Apa7 => "apa7",
            Self::Vancouver => "vancouver",
            Self::Ieee => "ieee",
            Self::Chicago => "chicago",
            Self::Nature => "nature",
            Self::Mla => "mla",
        }
    }

    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Harvard => "Harvard",
            Self::Apa7 => "APA 7th Edition",
            Self::Vancouver => "Vancouver (ICMJE)",
            Self::Ieee => "IEEE",
            Self::Chicago => "Chicago Author-Date",
            Self::Nature => "Nature",
            Self::Mla => "MLA 9th Edition",
        }
    }

    #[must_use]
    pub fn is_numeric(self) -> bool {
        matches!(self, Self::Vancouver | Self::Ieee | Self::Nature)
    }
}

/// Structured author name preserving family and given name components.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthorName {
    pub family: String,
    pub given: String,
}

impl AuthorName {
    /// Parses `"Surname, Given Names"` or `"Given Names Surname"` into [`AuthorName`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::default();
        }
        if let Some((fam, giv)) = trimmed.split_once(',') {
            Self {
                family: fam.trim().to_string(),
                given: giv.trim().to_string(),
            }
        } else {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() == 1 {
                Self {
                    family: parts[0].to_string(),
                    given: String::new(),
                }
            } else {
                Self {
                    family: parts[parts.len() - 1].to_string(),
                    given: parts[..parts.len() - 1].join(" "),
                }
            }
        }
    }

    /// Returns initials without periods (e.g., `"JA"` for `"Jane Alice"`).
    #[must_use]
    pub fn initials_compact(&self) -> String {
        self.given
            .split(|c: char| c.is_whitespace() || c == '-' || c == '.')
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.chars().next())
            .map(|c| c.to_ascii_uppercase())
            .collect()
    }

    /// Returns dotted initials (e.g., `"J. A."` for `"Jane Alice"`).
    #[must_use]
    pub fn initials_dotted(&self) -> String {
        self.given
            .split(|c: char| c.is_whitespace() || c == '-' || c == '.')
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.chars().next())
            .map(|c| format!("{}.", c.to_ascii_uppercase()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Formats as `"Family, Given"` when given is non-empty.
    #[must_use]
    pub fn family_given(&self) -> String {
        if self.given.is_empty() {
            self.family.clone()
        } else {
            format!("{}, {}", self.family, self.given)
        }
    }

    /// Formats as `"Given Family"` when given is non-empty.
    #[must_use]
    pub fn given_family(&self) -> String {
        if self.given.is_empty() {
            self.family.clone()
        } else {
            format!("{} {}", self.given, self.family)
        }
    }
}

/// Canonical bibliographic record stored inside **CiteVault**.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CiteVaultRecord {
    pub key: String,
    pub entry_type: String,
    pub authors: Vec<AuthorName>,
    pub title: String,
    pub journal: String,
    pub year: String,
    pub volume: String,
    pub issue: String,
    pub pages: String,
    pub doi: String,
    pub pmid: String,
    pub url: String,
    pub publisher: String,
    pub abstract_text: String,
    pub source_kind: Option<LibrarySourceKind>,
    pub extra: BTreeMap<String, String>,
}

impl CiteVaultRecord {
    /// Converts a [`Citation`] from `crate::bibtex` into a normalized [`CiteVaultRecord`].
    #[must_use]
    pub fn from_citation(c: &Citation, source_kind: LibrarySourceKind) -> Self {
        let pmid = c
            .extra
            .get("pmid")
            .cloned()
            .or_else(|| c.extra.get("pubmed").cloned())
            .or_else(|| {
                extract_pmid_from_text(c.extra.get("extra").map(String::as_str).unwrap_or(""))
            })
            .map(|p| normalize_pmid(&p))
            .unwrap_or_default();
        let publisher = c.extra.get("publisher").cloned().unwrap_or_default();
        let abstract_text = c.extra.get("abstract").cloned().unwrap_or_default();

        let mut rec = Self {
            key: c.key.clone(),
            entry_type: if c.entry_type.is_empty() {
                "article".into()
            } else {
                c.entry_type.clone()
            },
            authors: c.authors.iter().map(|a| AuthorName::parse(a)).collect(),
            title: c.title.trim().to_string(),
            journal: c.journal.trim().to_string(),
            year: extract_year(&c.year),
            volume: c.volume.trim().to_string(),
            issue: c.issue.trim().to_string(),
            pages: c.pages.trim().to_string(),
            doi: normalize_doi(&c.doi),
            pmid,
            url: c.url.trim().to_string(),
            publisher,
            abstract_text,
            source_kind: Some(source_kind),
            extra: c.extra.clone(),
        };
        if rec.key.trim().is_empty() {
            rec.key = rec.generate_citekey();
        }
        rec
    }

    /// Converts back to [`Citation`] for interoperable BibTeX/CSL-JSON serialization.
    #[must_use]
    pub fn to_citation(&self) -> Citation {
        let mut extra = self.extra.clone();
        if !self.pmid.is_empty() {
            extra.insert("pmid".into(), self.pmid.clone());
        }
        if !self.publisher.is_empty() {
            extra.insert("publisher".into(), self.publisher.clone());
        }
        if !self.abstract_text.is_empty() {
            extra.insert("abstract".into(), self.abstract_text.clone());
        }
        Citation {
            key: if self.key.is_empty() {
                self.generate_citekey()
            } else {
                self.key.clone()
            },
            entry_type: if self.entry_type.is_empty() {
                "article".into()
            } else {
                self.entry_type.clone()
            },
            authors: self.authors.iter().map(AuthorName::family_given).collect(),
            title: self.title.clone(),
            journal: self.journal.clone(),
            year: self.year.clone(),
            volume: self.volume.clone(),
            issue: self.issue.clone(),
            pages: self.pages.clone(),
            doi: self.doi.clone(),
            url: self.url.clone(),
            extra,
        }
    }

    /// Generates a deterministic ASCII citekey (`surnameYEARfirstword`).
    #[must_use]
    pub fn generate_citekey(&self) -> String {
        let fam: String = self
            .authors
            .first()
            .map(|a| a.family.as_str())
            .unwrap_or("anon")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let yr = if self.year.is_empty() {
            "nd".to_string()
        } else {
            self.year.clone()
        };
        let word: String = self
            .title
            .split_whitespace()
            .find(|w| w.len() >= 4 && w.chars().all(|c| c.is_ascii_alphabetic()))
            .unwrap_or("ref")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let fam_part = if fam.is_empty() { "anon" } else { fam.as_str() };
        format!("{fam_part}{yr}{word}")
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("key".into(), JsonValue::String(self.key.clone()));
        m.insert(
            "entry_type".into(),
            JsonValue::String(self.entry_type.clone()),
        );
        m.insert(
            "authors".into(),
            JsonValue::Array(
                self.authors
                    .iter()
                    .map(|a| JsonValue::String(a.family_given()))
                    .collect(),
            ),
        );
        m.insert("title".into(), JsonValue::String(self.title.clone()));
        m.insert("journal".into(), JsonValue::String(self.journal.clone()));
        m.insert("year".into(), JsonValue::String(self.year.clone()));
        m.insert("volume".into(), JsonValue::String(self.volume.clone()));
        m.insert("issue".into(), JsonValue::String(self.issue.clone()));
        m.insert("pages".into(), JsonValue::String(self.pages.clone()));
        m.insert("doi".into(), JsonValue::String(self.doi.clone()));
        m.insert("pmid".into(), JsonValue::String(self.pmid.clone()));
        m.insert("url".into(), JsonValue::String(self.url.clone()));
        if let Some(sk) = self.source_kind {
            m.insert("source_kind".into(), JsonValue::String(sk.as_str().into()));
        }
        JsonValue::Object(m)
    }
}

// ---------------------------------------------------------------------------
// 1. Normalization & Deduplication (DOI / PMID / Title+Year)
// ---------------------------------------------------------------------------

/// Normalizes a DOI to bare lowercase form (`10.xxxx/...`).
#[must_use]
pub fn normalize_doi(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim().to_string();
        }
    }
    s.trim_end_matches('.').to_string()
}

/// Normalizes a PubMed ID to digits only.
#[must_use]
pub fn normalize_pmid(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
        digits
    } else {
        String::new()
    }
}

/// Extracts a 4-digit publication year (1800..=2199) from free-form date strings.
#[must_use]
pub fn extract_year(raw: &str) -> String {
    let bytes = raw.as_bytes();
    for win in bytes.windows(4) {
        if win.iter().all(|b| b.is_ascii_digit()) {
            if let Ok(s) = std::str::from_utf8(win) {
                if let Ok(y) = s.parse::<u16>() {
                    if (1800..=2199).contains(&y) {
                        return s.to_string();
                    }
                }
            }
        }
    }
    String::new()
}

fn extract_pmid_from_text(extra: &str) -> Option<String> {
    let lower = extra.to_ascii_lowercase();
    let idx = lower.find("pmid")?;
    let after = &extra[idx + 4..];
    let digits: String = after
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.len() >= 4 {
        Some(digits)
    } else {
        None
    }
}

fn normalized_title_key(title: &str) -> String {
    title
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Record of one merged duplicate cluster during [`deduplicate_records`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedDuplicate {
    pub canonical_key: String,
    pub duplicate_key: String,
    pub match_reason: String,
}

/// Result of deterministic DOI / PMID / Title+Year deduplication.
#[derive(Clone, Debug)]
pub struct DeduplicationReport {
    pub unique_records: Vec<CiteVaultRecord>,
    pub merged_duplicates: Vec<MergedDuplicate>,
}

/// Deduplicates records by exact normalized **DOI**, **PMID**, or **Title+Year**,
/// merging fields into the canonical record so no rich metadata (DOI, PMID, abstract,
/// volume, issue, pages, fuller author list) is lost.
#[must_use]
pub fn deduplicate_records(records: &[CiteVaultRecord]) -> DeduplicationReport {
    let mut unique: Vec<CiteVaultRecord> = Vec::new();
    let mut merged: Vec<MergedDuplicate> = Vec::new();
    let mut doi_index: HashMap<String, usize> = HashMap::new();
    let mut pmid_index: HashMap<String, usize> = HashMap::new();
    let mut title_year_index: HashMap<String, usize> = HashMap::new();

    for rec in records {
        let doi_k = normalize_doi(&rec.doi);
        let pmid_k = normalize_pmid(&rec.pmid);
        let title_k = normalized_title_key(&rec.title);
        let year_k = extract_year(&rec.year);
        let ty_k = if !title_k.is_empty() && !year_k.is_empty() {
            format!("{title_k}::{year_k}")
        } else {
            String::new()
        };

        // Deterministic 3-tier match hierarchy (DOI -> PMID -> normalized Title+Year):
        // when a duplicate hits, merge richer fields into the canonical record and backfill
        // secondary DOI/PMID lookup tables so transitive duplicates collapse cleanly.
        let existing = if !doi_k.is_empty() && doi_index.contains_key(&doi_k) {
            Some((doi_index[&doi_k], format!("DOI:{doi_k}")))
        } else if !pmid_k.is_empty() && pmid_index.contains_key(&pmid_k) {
            Some((pmid_index[&pmid_k], format!("PMID:{pmid_k}")))
        } else if !ty_k.is_empty() && title_year_index.contains_key(&ty_k) {
            Some((title_year_index[&ty_k], format!("Title+Year:{year_k}")))
        } else {
            None
        };

        if let Some((idx, reason)) = existing {
            let target = &mut unique[idx];
            merge_into_canonical(target, rec);
            // Update secondary lookup indices if the duplicate contributed new IDs.
            let updated_doi = normalize_doi(&target.doi);
            if !updated_doi.is_empty() {
                doi_index.entry(updated_doi).or_insert(idx);
            }
            let updated_pmid = normalize_pmid(&target.pmid);
            if !updated_pmid.is_empty() {
                pmid_index.entry(updated_pmid).or_insert(idx);
            }
            merged.push(MergedDuplicate {
                canonical_key: target.key.clone(),
                duplicate_key: rec.key.clone(),
                match_reason: reason,
            });
        } else {
            let idx = unique.len();
            let mut clean = rec.clone();
            clean.doi = doi_k.clone();
            clean.pmid = pmid_k.clone();
            if clean.year.is_empty() {
                clean.year = year_k;
            }
            if clean.key.trim().is_empty() {
                clean.key = clean.generate_citekey();
            }
            if !doi_k.is_empty() {
                doi_index.insert(doi_k, idx);
            }
            if !pmid_k.is_empty() {
                pmid_index.insert(pmid_k, idx);
            }
            if !ty_k.is_empty() {
                title_year_index.insert(ty_k, idx);
            }
            unique.push(clean);
        }
    }

    DeduplicationReport {
        unique_records: unique,
        merged_duplicates: merged,
    }
}

fn merge_into_canonical(target: &mut CiteVaultRecord, incoming: &CiteVaultRecord) {
    if target.doi.is_empty() && !incoming.doi.is_empty() {
        target.doi = normalize_doi(&incoming.doi);
    }
    if target.pmid.is_empty() && !incoming.pmid.is_empty() {
        target.pmid = normalize_pmid(&incoming.pmid);
    }
    if target.journal.is_empty() && !incoming.journal.is_empty() {
        target.journal = incoming.journal.clone();
    }
    if target.year.is_empty() && !incoming.year.is_empty() {
        target.year = extract_year(&incoming.year);
    }
    if target.volume.is_empty() && !incoming.volume.is_empty() {
        target.volume = incoming.volume.clone();
    }
    if target.issue.is_empty() && !incoming.issue.is_empty() {
        target.issue = incoming.issue.clone();
    }
    if target.pages.is_empty() && !incoming.pages.is_empty() {
        target.pages = incoming.pages.clone();
    }
    if target.url.is_empty() && !incoming.url.is_empty() {
        target.url = incoming.url.clone();
    }
    if target.publisher.is_empty() && !incoming.publisher.is_empty() {
        target.publisher = incoming.publisher.clone();
    }
    if target.abstract_text.len() < incoming.abstract_text.len() {
        target.abstract_text = incoming.abstract_text.clone();
    }
    if incoming.authors.len() > target.authors.len() {
        target.authors = incoming.authors.clone();
    }
    for (k, v) in &incoming.extra {
        target.extra.entry(k.clone()).or_insert_with(|| v.clone());
    }
}

// ---------------------------------------------------------------------------
// 2. Read-Only Isolated SQLite Snapshot Importer (Zotero v6/v7/v8 & Mendeley)
// ---------------------------------------------------------------------------

/// RAII temporary directory holding a read-only copy of an external SQLite database.
struct IsolatedSnapshot {
    dir: PathBuf,
    db_copy: PathBuf,
}

impl IsolatedSnapshot {
    /// Copies `source_db` into a unique private temp folder after verifying the 16-byte
    /// SQLite 3 header so the live database is NEVER opened in place or locked.
    fn create(source_db: &Path) -> Result<Self> {
        // Copy the source DB into a PID+timestamp+sequence-unique RAII directory after magic-byte
        // validation so active external reference managers never experience SQLite write locks.
        verify_sqlite_header(source_db)?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "heyho_citevault_snap_{}_{ts}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let db_copy = dir.join("library_snapshot.sqlite");
        fs::copy(source_db, &db_copy)?;
        Ok(Self { dir, db_copy })
    }
}

impl Drop for IsolatedSnapshot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Configuration for **CiteVault** library imports.
#[derive(Clone, Debug)]
pub struct CiteVaultImporter {
    sqlite3_binary: String,
    timeout: Duration,
}

impl Default for CiteVaultImporter {
    fn default() -> Self {
        Self {
            sqlite3_binary: "sqlite3".to_string(),
            timeout: SNAPSHOT_QUERY_TIMEOUT,
        }
    }
}

impl CiteVaultImporter {
    #[must_use]
    pub fn with_sqlite3_binary(mut self, bin: impl Into<String>) -> Self {
        self.sqlite3_binary = bin.into();
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Auto-detects the source file type (`.bib`, `.ris`, `.json`, or Zotero/Mendeley SQLite)
    /// and imports all normalized records without modifying the source file.
    pub fn import_path(&self, path: &Path) -> Result<(LibrarySourceKind, Vec<CiteVaultRecord>)> {
        if !path.exists() {
            return Err(HeyHoError::NotFound(format!(
                "CiteVault source file not found: '{}'",
                path.display()
            )));
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "bib" | "bibtex" => {
                let text = fs::read_to_string(path)?;
                Ok((LibrarySourceKind::BibTex, import_bibtex_str(&text)))
            }
            "ris" => {
                let text = fs::read_to_string(path)?;
                Ok((LibrarySourceKind::Ris, import_ris_str(&text)))
            }
            "json" | "csl" => {
                let text = fs::read_to_string(path)?;
                Ok((LibrarySourceKind::CslJson, import_csl_json_str(&text)?))
            }
            _ => self.import_sqlite_auto(path),
        }
    }

    /// Imports an external Zotero v6/v7/v8 or Mendeley SQLite library via an isolated
    /// temporary copy (never locking or modifying the live database).
    pub fn import_sqlite_auto(
        &self,
        source_db: &Path,
    ) -> Result<(LibrarySourceKind, Vec<CiteVaultRecord>)> {
        let snap = IsolatedSnapshot::create(source_db)?;
        let tables_tbl = self.query_snapshot(
            &snap.db_copy,
            "SELECT name FROM sqlite_master WHERE type='table'",
        )?;
        let table_names: Vec<String> = tables_tbl
            .rows
            .iter()
            .filter_map(|r| r.first().map(|s| s.to_ascii_lowercase()))
            .collect();

        let is_zotero = table_names.iter().any(|t| t == "items")
            && table_names.iter().any(|t| t == "itemdata")
            && table_names.iter().any(|t| t == "itemdatavalues");
        let is_mendeley = table_names.iter().any(|t| t == "documents")
            && table_names.iter().any(|t| t == "documentcontributors");

        if is_zotero {
            let recs = self.extract_zotero_from_snapshot(&snap.db_copy)?;
            Ok((LibrarySourceKind::ZoteroSqlite, recs))
        } else if is_mendeley {
            let recs = self.extract_mendeley_from_snapshot(&snap.db_copy)?;
            Ok((LibrarySourceKind::MendeleySqlite, recs))
        } else {
            Err(HeyHoError::InvalidFormat(
                "SQLite database does not match Zotero v6/v7/v8 or Mendeley schemas; export as .bib, .ris, or CSL-JSON instead.".into(),
            ))
        }
    }

    /// Directly imports a local Zotero v6/v7/v8 `zotero.sqlite` database via isolated snapshot.
    pub fn import_zotero_sqlite(&self, source_db: &Path) -> Result<Vec<CiteVaultRecord>> {
        let snap = IsolatedSnapshot::create(source_db)?;
        self.extract_zotero_from_snapshot(&snap.db_copy)
    }

    /// Directly imports a local legacy Mendeley SQLite database via isolated snapshot.
    pub fn import_mendeley_sqlite(&self, source_db: &Path) -> Result<Vec<CiteVaultRecord>> {
        let snap = IsolatedSnapshot::create(source_db)?;
        self.extract_mendeley_from_snapshot(&snap.db_copy)
    }

    fn extract_zotero_from_snapshot(&self, snap_db: &Path) -> Result<Vec<CiteVaultRecord>> {
        // Core Zotero v6/v7/v8 EAV schema query excluding deleted items, notes, attachments, and annotations.
        let items_sql = "\
            SELECT i.itemID, i.key, it.typeName \
            FROM items i \
            JOIN itemTypes it ON i.itemTypeID = it.itemTypeID \
            WHERE it.typeName NOT IN ('attachment', 'note', 'annotation') \
              AND i.itemID NOT IN (SELECT itemID FROM deletedItems) \
            ORDER BY i.itemID";
        let items_tbl = self.query_snapshot(snap_db, items_sql)?;

        let fields_sql = "\
            SELECT id.itemID, f.fieldName, v.value \
            FROM itemData id \
            JOIN fields f ON id.fieldID = f.fieldID \
            JOIN itemDataValues v ON id.valueID = v.valueID \
            ORDER BY id.itemID";
        let fields_tbl = self.query_snapshot(snap_db, fields_sql)?;

        let creators_sql = "\
            SELECT ic.itemID, c.firstName, c.lastName \
            FROM itemCreators ic \
            JOIN creators c ON ic.creatorID = c.creatorID \
            ORDER BY ic.itemID, ic.orderIndex";
        let creators_tbl = self.query_snapshot(snap_db, creators_sql)?;

        let mut field_map: HashMap<String, HashMap<String, String>> = HashMap::new();
        for row in &fields_tbl.rows {
            if row.len() >= 3 {
                field_map
                    .entry(row[0].clone())
                    .or_default()
                    .insert(row[1].to_ascii_lowercase(), row[2].clone());
            }
        }

        let mut creator_map: HashMap<String, Vec<AuthorName>> = HashMap::new();
        for row in &creators_tbl.rows {
            if row.len() >= 3 {
                creator_map
                    .entry(row[0].clone())
                    .or_default()
                    .push(AuthorName {
                        given: row[1].trim().to_string(),
                        family: row[2].trim().to_string(),
                    });
            }
        }

        let mut records = Vec::new();
        for row in &items_tbl.rows {
            if row.len() < 3 {
                continue;
            }
            let item_id = &row[0];
            let zkey = &row[1];
            let ztype = map_zotero_type(&row[2]);
            let fmap = field_map.get(item_id);
            let get_f = |k: &str| -> String {
                fmap.and_then(|m| m.get(k))
                    .cloned()
                    .unwrap_or_default()
                    .trim()
                    .to_string()
            };

            let extra_raw = get_f("extra");
            let pmid = normalize_pmid(
                &extract_pmid_from_text(&extra_raw).unwrap_or_else(|| get_f("pmid")),
            );
            let mut rec = CiteVaultRecord {
                key: String::new(),
                entry_type: ztype.to_string(),
                authors: creator_map.remove(item_id).unwrap_or_default(),
                title: get_f("title"),
                journal: {
                    let pub_title = get_f("publicationtitle");
                    if pub_title.is_empty() {
                        get_f("proceedingsTitle".to_ascii_lowercase().as_str())
                    } else {
                        pub_title
                    }
                },
                year: extract_year(&get_f("date")),
                volume: get_f("volume"),
                issue: get_f("issue"),
                pages: get_f("pages"),
                doi: normalize_doi(&get_f("doi")),
                pmid,
                url: get_f("url"),
                publisher: get_f("publisher"),
                abstract_text: get_f("abstractnote"),
                source_kind: Some(LibrarySourceKind::ZoteroSqlite),
                extra: BTreeMap::new(),
            };
            if !zkey.is_empty() {
                rec.extra.insert("zotero_key".into(), zkey.clone());
            }
            rec.key = rec.generate_citekey();
            if !rec.title.is_empty() || !rec.doi.is_empty() {
                records.push(rec);
            }
        }
        Ok(records)
    }

    fn extract_mendeley_from_snapshot(&self, snap_db: &Path) -> Result<Vec<CiteVaultRecord>> {
        let docs_sql = "\
            SELECT id, COALESCE(citationKey, ''), COALESCE(type, 'JournalArticle'), \
                   COALESCE(title, ''), COALESCE(publication, ''), COALESCE(year, ''), \
                   COALESCE(volume, ''), COALESCE(issue, ''), COALESCE(pages, ''), \
                   COALESCE(doi, ''), COALESCE(pmid, ''), COALESCE(publisher, ''), \
                   COALESCE(abstract, '') \
            FROM Documents \
            WHERE COALESCE(deletionPending, 'false') != 'true' \
            ORDER BY id";
        let docs_tbl = self.query_snapshot(snap_db, docs_sql)?;

        let contrib_sql = "\
            SELECT documentId, COALESCE(firstNames, ''), COALESCE(lastName, '') \
            FROM DocumentContributors \
            WHERE COALESCE(contribution, 'DocumentAuthor') = 'DocumentAuthor' \
            ORDER BY documentId, rowid";
        let contrib_tbl = self.query_snapshot(snap_db, contrib_sql)?;

        let mut author_map: HashMap<String, Vec<AuthorName>> = HashMap::new();
        for row in &contrib_tbl.rows {
            if row.len() >= 3 {
                author_map
                    .entry(row[0].clone())
                    .or_default()
                    .push(AuthorName {
                        given: row[1].trim().to_string(),
                        family: row[2].trim().to_string(),
                    });
            }
        }

        let mut records = Vec::new();
        for row in &docs_tbl.rows {
            if row.len() < 13 {
                continue;
            }
            let doc_id = &row[0];
            let mut rec = CiteVaultRecord {
                key: row[1].trim().to_string(),
                entry_type: map_mendeley_type(&row[2]).to_string(),
                authors: author_map.remove(doc_id).unwrap_or_default(),
                title: row[3].trim().to_string(),
                journal: row[4].trim().to_string(),
                year: extract_year(&row[5]),
                volume: row[6].trim().to_string(),
                issue: row[7].trim().to_string(),
                pages: row[8].trim().to_string(),
                doi: normalize_doi(&row[9]),
                pmid: normalize_pmid(&row[10]),
                url: String::new(),
                publisher: row[11].trim().to_string(),
                abstract_text: row[12].trim().to_string(),
                source_kind: Some(LibrarySourceKind::MendeleySqlite),
                extra: BTreeMap::new(),
            };
            if rec.key.is_empty() {
                rec.key = rec.generate_citekey();
            }
            if !rec.title.is_empty() || !rec.doi.is_empty() {
                records.push(rec);
            }
        }
        Ok(records)
    }

    // Execute hardcoded read-only queries against the isolated snapshot using percent-encoded
    // `file:...?mode=ro&immutable=1` URI, `-readonly`, explicit `Command::arg` array, and 30 s/32 MiB caps.
    fn query_snapshot(&self, snap_db: &Path, sql: &str) -> Result<CsvTable> {
        let canon = fs::canonicalize(snap_db)?;
        let uri = encode_sqlite_ro_uri(&canon);
        if !uri.starts_with("file:") {
            return Err(HeyHoError::SecurityViolation(
                "CiteVault rejected non-URI SQLite snapshot path".into(),
            ));
        }

        let mut child = Command::new(&self.sqlite3_binary)
            .arg("-readonly")
            .arg("-csv")
            .arg("-header")
            .arg(&uri)
            .arg(sql)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                HeyHoError::Other(format!(
                    "CiteVault could not invoke '{}' CLI ({e}); export your library as .bib, .ris, or CSL-JSON for zero-dependency pure-Rust import",
                    self.sqlite3_binary
                ))
            })?;

        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| HeyHoError::Other("CiteVault failed capturing sqlite3 stdout".into()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| HeyHoError::Other("CiteVault failed capturing sqlite3 stderr".into()))?;

        let out_handle = thread::spawn(move || -> (Vec<u8>, bool) {
            let mut buf = Vec::new();
            let _ = stdout_pipe
                .by_ref()
                .take((SNAPSHOT_MAX_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut buf);
            let truncated = buf.len() > SNAPSHOT_MAX_OUTPUT_BYTES;
            if truncated {
                buf.truncate(SNAPSHOT_MAX_OUTPUT_BYTES);
            }
            (buf, truncated)
        });
        let err_handle = thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            let _ = stderr_pipe.take(64 * 1024).read_to_end(&mut buf);
            buf
        });

        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() > self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_handle.join();
                        let _ = err_handle.join();
                        return Err(HeyHoError::Other(format!(
                            "CiteVault SQLite snapshot query timed out after {}s",
                            self.timeout.as_secs()
                        )));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HeyHoError::Other(format!(
                        "CiteVault error waiting for sqlite3: {e}"
                    )));
                }
            }
        };

        let (stdout_bytes, truncated) = out_handle
            .join()
            .map_err(|_| HeyHoError::Other("CiteVault stdout thread panicked".into()))?;
        let stderr_bytes = err_handle
            .join()
            .map_err(|_| HeyHoError::Other("CiteVault stderr thread panicked".into()))?;
        if truncated {
            return Err(HeyHoError::Other(
                "CiteVault SQLite snapshot query exceeded 32 MiB output cap".into(),
            ));
        }
        if !status.success() {
            let msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            return Err(HeyHoError::InvalidFormat(format!(
                "CiteVault SQLite snapshot query failed ({status}): {msg}"
            )));
        }
        let csv_str = String::from_utf8_lossy(&stdout_bytes);
        Ok(CsvTable::parse(&csv_str, ','))
    }
}

/// Imports BibTeX text directly in pure Rust (automatically sanitizing noisy reference-manager fields).
#[must_use]
pub fn import_bibtex_str(input: &str) -> Vec<CiteVaultRecord> {
    let (cleaned, _stats) = clean_mendeley_bibtex(input);
    parse_bibtex(&cleaned)
        .iter()
        .map(|c| CiteVaultRecord::from_citation(c, LibrarySourceKind::BibTex))
        .collect()
}

/// Imports RIS text directly in pure Rust.
#[must_use]
pub fn import_ris_str(input: &str) -> Vec<CiteVaultRecord> {
    parse_ris(input)
        .iter()
        .map(|c| CiteVaultRecord::from_citation(c, LibrarySourceKind::Ris))
        .collect()
}

/// Imports CSL-JSON text directly in pure Rust.
pub fn import_csl_json_str(input: &str) -> Result<Vec<CiteVaultRecord>> {
    let parsed = parse_csl_json(input)?;
    Ok(parsed
        .iter()
        .map(|c| CiteVaultRecord::from_citation(c, LibrarySourceKind::CslJson))
        .collect())
}

/// Exports records to clean BibTeX.
#[must_use]
pub fn export_records_bibtex(records: &[CiteVaultRecord]) -> String {
    let cits: Vec<Citation> = records.iter().map(CiteVaultRecord::to_citation).collect();
    to_bibtex(&cits)
}

/// Exports records to CSL-JSON.
#[must_use]
pub fn export_records_csl_json(records: &[CiteVaultRecord]) -> String {
    let cits: Vec<Citation> = records.iter().map(CiteVaultRecord::to_citation).collect();
    to_csl_json(&cits)
}

fn map_zotero_type(ztype: &str) -> &'static str {
    match ztype.trim().to_ascii_lowercase().as_str() {
        "journalarticle" | "preprint" => "article",
        "book" => "book",
        "booksection" => "incollection",
        "conferencepaper" => "inproceedings",
        "thesis" => "phdthesis",
        "report" => "techreport",
        "computerprogram" | "webpage" | "dataset" => "misc",
        _ => "article",
    }
}

fn map_mendeley_type(mtype: &str) -> &'static str {
    match mtype.trim().to_ascii_lowercase().as_str() {
        "journal" | "journalarticle" => "article",
        "book" => "book",
        "booksection" => "incollection",
        "conferenceproceedings" => "inproceedings",
        "thesis" => "phdthesis",
        "report" => "techreport",
        _ => "article",
    }
}

// ---------------------------------------------------------------------------
// 3. Full 7-Style Bibliography & In-Text Formatter
// ---------------------------------------------------------------------------

/// Formats an in-text citation across all 7 **CiteVault** styles (`Harvard`, `Apa7`,
/// `Vancouver`, `Ieee`, `Chicago`, `Nature`, `Mla`).
#[must_use]
pub fn format_in_text(rec: &CiteVaultRecord, style: CiteVaultStyle, index_1based: usize) -> String {
    let first = rec
        .authors
        .first()
        .map(|a| a.family.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Anonymous");
    let year = if rec.year.is_empty() {
        "n.d."
    } else {
        rec.year.as_str()
    };
    match style {
        CiteVaultStyle::Ieee => format!("[{index_1based}]"),
        CiteVaultStyle::Vancouver | CiteVaultStyle::Nature => format!("({index_1based})"),
        CiteVaultStyle::Apa7 | CiteVaultStyle::Harvard => match rec.authors.len() {
            0 | 1 => format!("({first}, {year})"),
            2 => format!("({first} & {}, {year})", rec.authors[1].family),
            _ => format!("({first} et al., {year})"),
        },
        CiteVaultStyle::Chicago => match rec.authors.len() {
            0 | 1 => format!("({first} {year})"),
            2 => format!("({first} and {} {year})", rec.authors[1].family),
            _ => format!("({first} et al. {year})"),
        },
        CiteVaultStyle::Mla => {
            let page_suffix = if rec.pages.is_empty() {
                String::new()
            } else {
                format!(" {}", rec.pages)
            };
            match rec.authors.len() {
                0 | 1 => format!("({first}{page_suffix})"),
                2 => format!("({first} and {}{page_suffix})", rec.authors[1].family),
                _ => format!("({first} et al.{page_suffix})"),
            }
        }
    }
}

/// Formats a single complete bibliography reference entry in any of the 7 supported styles.
#[must_use]
pub fn format_reference(
    rec: &CiteVaultRecord,
    style: CiteVaultStyle,
    index_1based: usize,
) -> String {
    let year = if rec.year.is_empty() {
        "n.d."
    } else {
        rec.year.as_str()
    };
    let title = rec.title.trim().trim_end_matches('.');
    let journal = rec.journal.trim().trim_end_matches('.');
    let doi_url = if rec.doi.is_empty() {
        String::new()
    } else {
        format!("https://doi.org/{}", normalize_doi(&rec.doi))
    };

    match style {
        CiteVaultStyle::Harvard => {
            let authors = format_authors_harvard(&rec.authors);
            let mut out = format!("{authors} ({year}) '{title}'");
            if !journal.is_empty() {
                out.push_str(&format!(", *{journal}*"));
            }
            if !rec.volume.is_empty() {
                out.push_str(&format!(", {}", rec.volume));
                if !rec.issue.is_empty() {
                    out.push_str(&format!("({})", rec.issue));
                }
            }
            if !rec.pages.is_empty() {
                out.push_str(&format!(", pp. {}", rec.pages));
            }
            out.push('.');
            if !doi_url.is_empty() {
                out.push_str(&format!(" Available at: {doi_url}."));
            }
            out
        }
        CiteVaultStyle::Apa7 => {
            let authors = format_authors_apa7(&rec.authors);
            let mut out = format!("{authors} ({year}). {title}.");
            if !journal.is_empty() {
                out.push_str(&format!(" *{journal}*"));
                if !rec.volume.is_empty() {
                    out.push_str(&format!(", *{}*", rec.volume));
                    if !rec.issue.is_empty() {
                        out.push_str(&format!("({})", rec.issue));
                    }
                }
                if !rec.pages.is_empty() {
                    out.push_str(&format!(", {}", rec.pages));
                }
                out.push('.');
            }
            if !doi_url.is_empty() {
                out.push_str(&format!(" {doi_url}"));
            }
            out
        }
        CiteVaultStyle::Vancouver => {
            let authors = format_authors_vancouver(&rec.authors);
            let mut out = format!("{index_1based}. {authors}. {title}.");
            if !journal.is_empty() {
                out.push_str(&format!(" {journal}. {year}"));
                if !rec.volume.is_empty() {
                    out.push_str(&format!(";{}", rec.volume));
                    if !rec.issue.is_empty() {
                        out.push_str(&format!("({})", rec.issue));
                    }
                }
                if !rec.pages.is_empty() {
                    out.push_str(&format!(":{}", rec.pages));
                }
                out.push('.');
            } else {
                out.push_str(&format!(" {year}."));
            }
            if !rec.doi.is_empty() {
                out.push_str(&format!(" doi:{}.", normalize_doi(&rec.doi)));
            }
            out
        }
        CiteVaultStyle::Ieee => {
            let authors = format_authors_ieee(&rec.authors);
            let mut out = format!("[{index_1based}] {authors}, \"{title},\"");
            if !journal.is_empty() {
                out.push_str(&format!(" *{journal}*"));
            }
            if !rec.volume.is_empty() {
                out.push_str(&format!(", vol. {}", rec.volume));
            }
            if !rec.issue.is_empty() {
                out.push_str(&format!(", no. {}", rec.issue));
            }
            if !rec.pages.is_empty() {
                out.push_str(&format!(", pp. {}", rec.pages));
            }
            out.push_str(&format!(", {year}."));
            if !rec.doi.is_empty() {
                out.push_str(&format!(" doi: {}.", normalize_doi(&rec.doi)));
            }
            out
        }
        CiteVaultStyle::Chicago => {
            let authors = format_authors_chicago(&rec.authors);
            let mut out = format!("{authors}. {year}. \"{title}.\"");
            if !journal.is_empty() {
                out.push_str(&format!(" *{journal}*"));
                if !rec.volume.is_empty() {
                    out.push_str(&format!(" {}", rec.volume));
                    if !rec.issue.is_empty() {
                        out.push_str(&format!(", no. {}", rec.issue));
                    }
                }
                if !rec.pages.is_empty() {
                    out.push_str(&format!(": {}", rec.pages));
                }
                out.push('.');
            }
            if !doi_url.is_empty() {
                out.push_str(&format!(" {doi_url}."));
            }
            out
        }
        CiteVaultStyle::Nature => {
            let authors = format_authors_nature(&rec.authors);
            let mut out = format!("{index_1based}. {authors} {title}.");
            if !journal.is_empty() {
                out.push_str(&format!(" *{journal}*"));
            }
            if !rec.volume.is_empty() {
                out.push_str(&format!(" **{}**,", rec.volume));
            }
            if !rec.pages.is_empty() {
                out.push_str(&format!(" {}", rec.pages));
            }
            out.push_str(&format!(" ({year})."));
            if !doi_url.is_empty() {
                out.push_str(&format!(" {doi_url}"));
            }
            out
        }
        CiteVaultStyle::Mla => {
            let authors = format_authors_mla(&rec.authors);
            let mut out = format!("{authors}. \"{title}.\"");
            if !journal.is_empty() {
                out.push_str(&format!(" *{journal}*"));
            }
            if !rec.volume.is_empty() {
                out.push_str(&format!(", vol. {}", rec.volume));
            }
            if !rec.issue.is_empty() {
                out.push_str(&format!(", no. {}", rec.issue));
            }
            out.push_str(&format!(", {year}"));
            if !rec.pages.is_empty() {
                out.push_str(&format!(", pp. {}", rec.pages));
            }
            out.push('.');
            if !doi_url.is_empty() {
                out.push_str(&format!(" {doi_url}."));
            }
            out
        }
    }
}

/// Formats an entire bibliography, sorting alphabetically by first author + year for
/// author-date / MLA styles and preserving citation order for numeric styles.
#[must_use]
pub fn format_bibliography(records: &[CiteVaultRecord], style: CiteVaultStyle) -> Vec<String> {
    // Numeric styles (`Vancouver`, `Ieee`, `Nature`) preserve appearance order; author-date
    // and MLA styles sort deterministically by first-author surname, year, and title.
    let mut ordered: Vec<&CiteVaultRecord> = records.iter().collect();
    if !style.is_numeric() {
        ordered.sort_by(|a, b| {
            let af = a
                .authors
                .first()
                .map(|x| x.family.to_ascii_lowercase())
                .unwrap_or_default();
            let bf = b
                .authors
                .first()
                .map(|x| x.family.to_ascii_lowercase())
                .unwrap_or_default();
            af.cmp(&bf)
                .then_with(|| a.year.cmp(&b.year))
                .then_with(|| a.title.cmp(&b.title))
        });
    }
    ordered
        .iter()
        .enumerate()
        .map(|(i, rec)| format_reference(rec, style, i + 1))
        .collect()
}

fn format_authors_harvard(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous".into();
    }
    let fmt = |a: &AuthorName| {
        let init = a.initials_dotted();
        if init.is_empty() {
            a.family.clone()
        } else {
            format!("{}, {init}", a.family)
        }
    };
    match authors.len() {
        1 => fmt(&authors[0]),
        2 => format!("{} and {}", fmt(&authors[0]), fmt(&authors[1])),
        _ => {
            let head: Vec<String> = authors[..authors.len() - 1].iter().map(fmt).collect();
            format!(
                "{} and {}",
                head.join(", "),
                fmt(&authors[authors.len() - 1])
            )
        }
    }
}

fn format_authors_apa7(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous.".into();
    }
    let fmt = |a: &AuthorName| {
        let init = a.initials_dotted();
        if init.is_empty() {
            a.family.clone()
        } else {
            format!("{}, {init}", a.family)
        }
    };
    match authors.len() {
        1 => fmt(&authors[0]),
        2 => format!("{}, & {}", fmt(&authors[0]), fmt(&authors[1])),
        n if n <= 20 => {
            let head: Vec<String> = authors[..n - 1].iter().map(fmt).collect();
            format!("{}, & {}", head.join(", "), fmt(&authors[n - 1]))
        }
        n => {
            let head: Vec<String> = authors[..19].iter().map(fmt).collect();
            format!("{}, ... {}", head.join(", "), fmt(&authors[n - 1]))
        }
    }
}

fn format_authors_vancouver(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous".into();
    }
    let fmt = |a: &AuthorName| {
        let init = a.initials_compact();
        if init.is_empty() {
            a.family.clone()
        } else {
            format!("{} {init}", a.family)
        }
    };
    if authors.len() <= 6 {
        authors.iter().map(fmt).collect::<Vec<_>>().join(", ")
    } else {
        let head: Vec<String> = authors[..6].iter().map(fmt).collect();
        format!("{}, et al", head.join(", "))
    }
}

fn format_authors_ieee(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous".into();
    }
    let fmt = |a: &AuthorName| {
        let init = a.initials_dotted();
        if init.is_empty() {
            a.family.clone()
        } else {
            format!("{init} {}", a.family)
        }
    };
    match authors.len() {
        1 => fmt(&authors[0]),
        2 => format!("{} and {}", fmt(&authors[0]), fmt(&authors[1])),
        n if n <= 6 => {
            let head: Vec<String> = authors[..n - 1].iter().map(fmt).collect();
            format!("{}, and {}", head.join(", "), fmt(&authors[n - 1]))
        }
        _ => format!("{} et al.", fmt(&authors[0])),
    }
}

fn format_authors_chicago(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous".into();
    }
    match authors.len() {
        1 => authors[0].family_given(),
        2 => format!(
            "{}, and {}",
            authors[0].family_given(),
            authors[1].given_family()
        ),
        n => {
            let mut parts = vec![authors[0].family_given()];
            for a in &authors[1..n - 1] {
                parts.push(a.given_family());
            }
            format!(
                "{}, and {}",
                parts.join(", "),
                authors[n - 1].given_family()
            )
        }
    }
}

fn format_authors_nature(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous.".into();
    }
    let fmt = |a: &AuthorName| {
        let init = a.initials_dotted();
        if init.is_empty() {
            a.family.clone()
        } else {
            format!("{}, {init}", a.family)
        }
    };
    if authors.len() > 5 {
        format!("{} et al.", fmt(&authors[0]))
    } else if authors.len() == 1 {
        fmt(&authors[0])
    } else {
        let head: Vec<String> = authors[..authors.len() - 1].iter().map(fmt).collect();
        format!("{} & {}", head.join(", "), fmt(&authors[authors.len() - 1]))
    }
}

fn format_authors_mla(authors: &[AuthorName]) -> String {
    if authors.is_empty() {
        return "Anonymous".into();
    }
    match authors.len() {
        1 => authors[0].family_given(),
        2 => format!(
            "{}, and {}",
            authors[0].family_given(),
            authors[1].given_family()
        ),
        _ => format!("{}, et al", authors[0].family_given()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sqlite_path(tag: &str) -> PathBuf {
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "heyho_citevault_test_{tag}_{}_{seq}.sqlite",
            std::process::id()
        ))
    }

    fn exec_sqlite_seed(db_path: &Path, sql: &str) -> bool {
        match Command::new("sqlite3").arg(db_path).arg(sql).status() {
            Ok(status) => {
                assert!(status.success(), "sqlite3 seed failed");
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => panic!("failed to execute sqlite3 CLI for snapshot test: {e}"),
        }
    }

    #[test]
    fn zotero_v7_snapshot_importer_extracts_records_without_touching_live_db() {
        let db = temp_sqlite_path("zotero");
        let _ = fs::remove_file(&db);
        if !exec_sqlite_seed(
            &db,
            "CREATE TABLE itemTypes(itemTypeID INT, typeName TEXT); \
             CREATE TABLE items(itemID INT, itemTypeID INT, key TEXT); \
             CREATE TABLE deletedItems(itemID INT); \
             CREATE TABLE fields(fieldID INT, fieldName TEXT); \
             CREATE TABLE itemDataValues(valueID INT, value TEXT); \
             CREATE TABLE itemData(itemID INT, fieldID INT, valueID INT); \
             CREATE TABLE creators(creatorID INT, firstName TEXT, lastName TEXT); \
             CREATE TABLE itemCreators(itemID INT, creatorID INT, orderIndex INT); \
             INSERT INTO itemTypes VALUES (1, 'journalArticle'), (2, 'attachment'); \
             INSERT INTO items VALUES (10, 1, 'ZK10'), (11, 2, 'ZK11'), (12, 1, 'ZK12'); \
             INSERT INTO deletedItems VALUES (12); \
             INSERT INTO fields VALUES (1,'title'),(2,'publicationTitle'),(3,'date'),(4,'volume'),(5,'issue'),(6,'pages'),(7,'DOI'),(8,'extra'); \
             INSERT INTO itemDataValues VALUES \
               (1,'Ensemble Copy Number Variant Detection in Clinical Exomes'), \
               (2,'Bioinformatics'), (3,'2026-03-15'), (4,'42'), (5,'3'), (6,'101-112'), \
               (7,'https://doi.org/10.1093/bioinformatics/btz001'), (8,'PMID: 39123456'); \
             INSERT INTO itemData VALUES (10,1,1),(10,2,2),(10,3,3),(10,4,4),(10,5,5),(10,6,6),(10,7,7),(10,8,8); \
             INSERT INTO creators VALUES (1,'Yonatan Ariel','Wolberg'),(2,'Zane','Lombard'); \
             INSERT INTO itemCreators VALUES (10,1,0),(10,2,1);",
        ) {
            return;
        }

        let before_bytes = fs::read(&db).unwrap();
        let importer = CiteVaultImporter::default();
        let (kind, records) = importer.import_sqlite_auto(&db).unwrap();
        let after_bytes = fs::read(&db).unwrap();

        assert_eq!(kind, LibrarySourceKind::ZoteroSqlite);
        assert_eq!(
            before_bytes, after_bytes,
            "live source DB must remain bit-identical"
        );
        assert_eq!(
            records.len(),
            1,
            "attachment & deleted items must be excluded"
        );
        assert_eq!(records[0].doi, "10.1093/bioinformatics/btz001");
        assert_eq!(records[0].pmid, "39123456");
        assert_eq!(records[0].year, "2026");
        assert_eq!(records[0].authors.len(), 2);

        let _ = fs::remove_file(&db);
    }

    #[test]
    fn mendeley_sqlite_snapshot_importer_and_header_validation_work() {
        let importer = CiteVaultImporter::default();
        // Invalid header rejection check runs unconditionally even without external sqlite3 CLI.
        let fake_db = temp_sqlite_path("invalid");
        fs::write(&fake_db, b"NOT_A_SQLITE_FILE_AT_ALL").unwrap();
        assert!(importer.import_sqlite_auto(&fake_db).is_err());
        let _ = fs::remove_file(&fake_db);

        let db = temp_sqlite_path("mendeley");
        let _ = fs::remove_file(&db);
        if !exec_sqlite_seed(
            &db,
            "CREATE TABLE Documents(id INT, citationKey TEXT, type TEXT, title TEXT, publication TEXT, year TEXT, volume TEXT, issue TEXT, pages TEXT, doi TEXT, pmid TEXT, publisher TEXT, abstract TEXT, deletionPending TEXT); \
             CREATE TABLE DocumentContributors(documentId INT, contribution TEXT, firstNames TEXT, lastName TEXT); \
             INSERT INTO Documents VALUES (1, 'smith2025cnv', 'JournalArticle', 'Rare Exonic Deletions', 'Genome Medicine', '2025', '17', '2', '45-58', '10.1186/s13073-025-0001', '38990011', 'BMC', 'Summary', 'false'); \
             INSERT INTO Documents VALUES (2, 'trashed', 'JournalArticle', 'Deleted Entry', 'J', '2020', '', '', '', '', '', '', '', 'true'); \
             INSERT INTO DocumentContributors VALUES (1, 'DocumentAuthor', 'Alice', 'Smith');",
        ) {
            return;
        }

        let (kind, records) = importer.import_sqlite_auto(&db).unwrap();
        assert_eq!(kind, LibrarySourceKind::MendeleySqlite);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key, "smith2025cnv");
        assert_eq!(records[0].pmid, "38990011");

        let _ = fs::remove_file(&db);
    }

    #[test]
    fn deduplication_merges_by_doi_pmid_and_title_year_and_formats_all_seven_styles() {
        let bib = r#"
@article{k1,
  author = {Wolberg, Yonatan Ariel and Lombard, Zane and Hazelhurst, Scott},
  title = {Multi-Caller Exome CNV Prioritisation},
  journal = {Bioinformatics},
  year = {2026},
  volume = {42},
  number = {5},
  pages = {210-222},
  doi = {https://doi.org/10.1093/bioinformatics/btz999}
}
@article{k2_dup_doi,
  author = {Wolberg, Yonatan Ariel},
  title = {Multi-Caller Exome CNV Prioritisation},
  year = {2026},
  doi = {10.1093/bioinformatics/btz999},
  pmid = {39991122}
}
@article{k3_dup_pmid,
  author = {Wolberg, Y. A.},
  title = {Different Punctuation Title},
  year = {2026},
  pmid = {39991122},
  abstract = {Complete enriched abstract text.}
}
@article{k4_distinct,
  author = {Doe, Jane and Roe, Richard},
  title = {Benchmarking Structural Variants},
  journal = {Nature Genetics},
  year = {2024},
  volume = {56},
  pages = {12-24},
  doi = {10.1038/s41588-024-0001}
}
"#;
        let imported = import_bibtex_str(bib);
        assert_eq!(imported.len(), 4);

        let dedup = deduplicate_records(&imported);
        assert_eq!(dedup.unique_records.len(), 2);
        assert_eq!(dedup.merged_duplicates.len(), 2);
        let merged_rec = dedup
            .unique_records
            .iter()
            .find(|r| r.doi == "10.1093/bioinformatics/btz999")
            .unwrap();
        assert_eq!(merged_rec.pmid, "39991122");
        assert_eq!(merged_rec.abstract_text, "Complete enriched abstract text.");
        assert_eq!(merged_rec.authors.len(), 3);

        assert_eq!(CiteVaultStyle::ALL.len(), 7);
        for style in CiteVaultStyle::ALL {
            assert_eq!(CiteVaultStyle::parse(style.as_str()).unwrap(), style);
            let refs = format_bibliography(&dedup.unique_records, style);
            assert_eq!(refs.len(), 2);
            let in_text = format_in_text(merged_rec, style, 1);
            assert!(!in_text.is_empty());
        }
        let mla = format_reference(merged_rec, CiteVaultStyle::Mla, 1);
        assert!(mla.contains("vol. 42"));
        assert!(mla.contains("no. 5"));
        assert!(mla.contains("pp. 210-222"));

        let ieee = format_reference(merged_rec, CiteVaultStyle::Ieee, 1);
        assert!(ieee.starts_with("[1] "));
        assert!(ieee.contains("vol. 42"));
    }
}
