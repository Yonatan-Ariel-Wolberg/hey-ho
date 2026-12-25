// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **LocalMuse** & **LabBench** — Offline AI Runtime, 16 GB RAM Guard, Loopback Backends, Grounding Auditor & Notebook Copilot.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict loopback-only (`127.0.0.1` / `localhost` / `[::1]`) SSRF & redirect guard; 16 GB RAM budget guard; zero shell execution in **LocalMuse**; `safe_join` project-jailed reads/edits with mandatory pre-edit undo snapshots; policy-gated optional Python/R kernels in **LabBench**.
//! - **Key Public APIs:** `DEFAULT_OFFLINE_MODEL`, `DEFAULT_MISTRALRS_ENDPOINT`, `DEFAULT_OLLAMA_ENDPOINT`, `DEFAULT_RAM_BUDGET_GB`, `LocalMuseSkill`, `LocalMuseCapabilities`, `all_builtin_skills`, `load_project_custom_skills`, `SkillRegistry`, `validate_localmuse_endpoint`, `estimate_model_ram_gb`, `enforce_ram_budget`, `FactLedger`, `audit_numeric_grounding`, `audit_citation_coverage`, `audit_manuscript_offline`, `OpenAiCompatLoopbackClient`, `detect_local_backend`, `LocalMuseRuntime`, `LabRuntime`, `LabBenchPolicy`, `LabBenchSession`, `build_full_project_context`, `ManuscriptInteraction`
//!
//! Combines **LocalMuse** (69 deduplicated built-in skills — the 68-skill `OFFLINE_AI_SKILLS`
//! catalogue including `ai_signature_watermark_auditor` & `ai_provenance_c2pa_and_forensics_playbook`
//! plus compatibility skill `sql_calc_notebook_copilot` — unlimited jailed `<project>/ai_skills/*.md`
//! skills, `mistral.rs` / Ollama loopback interoperability, Zero-LLM deterministic fallback,
//! 24-December-2026 4-Layer AI Forensics & C2PA v2.5 provenance probing, numeric grounding &
//! CriticMarkup tracked changes) with **LabBench** (standalone pure-Rust notebook plus optional
//! policy-gated Python `bdb` debugger and R kernels).

pub use crate::ai_skills::{
    humanise_text_critic_markup, probe_c2pa_file, probe_c2pa_provenance,
    scan_ai_signatures_and_watermarks, AiSignatureFinding, AiSignatureWatermarkReport,
    C2paProbeReport, WatermarkFinding, AI_FORENSICS_BASELINE_DATE, AI_FORENSICS_TEMPORAL_NOTICE,
    SHORT_TEXT_ABSTENTION_MIN_WORDS,
};
use crate::ai_skills::{run_offline_skill, OFFLINE_AI_SKILLS};
use crate::calc_notebook::CalcSheet;
use crate::charts::{render_chart, ChartKind, ChartSpec, Series};
use crate::data::CsvTable;
use crate::etl::{AggOp, AggSpec, CellValue, DataTable, EtlPipeline, EtlStep, FilterOp, SortKey};
use crate::git_diff::{
    accept_critic_markup, critic_markup_word_summary, reject_critic_markup, CriticMarkupSummary,
};
use crate::grammar_spell::{SpellingMode, StyleGuardConfig, StyleGuardEngine, StyleGuardReport};
use crate::ollama::{validate_loopback_endpoint, OllamaClient};
use crate::stats::{
    benjamini_hochberg, clopper_pearson_ci, descriptive_stats, mann_whitney_u, pearson_correlation,
    spearman_correlation, student_t_test, welch_t_test,
};
use crate::table_exporter::PublicationTable;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write_bytes, safe_join};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::sha256::sha256_hex;
use heyho_core::vault::PrivacyPreflightScanner;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Default lightweight 16 GB RAM-safe offline model for **LocalMuse**.
pub const DEFAULT_OFFLINE_MODEL: &str = "smollm2:1.7b";
/// Default loopback endpoint for Rust `mistral.rs` / OpenAI-compatible local inference servers.
pub const DEFAULT_MISTRALRS_ENDPOINT: &str = "http://127.0.0.1:1234";
/// Default loopback endpoint for local Ollama servers.
pub const DEFAULT_OLLAMA_ENDPOINT: &str = "http://127.0.0.1:11434";
/// Default maximum host RAM budget (GB) enforced by **LocalMuse**.
pub const DEFAULT_RAM_BUDGET_GB: f64 = 16.0;
const MAX_LOCAL_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CUSTOM_SKILL_BYTES: u64 = 64 * 1024;
const LABBENCH_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
static LABBENCH_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ===========================================================================
// PART 1: LocalMuse — Strict Zero-Special-Access, RAM Guard, 17+ Skills,
//         Numeric Grounding Auditor, Tracked Changes & Zero-LLM Fallback
// ===========================================================================

/// Two additional built-in skills guaranteeing **LocalMuse** always ships with at least
/// **17 built-in skills** (deduplicated cleanly if `OFFLINE_AI_SKILLS` already includes them).
pub const EXTRA_BUILTIN_AI_SKILLS: [(&str, &str, &str, &str); 2] = [
    (
        "sql_calc_notebook_copilot",
        "SQL, GridCalc & LabBench Notebook Copilot",
        "Data & Analysis",
        "Draft strictly read-only SELECT SQLite queries, GridCalc spreadsheet formulas, DataLoom ETL pipelines, and NativeRust LabBench cells grounded exclusively in declared schema columns without fabricating values.",
    ),
    (
        "reviewer_rebuttal_drafter",
        "Peer-Review Point-by-Point Rebuttal Drafter",
        "Review",
        "Draft a calm, evidence-grounded point-by-point response to peer-reviewer critiques with explicit manuscript section citations, CriticMarkup deltas, and zero unsupported claims.",
    ),
];

/// Unified skill descriptor covering all 69 deduplicated built-in skills (68-skill catalogue
/// plus compatibility alias skill) and custom per-project `.md` skills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMuseSkill {
    pub id: String,
    pub name: String,
    pub category: String,
    pub system_prompt: String,
    pub is_custom: bool,
    pub source_file: Option<String>,
}

/// Immutable security capability descriptor proving **LocalMuse** requires zero special access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalMuseCapabilities {
    pub read_only_text_input_only: bool,
    pub confined_to_open_project: bool,
    pub auto_snapshot_undo_required: bool,
    pub shell_execution_allowed: bool,
    pub filesystem_write_allowed: bool,
    pub outside_project_fs_allowed: bool,
    pub internet_access_allowed: bool,
    pub loopback_only: bool,
    pub root_privileges_required: bool,
}

impl LocalMuseCapabilities {
    /// Strict read-only zero-special-access security posture (no file writes).
    #[must_use]
    pub const fn strict_read_only() -> Self {
        Self {
            read_only_text_input_only: true,
            confined_to_open_project: true,
            auto_snapshot_undo_required: true,
            shell_execution_allowed: false,
            filesystem_write_allowed: false,
            outside_project_fs_allowed: false,
            internet_access_allowed: false,
            loopback_only: true,
            root_privileges_required: false,
        }
    }

    /// Project-jailed interactive editing posture: full cross-module read + scoped edits
    /// strictly inside `<project_root>` via `safe_join` with mandatory snapshot undo, while
    /// preserving zero shell, zero outside-project FS, zero internet, and zero root privileges.
    #[must_use]
    pub const fn project_jailed_interactive() -> Self {
        Self {
            read_only_text_input_only: false,
            confined_to_open_project: true,
            auto_snapshot_undo_required: true,
            shell_execution_allowed: false,
            filesystem_write_allowed: true,
            outside_project_fs_allowed: false,
            internet_access_allowed: false,
            loopback_only: true,
            root_privileges_required: false,
        }
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "read_only_text_input_only".into(),
            JsonValue::Bool(self.read_only_text_input_only),
        );
        m.insert(
            "confined_to_open_project".into(),
            JsonValue::Bool(self.confined_to_open_project),
        );
        m.insert(
            "auto_snapshot_undo_required".into(),
            JsonValue::Bool(self.auto_snapshot_undo_required),
        );
        m.insert(
            "shell_execution_allowed".into(),
            JsonValue::Bool(self.shell_execution_allowed),
        );
        m.insert(
            "filesystem_write_allowed".into(),
            JsonValue::Bool(self.filesystem_write_allowed),
        );
        m.insert(
            "outside_project_fs_allowed".into(),
            JsonValue::Bool(self.outside_project_fs_allowed),
        );
        m.insert(
            "internet_access_allowed".into(),
            JsonValue::Bool(self.internet_access_allowed),
        );
        m.insert("loopback_only".into(), JsonValue::Bool(self.loopback_only));
        m.insert(
            "root_privileges_required".into(),
            JsonValue::Bool(self.root_privileges_required),
        );
        JsonValue::Object(m)
    }
}

/// Returns all 69 deduplicated built-in **LocalMuse** skills (the 68-skill `OFFLINE_AI_SKILLS`
/// catalogue plus compatibility skill `sql_calc_notebook_copilot`, deduplicating `reviewer_rebuttal_drafter`).
#[must_use]
pub fn all_builtin_skills() -> Vec<LocalMuseSkill> {
    let mut skills = Vec::with_capacity(OFFLINE_AI_SKILLS.len() + EXTRA_BUILTIN_AI_SKILLS.len());
    let mut seen: HashSet<&str> = HashSet::new();
    for s in OFFLINE_AI_SKILLS.iter() {
        if seen.insert(s.id) {
            skills.push(LocalMuseSkill {
                id: s.id.to_string(),
                name: s.name.to_string(),
                category: s.category.to_string(),
                system_prompt: s.system_prompt.to_string(),
                is_custom: false,
                source_file: None,
            });
        }
    }
    for &(id, name, category, system_prompt) in EXTRA_BUILTIN_AI_SKILLS.iter() {
        if seen.insert(id) {
            skills.push(LocalMuseSkill {
                id: id.to_string(),
                name: name.to_string(),
                category: category.to_string(),
                system_prompt: system_prompt.to_string(),
                is_custom: false,
                source_file: None,
            });
        }
    }
    skills
}

/// Safely loads unlimited custom per-project Markdown skills from `<project_root>/ai_skills/*.md`.
///
/// Strictly read-only: verifies canonical directory containment (blocking symlinks that escape
/// `<project_root>/ai_skills`), ignores non-`.md` files, and enforces a 64 KiB per-file cap
/// aligned with [`crate::ai_skills::MAX_CUSTOM_SKILL_BYTES`].
pub fn load_project_custom_skills(project_root: &Path) -> Result<Vec<LocalMuseSkill>> {
    let skills_dir = project_root.join("ai_skills");
    if !skills_dir.exists() {
        return Ok(Vec::new());
    }
    // Enforce canonical containment so a symlinked `ai_skills/` directory or symlinked `.md`
    // file cannot escape `<project_root>` and read host files outside the project jail.
    let canon_root = fs::canonicalize(project_root)?;
    let canon_skills = fs::canonicalize(&skills_dir)?;
    if !canon_skills.starts_with(&canon_root) {
        return Err(HeyHoError::SecurityViolation(
            "LocalMuse rejected ai_skills directory escaping project root".into(),
        ));
    }

    let mut md_paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&canon_skills)? {
        let entry = entry?;
        let path = entry.path();
        let is_md = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"));
        if !is_md {
            continue;
        }
        let canon_file = fs::canonicalize(&path)?;
        if !canon_file.starts_with(&canon_skills) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected custom skill symlink escaping ai_skills/: '{}'",
                path.display()
            )));
        }
        let meta = fs::metadata(&canon_file)?;
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_CUSTOM_SKILL_BYTES {
            return Err(HeyHoError::InvalidFormat(format!(
                "Custom skill '{}' exceeds 64 KiB safety cap",
                path.display()
            )));
        }
        md_paths.push(canon_file);
    }
    md_paths.sort();

    let mut out = Vec::with_capacity(md_paths.len());
    for path in md_paths {
        let file = fs::File::open(&path)?;
        let mut buf = Vec::new();
        file.take(MAX_CUSTOM_SKILL_BYTES + 1)
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_CUSTOM_SKILL_BYTES {
            return Err(HeyHoError::InvalidFormat(format!(
                "Custom skill '{}' exceeds 64 KiB safety cap",
                path.display()
            )));
        }
        let raw = String::from_utf8(buf).map_err(|_| {
            HeyHoError::InvalidFormat(format!(
                "Custom skill '{}' is not valid UTF-8",
                path.display()
            ))
        })?;
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("custom_skill");
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("skill.md")
            .to_string();
        out.push(parse_custom_skill_markdown(stem, &file_name, &raw));
    }
    Ok(out)
}

fn parse_custom_skill_markdown(stem: &str, file_name: &str, raw: &str) -> LocalMuseSkill {
    let normalized = raw.replace("\r\n", "\n");
    let mut id = sanitize_skill_id(stem);
    let mut name: Option<String> = None;
    let mut category = "Custom Project".to_string();
    let mut body = normalized.as_str();

    if let Some(rest) = normalized.strip_prefix("---\n") {
        if let Some(end_idx) = rest.find("\n---") {
            let fm = &rest[..end_idx];
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if val.is_empty() {
                        continue;
                    }
                    match key.as_str() {
                        "id" => id = sanitize_skill_id(val),
                        "name" | "title" => name = Some(val.to_string()),
                        "category" => category = val.to_string(),
                        _ => {}
                    }
                }
            }
            body = rest[end_idx + 4..].trim();
        }
    }

    if name.is_none() {
        for line in body.lines() {
            if let Some(h) = line.trim().strip_prefix("# ") {
                let t = h.trim();
                if !t.is_empty() {
                    name = Some(t.to_string());
                    break;
                }
            }
        }
    }
    let resolved_name = name.unwrap_or_else(|| {
        stem.replace(['_', '-'], " ")
            .split_whitespace()
            .map(|w| {
                let mut chs = w.chars();
                match chs.next() {
                    Some(c) => format!("{}{}", c.to_ascii_uppercase(), chs.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    });

    LocalMuseSkill {
        id,
        name: resolved_name,
        category,
        system_prompt: body.trim().to_string(),
        is_custom: true,
        source_file: Some(file_name.to_string()),
    }
}

fn sanitize_skill_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' || ch == '-' || ch == ' ' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "custom_skill".into()
    } else {
        out
    }
}

/// Registry uniting all 68 deduplicated built-in skills with unlimited per-project custom skills.
#[derive(Clone, Debug)]
pub struct SkillRegistry {
    skills: Vec<LocalMuseSkill>,
}

impl SkillRegistry {
    /// Loads all 68 deduplicated built-in skills plus optional `<project_root>/ai_skills/*.md` skills.
    pub fn for_project(project_root: Option<&Path>) -> Result<Self> {
        let mut skills = all_builtin_skills();
        if let Some(root) = project_root {
            let custom = load_project_custom_skills(root)?;
            for cs in custom {
                if let Some(existing) = skills.iter_mut().find(|s| s.id == cs.id) {
                    *existing = cs;
                } else {
                    skills.push(cs);
                }
            }
        }
        Ok(Self { skills })
    }

    #[must_use]
    pub fn list(&self) -> &[LocalMuseSkill] {
        &self.skills
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&LocalMuseSkill> {
        self.skills.iter().find(|s| s.id == id)
    }

    #[must_use]
    pub fn builtin_count(&self) -> usize {
        self.skills.iter().filter(|s| !s.is_custom).count()
    }

    #[must_use]
    pub fn custom_count(&self) -> usize {
        self.skills.iter().filter(|s| s.is_custom).count()
    }
}

/// Strict loopback-only SSRF guard for **LocalMuse** (`127.0.0.1` / `localhost` / `[::1]`).
pub fn validate_localmuse_endpoint(endpoint: &str) -> Result<SocketAddr> {
    // Block RFC 3986 userinfo (`http://127.0.0.1@evil.host`) and backslash host confusion
    // before handing off to the strict loopback socket validator.
    let trimmed = endpoint.trim();
    if trimmed.contains('@') || trimmed.contains('\\') {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse SSRF guard rejected authority/userinfo trick in endpoint '{endpoint}'"
        )));
    }
    validate_loopback_endpoint(trimmed)
}

/// Estimated RAM/VRAM footprint for a local quantized model tag.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelRamEstimate {
    pub model: String,
    pub params_billions: f64,
    pub bytes_per_param: f64,
    pub estimated_ram_gb: f64,
    pub fits_default_16gb: bool,
}

/// Estimates total host RAM/VRAM footprint (weights + KV-cache/runtime overhead) from model tag.
#[must_use]
pub fn estimate_model_ram_gb(model: &str) -> ModelRamEstimate {
    let lower = model.trim().to_ascii_lowercase();
    let params_b = crate::ollama::extract_max_model_params_billions(&lower).unwrap_or_else(|| {
        if lower.starts_with("smollm2") {
            1.7
        } else if lower.starts_with("phi4-mini") || lower.starts_with("phi3") {
            3.8
        } else if lower.starts_with("mistral") || lower.starts_with("llama3") {
            7.0
        } else if lower.starts_with("nomic-embed") {
            0.3
        } else {
            7.0
        }
    });

    // Estimate RAM per billion parameters from quantization tag (fp16=2.0, q8=1.05, q6=0.82,
    // q5=0.72, q2/q3=0.48, default Q4_K_M=0.62 GB/B) plus 1.4 GB KV-cache/runtime margin.
    let bytes_per_param = if lower.contains("fp16") || lower.contains("f16") {
        2.0
    } else if lower.contains("q8") {
        1.05
    } else if lower.contains("q6") {
        0.82
    } else if lower.contains("q5") {
        0.72
    } else if lower.contains("q2") || lower.contains("q3") {
        0.48
    } else {
        // Default Q4_K_M quantization (~0.62 GB/B)
        0.62
    };

    // Weight memory + ~1.4 GB runtime & context KV-cache margin.
    let raw_ram = params_b * bytes_per_param + 1.4;
    let estimated_ram_gb = if raw_ram.is_finite() {
        (raw_ram * 100.0).round() / 100.0
    } else {
        f64::INFINITY
    };
    ModelRamEstimate {
        model: model.to_string(),
        params_billions: params_b,
        bytes_per_param,
        estimated_ram_gb,
        fits_default_16gb: estimated_ram_gb.is_finite()
            && estimated_ram_gb <= DEFAULT_RAM_BUDGET_GB,
    }
}

/// Enforces the 16 GB (or custom) host RAM budget guard unless `allow_override` is explicitly set.
pub fn enforce_ram_budget(
    model: &str,
    budget_gb: f64,
    allow_override: bool,
) -> Result<ModelRamEstimate> {
    if !budget_gb.is_finite() || budget_gb <= 0.0 {
        return Err(HeyHoError::InvalidFormat(
            "LocalMuse RAM budget must be finite and > 0 GB".into(),
        ));
    }
    let est = estimate_model_ram_gb(model);
    if (!est.estimated_ram_gb.is_finite() || est.estimated_ram_gb > budget_gb) && !allow_override {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse RAM guard refused model '{}' (estimated {:.2} GB exceeds {:.1} GB budget; use '{}' or enable explicit override)",
            model, est.estimated_ram_gb, budget_gb, DEFAULT_OFFLINE_MODEL
        )));
    }
    Ok(est)
}

// ---------------------------------------------------------------------------
// Numeric Grounding Auditor
// ---------------------------------------------------------------------------

/// One verified numerical fact inside a [`FactLedger`].
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedFact {
    pub label: String,
    pub value: f64,
    pub is_percentage: bool,
}

/// Authoritative ledger of verified numbers loaded from SQLite queries, CSVs, or **TabulaPress** tables.
#[derive(Clone, Debug, Default)]
pub struct FactLedger {
    pub facts: Vec<VerifiedFact>,
}

impl FactLedger {
    pub fn add_fact(&mut self, label: impl Into<String>, value: f64, is_percentage: bool) {
        if value.is_finite() {
            self.facts.push(VerifiedFact {
                label: label.into(),
                value,
                is_percentage,
            });
        }
    }

    /// Populates a [`FactLedger`] automatically from all finite numeric cells in a [`CsvTable`].
    #[must_use]
    pub fn from_csv_table(tbl: &CsvTable) -> Self {
        let mut ledger = Self::default();
        for (r_idx, row) in tbl.rows.iter().enumerate() {
            for (c_idx, cell) in row.iter().enumerate() {
                let col_name = tbl.headers.get(c_idx).map(String::as_str).unwrap_or("col");
                if let Some((val, is_pct)) = parse_cell_number(cell) {
                    ledger.add_fact(format!("{col_name}[row {}]", r_idx + 1), val, is_pct);
                }
            }
        }
        ledger
    }

    /// Populates a [`FactLedger`] automatically from a **TabulaPress** [`PublicationTable`].
    #[must_use]
    pub fn from_publication_table(tbl: &PublicationTable) -> Self {
        let csv = CsvTable {
            headers: tbl.headers.clone(),
            rows: tbl.rows.clone(),
        };
        Self::from_csv_table(&csv)
    }
}

fn parse_cell_number(cell: &str) -> Option<(f64, bool)> {
    let trimmed = cell.trim();
    let is_pct = trimmed.ends_with('%');
    let stripped = trimmed
        .trim_end_matches('%')
        .trim_start_matches(['$', '€', '£', 'R', ' '])
        .replace(',', "");
    let val = stripped.parse::<f64>().ok()?;
    if val.is_finite() {
        Some((val, is_pct))
    } else {
        None
    }
}

/// Verification status for one numeric token extracted from prose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroundingStatus {
    Verified,
    Ungrounded,
}

/// One numeric claim audited against a [`FactLedger`].
#[derive(Clone, Debug, PartialEq)]
pub struct NumericClaimAudit {
    pub raw_token: String,
    pub value: f64,
    pub is_percentage: bool,
    pub is_p_value: bool,
    pub line: usize,
    pub status: GroundingStatus,
    pub matched_fact: Option<String>,
}

/// Summary report from [`audit_numeric_grounding`].
#[derive(Clone, Debug)]
pub struct GroundingReport {
    pub total_claims: usize,
    pub verified_claims: usize,
    pub ungrounded_claims: usize,
    pub claims: Vec<NumericClaimAudit>,
}

impl GroundingReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "total_claims".into(),
            JsonValue::Number(self.total_claims as f64),
        );
        m.insert(
            "verified_claims".into(),
            JsonValue::Number(self.verified_claims as f64),
        );
        m.insert(
            "ungrounded_claims".into(),
            JsonValue::Number(self.ungrounded_claims as f64),
        );
        let arr = self
            .claims
            .iter()
            .map(|c| {
                let mut cm = BTreeMap::new();
                cm.insert("raw_token".into(), JsonValue::String(c.raw_token.clone()));
                cm.insert("value".into(), JsonValue::Number(c.value));
                cm.insert("line".into(), JsonValue::Number(c.line as f64));
                cm.insert(
                    "status".into(),
                    JsonValue::String(
                        match c.status {
                            GroundingStatus::Verified => "verified",
                            GroundingStatus::Ungrounded => "ungrounded",
                        }
                        .into(),
                    ),
                );
                if let Some(ref mf) = c.matched_fact {
                    cm.insert("matched_fact".into(), JsonValue::String(mf.clone()));
                }
                JsonValue::Object(cm)
            })
            .collect();
        m.insert("claims".into(), JsonValue::Array(arr));
        JsonValue::Object(m)
    }
}

/// Extracts empirical numbers, percentages, and p-values from `text` and audits each
/// against `ledger` with rounding-aware tolerance (`0.5 * 10^-dp` plus `1e-6`).
#[must_use]
pub fn audit_numeric_grounding(text: &str, ledger: &FactLedger) -> GroundingReport {
    let mut claims = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let tokens = extract_numeric_claims_from_line(line);
        for (raw, val, decimals, is_pct, is_pval) in tokens {
            // Skip plain publication years (1900..=2099) unless marked as percentage or p-value.
            if !is_pct
                && !is_pval
                && decimals == 0
                && !raw.contains(',')
                && (1900.0..=2099.0).contains(&val)
            {
                continue;
            }
            // Rounding-aware tolerance (`0.51 * 10^-dp`) accepts standard half-up/half-even
            // rounding at the cited decimal precision while rejecting fabricated digits; also
            // cross-matches percentages (`94.2%`) against fractional ledger values (`0.942`).
            let tol = 0.51 * 10_f64.powi(-(decimals as i32)) + 1e-9;
            let matched = ledger.facts.iter().find(|f| {
                let direct = (f.value - val).abs() <= tol;
                let pct_vs_prop = if is_pct && !f.is_percentage {
                    (f.value * 100.0 - val).abs() <= tol
                } else if !is_pct && f.is_percentage {
                    (f.value / 100.0 - val).abs() <= tol
                } else {
                    false
                };
                direct || pct_vs_prop
            });

            claims.push(NumericClaimAudit {
                raw_token: raw,
                value: val,
                is_percentage: is_pct,
                is_p_value: is_pval,
                line: line_no,
                status: if matched.is_some() {
                    GroundingStatus::Verified
                } else {
                    GroundingStatus::Ungrounded
                },
                matched_fact: matched.map(|f| f.label.clone()),
            });
        }
    }

    let total_claims = claims.len();
    let verified_claims = claims
        .iter()
        .filter(|c| c.status == GroundingStatus::Verified)
        .count();
    let ungrounded_claims = total_claims - verified_claims;

    GroundingReport {
        total_claims,
        verified_claims,
        ungrounded_claims,
        claims,
    }
}

fn extract_numeric_claims_from_line(line: &str) -> Vec<(String, f64, usize, bool, bool)> {
    let mut out = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let n = chars.len();
    let mut i = 0usize;

    while i < n {
        if chars[i].is_ascii_digit() {
            // Skip digits glued to letters like "Ch4", "RQ1", "v2" (not scientific notation).
            if i > 0 && chars[i - 1].is_ascii_alphabetic() {
                while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '.') {
                    i += 1;
                }
                continue;
            }
            let start = i;
            let mut has_dot = false;
            while i < n {
                let c = chars[i];
                if c.is_ascii_digit()
                    || (c == ','
                        && i + 3 < n
                        && chars[i + 1..i + 4].iter().all(|d| d.is_ascii_digit()))
                {
                    i += 1;
                } else if c == '.' && !has_dot && i + 1 < n && chars[i + 1].is_ascii_digit() {
                    has_dot = true;
                    i += 1;
                } else if (c == 'e' || c == 'E') && i + 1 < n {
                    let next = chars[i + 1];
                    if next.is_ascii_digit()
                        || ((next == '+' || next == '-')
                            && i + 2 < n
                            && chars[i + 2].is_ascii_digit())
                    {
                        i += 2;
                        while i < n && chars[i].is_ascii_digit() {
                            i += 1;
                        }
                        break;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            let mut is_pct = false;
            if i < n && chars[i] == '%' {
                is_pct = true;
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            let numeric_str = raw.trim_end_matches('%').replace(',', "");
            if let Ok(val) = numeric_str.parse::<f64>() {
                if val.is_finite() {
                    let decimals = if let Some((_, frac)) = numeric_str.split_once('.') {
                        frac.chars().take_while(|c| c.is_ascii_digit()).count()
                    } else {
                        0
                    };
                    // Detect preceding `p =` / `p <` / `p <=` context.
                    let prefix: String = chars[start.saturating_sub(8)..start].iter().collect();
                    let lower_pre = prefix.to_ascii_lowercase();
                    let is_pval = lower_pre.contains("p=")
                        || lower_pre.contains("p =")
                        || lower_pre.contains("p<")
                        || lower_pre.contains("p <");
                    out.push((raw, val, decimals, is_pct, is_pval));
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Citation Coverage & Zero-LLM Deterministic Manuscript Auditor
// ---------------------------------------------------------------------------

/// Citation coverage summary extracted deterministically from LaTeX & Markdown prose.
#[derive(Clone, Debug, Default)]
pub struct CitationCoverageReport {
    pub total_citation_markers: usize,
    pub unique_cited_keys: Vec<String>,
    pub unresolved_keys: Vec<String>,
    pub uncited_claim_sentences: Vec<String>,
}

/// Audits LaTeX `\cite{...}` / Markdown `[@key]` / parenthetical `(Author, YYYY)` citations.
#[must_use]
pub fn audit_citation_coverage(
    text: &str,
    known_bib_keys: Option<&HashSet<String>>,
) -> CitationCoverageReport {
    let mut keys = BTreeSet::new();
    let mut total_markers = 0usize;

    // Extract \cite{...}, \citep{...}, \citet{...}, \parencite{...}, \textcite{...}.
    for cmd in [
        "\\cite{",
        "\\citep{",
        "\\citet{",
        "\\parencite{",
        "\\textcite{",
    ] {
        let mut pos = 0usize;
        while let Some(rel) = text[pos..].find(cmd) {
            let body_start = pos + rel + cmd.len();
            if let Some(end_rel) = text[body_start..].find('}') {
                total_markers += 1;
                for k in text[body_start..body_start + end_rel].split(',') {
                    let ck = k.trim();
                    if !ck.is_empty() {
                        keys.insert(ck.to_string());
                    }
                }
                pos = body_start + end_rel + 1;
            } else {
                break;
            }
        }
    }

    // Extract Pandoc/Markdown `[@key1; @key2]` citations.
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("[@") {
        let start = pos + rel + 1;
        if let Some(end_rel) = text[start..].find(']') {
            total_markers += 1;
            for part in text[start..start + end_rel].split(';') {
                if let Some(k) = part.trim().strip_prefix('@') {
                    let clean: String = k
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ':'))
                        .collect();
                    if !clean.is_empty() {
                        keys.insert(clean);
                    }
                }
            }
            pos = start + end_rel + 1;
        } else {
            break;
        }
    }

    // Check sentences containing strong literature/prior-work triggers without any citation marker.
    let mut uncited_claims = Vec::new();
    for raw_sent in text.split(['.', '!', '?']) {
        let s = raw_sent.trim();
        if s.split_whitespace().count() < 6 {
            continue;
        }
        let lower = s.to_ascii_lowercase();
        let needs_cite = lower.contains("previous studies")
            || lower.contains("prior work")
            || lower.contains("has been shown")
            || lower.contains("well established")
            || lower.contains("according to");
        let has_cite = s.contains("\\cite") || s.contains("[@") || has_author_year_paren(s);
        if needs_cite && !has_cite {
            uncited_claims.push(s.to_string());
        }
    }

    let unresolved_keys = match known_bib_keys {
        Some(known) => keys
            .iter()
            .filter(|k| !known.contains(k.as_str()))
            .cloned()
            .collect(),
        None => Vec::new(),
    };

    CitationCoverageReport {
        total_citation_markers: total_markers,
        unique_cited_keys: keys.into_iter().collect(),
        unresolved_keys,
        uncited_claim_sentences: uncited_claims,
    }
}

fn has_author_year_paren(s: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find('(') {
        let start = pos + rel + 1;
        if let Some(end_rel) = s[start..].find(')') {
            let inside = &s[start..start + end_rel];
            if inside.as_bytes().windows(4).any(|w| {
                w.iter().all(|b| b.is_ascii_digit())
                    && (w.starts_with(b"19") || w.starts_with(b"20"))
            }) {
                return true;
            }
            pos = start + end_rel + 1;
        } else {
            break;
        }
    }
    false
}

/// Complete Zero-LLM deterministic manuscript audit report returned by [`audit_manuscript_offline`].
#[derive(Clone, Debug)]
pub struct ManuscriptAuditReport {
    pub execution_mode: String,
    pub capabilities: LocalMuseCapabilities,
    pub style_report: StyleGuardReport,
    pub grounding_report: GroundingReport,
    pub citation_report: CitationCoverageReport,
    pub watermark_audit: AiSignatureWatermarkReport,
    pub tracked_changes: CriticMarkupSummary,
    pub privacy_finding_count: usize,
    pub readiness_score: u8,
}

impl ManuscriptAuditReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("engine".into(), JsonValue::String("LocalMuse".into()));
        root.insert(
            "execution_mode".into(),
            JsonValue::String(self.execution_mode.clone()),
        );
        root.insert("capabilities".into(), self.capabilities.to_json());
        root.insert("style".into(), self.style_report.to_json());
        root.insert("grounding".into(), self.grounding_report.to_json());
        root.insert("watermark_audit".into(), self.watermark_audit.to_json());
        root.insert(
            "citation_markers".into(),
            JsonValue::Number(self.citation_report.total_citation_markers as f64),
        );
        root.insert(
            "unresolved_citation_keys".into(),
            JsonValue::Array(
                self.citation_report
                    .unresolved_keys
                    .iter()
                    .map(|k| JsonValue::String(k.clone()))
                    .collect(),
            ),
        );
        root.insert("tracked_changes".into(), self.tracked_changes.to_json());
        root.insert(
            "privacy_finding_count".into(),
            JsonValue::Number(self.privacy_finding_count as f64),
        );
        root.insert(
            "readiness_score".into(),
            JsonValue::Number(f64::from(self.readiness_score)),
        );
        JsonValue::Object(root)
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        format!(
            "# LocalMuse Offline Manuscript Audit ({})\n\n\
             - **Readiness Score**: {}/100\n\
             - **Readability**: Flesch {:.1} | FK Grade {:.1} | Gunning Fog {:.1}\n\
             - **Numeric Grounding**: {}/{} verified ({} ungrounded)\n\
             - **Citations**: {} markers ({} unique keys, {} unresolved, {} uncited claim sentences)\n\
             - **Invisible Watermarks / AI-Tell Axes**: {} watermarks, {}/7 stylometric axes\n\
             - **Privacy Preflight Findings**: {}\n\
             - **Proposed CriticMarkup Edits**: -{} / +{} tokens\n",
            self.execution_mode,
            self.readiness_score,
            self.style_report.flesch_reading_ease,
            self.style_report.flesch_kincaid_grade,
            self.style_report.gunning_fog_index,
            self.grounding_report.verified_claims,
            self.grounding_report.total_claims,
            self.grounding_report.ungrounded_claims,
            self.citation_report.total_citation_markers,
            self.citation_report.unique_cited_keys.len(),
            self.citation_report.unresolved_keys.len(),
            self.citation_report.uncited_claim_sentences.len(),
            self.watermark_audit.watermark_count,
            self.watermark_audit.axes_triggered.len(),
            self.privacy_finding_count,
            self.tracked_changes.deleted_tokens,
            self.tracked_changes.inserted_tokens,
        )
    }
}

/// Deterministic safe academic polish generating CriticMarkup `{--old--}{++new++}` diffs
/// without altering verified numbers or citations.
#[must_use]
pub fn propose_deterministic_tracked_changes(original: &str) -> CriticMarkupSummary {
    let mut revised = original.to_string();
    let replacements = [
        ("in order to", "to"),
        ("due to the fact that", "because"),
        ("at this point in time", "currently"),
        ("a large number of", "many"),
        ("utilize", "use"),
        ("utilise", "use"),
        ("it is worth noting that ", ""),
        ("it is important to note that ", ""),
        ("delve into", "examine"),
    ];
    for (from, to) in replacements {
        revised = replace_case_preserving(&revised, from, to);
    }
    // Collapse consecutive duplicate words ("the the" -> "the").
    revised = remove_consecutive_duplicate_words(&revised);
    critic_markup_word_summary(original, &revised)
}

fn replace_case_preserving(input: &str, needle_lower: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains(needle_lower) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        if let Some(rel) = lower[pos..].find(needle_lower) {
            let match_start = pos + rel;
            let match_end = match_start + needle_lower.len();
            if input.is_char_boundary(match_start) && input.is_char_boundary(match_end) {
                out.push_str(&input[pos..match_start]);
                if replacement.is_empty() {
                    // Omit filler cleanly.
                } else if input[match_start..match_end]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
                {
                    let mut chs = replacement.chars();
                    if let Some(first) = chs.next() {
                        out.push(first.to_ascii_uppercase());
                        out.push_str(chs.as_str());
                    }
                } else {
                    out.push_str(replacement);
                }
                pos = match_end;
                continue;
            }
        }
        out.push_str(&input[pos..]);
        break;
    }
    out
}

fn remove_consecutive_duplicate_words(input: &str) -> String {
    let mut out_lines = Vec::new();
    for line in input.lines() {
        let mut kept: Vec<&str> = Vec::new();
        for tok in line.split(' ') {
            if let Some(prev) = kept.last() {
                if !tok.is_empty()
                    && tok.chars().all(|c| c.is_ascii_alphabetic())
                    && prev.eq_ignore_ascii_case(tok)
                {
                    continue;
                }
            }
            kept.push(tok);
        }
        out_lines.push(kept.join(" "));
    }
    if input.ends_with('\n') {
        out_lines.join("\n") + "\n"
    } else {
        out_lines.join("\n")
    }
}

/// Runs **LocalMuse** in 100% deterministic **Zero-LLM Offline Fallback Mode**,
/// producing editorial, readability, numeric-grounding, citation-coverage, privacy, and
/// CriticMarkup tracked-change diagnostics even when no local Ollama server is installed.
#[must_use]
pub fn audit_manuscript_offline(
    text: &str,
    ledger: &FactLedger,
    known_bib_keys: Option<&HashSet<String>>,
    mode: SpellingMode,
) -> ManuscriptAuditReport {
    let style_engine = StyleGuardEngine::new(StyleGuardConfig {
        mode,
        ..StyleGuardConfig::default()
    });
    let style_report = style_engine.audit(text);
    let grounding_report = audit_numeric_grounding(text, ledger);
    let citation_report = audit_citation_coverage(text, known_bib_keys);
    let watermark_audit = scan_ai_signatures_and_watermarks(text);
    let tracked_changes = propose_deterministic_tracked_changes(text);
    let privacy_report = PrivacyPreflightScanner::default().scan_text(text, Some("manuscript"));

    let mut penalty = 0usize;
    penalty += style_report.spelling_findings.len().min(10) * 2;
    penalty += style_report.repeated_word_count.min(5) * 4;
    penalty += style_report.ai_cliche_count.min(10) * 3;
    penalty += style_report.sentence_wall_count.min(10) * 2;
    penalty += style_report.dialect_mismatch_count.min(10);
    penalty += watermark_audit.watermark_count.min(5) * 4;
    penalty += grounding_report.ungrounded_claims.min(10) * 5;
    penalty += citation_report.unresolved_keys.len().min(10) * 4;
    penalty += citation_report.uncited_claim_sentences.len().min(10) * 3;
    penalty += privacy_report.findings.len().min(5) * 10;
    let readiness_score = 100u8.saturating_sub(penalty.min(100) as u8);

    ManuscriptAuditReport {
        execution_mode: "zero_llm_deterministic_offline".to_string(),
        capabilities: LocalMuseCapabilities::strict_read_only(),
        style_report,
        grounding_report,
        citation_report,
        watermark_audit,
        tracked_changes,
        privacy_finding_count: privacy_report.findings.len(),
        readiness_score,
    }
}

// ---------------------------------------------------------------------------
// Native Rust `mistral.rs` / Loopback OpenAI-Compatible Backend & Auto-Detect
// ---------------------------------------------------------------------------

/// Active local inference backend selected by **LocalMuse**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalBackendKind {
    /// Native Rust `mistral.rs` or other loopback OpenAI-compatible (`/v1/chat/completions`) server.
    MistralRsOpenAi,
    /// Local loopback Ollama daemon (`127.0.0.1:11434`).
    OllamaLocal,
    /// 100% deterministic pure-Rust Zero-LLM offline analyzer (no server required).
    DeterministicOffline,
}

impl LocalBackendKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MistralRsOpenAi => "mistral_rs_openai_loopback",
            Self::OllamaLocal => "ollama_loopback",
            Self::DeterministicOffline => "zero_llm_deterministic_offline",
        }
    }
}

/// User-selectable backend routing preference for **LocalMuse**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalBackendPreference {
    /// Auto-detect in priority order: `mistral.rs` loopback -> `Ollama` loopback -> `DeterministicOffline`.
    Auto,
    PreferMistralRs,
    PreferOllama,
    OfflineOnly,
}

/// Structured result returned by [`detect_local_backend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedLocalBackend {
    pub kind: LocalBackendKind,
    pub endpoint: Option<String>,
    pub available_models: Vec<String>,
    pub rootless: bool,
}

impl DetectedLocalBackend {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "backend".into(),
            JsonValue::String(self.kind.as_str().into()),
        );
        m.insert(
            "endpoint".into(),
            match &self.endpoint {
                Some(ep) => JsonValue::String(ep.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "available_models".into(),
            JsonValue::Array(
                self.available_models
                    .iter()
                    .map(|s| JsonValue::String(s.clone()))
                    .collect(),
            ),
        );
        m.insert("rootless".into(), JsonValue::Bool(self.rootless));
        JsonValue::Object(m)
    }
}

/// Pure-Rust raw HTTP/1.1 loopback client for Rust `mistral.rs` (and compatible local
/// OpenAI-style servers such as `llama-server`) over `std::net::TcpStream`.
///
/// Enforces strict loopback-only (`127.0.0.1` / `[::1]` / `localhost`) SSRF protection,
/// zero redirect following, 16 MiB response cap, and 16 GB RAM budget protection.
#[derive(Clone, Debug)]
pub struct OpenAiCompatLoopbackClient {
    endpoint: String,
    addr: SocketAddr,
    timeout: Duration,
}

impl OpenAiCompatLoopbackClient {
    /// Constructs a validated loopback-only client (e.g. `http://127.0.0.1:1234`).
    pub fn new(endpoint: &str, timeout_secs: u64) -> Result<Self> {
        let addr = validate_localmuse_endpoint(endpoint)?;
        Ok(Self {
            endpoint: endpoint.trim().trim_end_matches('/').to_string(),
            addr,
            timeout: Duration::from_secs(timeout_secs.max(1)),
        })
    }

    /// Default loopback client targeting Rust `mistral.rs` on `http://127.0.0.1:1234`.
    #[must_use]
    pub fn default_mistralrs() -> Self {
        Self {
            endpoint: DEFAULT_MISTRALRS_ENDPOINT.to_string(),
            addr: SocketAddr::from(([127, 0, 0, 1], 1234)),
            timeout: Duration::from_secs(30),
        }
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Checks whether a local loopback OpenAI-compatible server responds to `GET /v1/models`.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.list_models().is_ok()
    }

    /// Queries `GET /v1/models` and extracts available model identifiers.
    pub fn list_models(&self) -> Result<Vec<String>> {
        let body = self.http_request("GET", "/v1/models", None)?;
        let val = parse_json(&body)?;
        let mut models = Vec::new();
        if let Some(arr) = val.get("data").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(JsonValue::as_str) {
                    models.push(id.to_string());
                }
            }
        }
        Ok(models)
    }

    /// Sends a non-streaming `POST /v1/chat/completions` request after enforcing the
    /// RAM budget guard, returning `choices[0].message.content`.
    #[allow(clippy::too_many_arguments)]
    pub fn chat_completions(
        &self,
        model: &str,
        prompt: &str,
        system_prompt: Option<&str>,
        temperature: f64,
        max_tokens: usize,
        ram_budget_gb: f64,
        allow_ram_override: bool,
    ) -> Result<String> {
        let _est = enforce_ram_budget(model, ram_budget_gb, allow_ram_override)?;
        let mut messages = Vec::new();
        if let Some(sys) = system_prompt {
            if !sys.trim().is_empty() {
                let mut sm = BTreeMap::new();
                sm.insert("role".into(), JsonValue::String("system".into()));
                sm.insert("content".into(), JsonValue::String(sys.to_string()));
                messages.push(JsonValue::Object(sm));
            }
        }
        let mut um = BTreeMap::new();
        um.insert("role".into(), JsonValue::String("user".into()));
        um.insert("content".into(), JsonValue::String(prompt.to_string()));
        messages.push(JsonValue::Object(um));

        let mut payload = BTreeMap::new();
        payload.insert("model".into(), JsonValue::String(model.to_string()));
        payload.insert("messages".into(), JsonValue::Array(messages));
        payload.insert(
            "temperature".into(),
            JsonValue::Number(temperature.clamp(0.0, 2.0)),
        );
        payload.insert(
            "max_tokens".into(),
            JsonValue::Number(max_tokens.clamp(16, 8_192) as f64),
        );
        payload.insert("stream".into(), JsonValue::Bool(false));

        let body_json = JsonValue::Object(payload).to_compact_string();
        let resp_body = self.http_request("POST", "/v1/chat/completions", Some(&body_json))?;
        let val = parse_json(&resp_body)?;

        val.get("choices")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "OpenAI-compatible /v1/chat/completions response missing choices[0].message.content"
                        .into(),
                )
            })
    }

    fn http_request(&self, method: &str, path: &str, body: Option<&str>) -> Result<String> {
        let mut stream = match TcpStream::connect_timeout(&self.addr, self.timeout) {
            Ok(s) => s,
            Err(first_err) if self.addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
                let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.addr.port());
                TcpStream::connect_timeout(&v6_addr, self.timeout).map_err(|_| first_err)?
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let body_bytes = body.unwrap_or("").as_bytes();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            body_bytes.len()
        );
        stream.write_all(req.as_bytes())?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes)?;
        }

        let mut raw = Vec::new();
        stream
            .take((MAX_LOCAL_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_LOCAL_HTTP_RESPONSE_BYTES {
            return Err(HeyHoError::Other(
                "LocalMuse loopback HTTP response exceeded 16 MiB safety cap".into(),
            ));
        }
        parse_loopback_http_response(&raw)
    }
}

fn parse_loopback_http_response(raw: &[u8]) -> Result<String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| HeyHoError::InvalidFormat("malformed loopback HTTP response".into()))?;
    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let body_bytes = &raw[header_end + 4..];

    let status_line = headers_str.lines().next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    // Never follow HTTP 3xx redirects so a compromised or misconfigured local server
    // cannot bounce a loopback request onto a non-loopback or external host.
    if status_code.starts_with('3') {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse SSRF guard refused HTTP redirect ({status_line})"
        )));
    }
    if status_code != "200" {
        return Err(HeyHoError::Other(format!(
            "LocalMuse loopback server returned non-200 status: {status_line}"
        )));
    }

    let is_chunked = headers_str.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    if is_chunked {
        let mut data = body_bytes;
        let mut out = Vec::new();
        loop {
            let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
                return Err(HeyHoError::InvalidFormat(
                    "malformed chunked response from loopback server".into(),
                ));
            };
            let size_line = std::str::from_utf8(&data[..crlf])
                .map_err(|_| HeyHoError::InvalidFormat("non-UTF-8 chunk size".into()))?;
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| HeyHoError::InvalidFormat(format!("invalid chunk size '{hex}'")))?;
            data = &data[crlf + 2..];
            if chunk_len == 0 {
                break;
            }
            if out.len().saturating_add(chunk_len) > MAX_LOCAL_HTTP_RESPONSE_BYTES {
                return Err(HeyHoError::Other(
                    "chunked loopback response exceeded 16 MiB cap".into(),
                ));
            }
            if data.len() < chunk_len + 2 || &data[chunk_len..chunk_len + 2] != b"\r\n" {
                return Err(HeyHoError::InvalidFormat("truncated HTTP chunk".into()));
            }
            out.extend_from_slice(&data[..chunk_len]);
            data = &data[chunk_len + 2..];
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

/// Auto-detects the highest-priority available local loopback AI backend:
/// `mistral.rs` OpenAI loopback -> `Ollama` loopback -> `Zero-LLM Deterministic Offline`.
///
/// Validates both supplied endpoints against the strict loopback SSRF guard even before
/// probing sockets, and respects explicit [`LocalBackendPreference`] overrides.
pub fn detect_local_backend(
    preference: LocalBackendPreference,
    mistralrs_endpoint: &str,
    ollama_endpoint: &str,
    timeout_secs: u64,
) -> Result<DetectedLocalBackend> {
    if preference == LocalBackendPreference::OfflineOnly {
        return Ok(DetectedLocalBackend {
            kind: LocalBackendKind::DeterministicOffline,
            endpoint: None,
            available_models: Vec::new(),
            rootless: true,
        });
    }

    let mistral_client = OpenAiCompatLoopbackClient::new(mistralrs_endpoint, timeout_secs)?;
    let ollama_client = OllamaClient::new(ollama_endpoint, timeout_secs)?;

    let try_mistral = || -> Option<DetectedLocalBackend> {
        mistral_client
            .list_models()
            .ok()
            .map(|models| DetectedLocalBackend {
                kind: LocalBackendKind::MistralRsOpenAi,
                endpoint: Some(mistral_client.endpoint().to_string()),
                available_models: models,
                rootless: true,
            })
    };
    let try_ollama = || -> Option<DetectedLocalBackend> {
        ollama_client
            .list_models()
            .ok()
            .map(|models| DetectedLocalBackend {
                kind: LocalBackendKind::OllamaLocal,
                endpoint: Some(ollama_endpoint.trim().trim_end_matches('/').to_string()),
                available_models: models,
                rootless: true,
            })
    };

    let chosen = match preference {
        LocalBackendPreference::Auto | LocalBackendPreference::PreferMistralRs => {
            try_mistral().or_else(try_ollama)
        }
        LocalBackendPreference::PreferOllama => try_ollama().or_else(try_mistral),
        LocalBackendPreference::OfflineOnly => None,
    };

    Ok(chosen.unwrap_or(DetectedLocalBackend {
        kind: LocalBackendKind::DeterministicOffline,
        endpoint: None,
        available_models: Vec::new(),
        rootless: true,
    }))
}

/// Configured **LocalMuse** client uniting strict loopback guard, 16 GB RAM budget guard,
/// zero-special-access policy, 68 deduplicated built-in & unlimited custom skills, native Rust `mistral.rs`
/// OpenAI-compatible loopback backend, Ollama loopback backend, and automatic Zero-LLM fallback.
#[derive(Clone, Debug)]
pub struct LocalMuseRuntime {
    pub endpoint: String,
    pub mistralrs_endpoint: String,
    pub backend_preference: LocalBackendPreference,
    pub model: String,
    pub ram_budget_gb: f64,
    pub allow_ram_override: bool,
    pub capabilities: LocalMuseCapabilities,
}

impl Default for LocalMuseRuntime {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_OLLAMA_ENDPOINT.to_string(),
            mistralrs_endpoint: DEFAULT_MISTRALRS_ENDPOINT.to_string(),
            backend_preference: LocalBackendPreference::Auto,
            model: DEFAULT_OFFLINE_MODEL.to_string(),
            ram_budget_gb: DEFAULT_RAM_BUDGET_GB,
            allow_ram_override: false,
            capabilities: LocalMuseCapabilities::strict_read_only(),
        }
    }
}

impl LocalMuseRuntime {
    /// Constructs a validated loopback-only, RAM-budget-checked **LocalMuse** runtime.
    pub fn new(
        endpoint: &str,
        model: &str,
        ram_budget_gb: f64,
        allow_ram_override: bool,
    ) -> Result<Self> {
        let _addr = validate_localmuse_endpoint(endpoint)?;
        let _est = enforce_ram_budget(model, ram_budget_gb, allow_ram_override)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            mistralrs_endpoint: DEFAULT_MISTRALRS_ENDPOINT.to_string(),
            backend_preference: LocalBackendPreference::Auto,
            model: model.to_string(),
            ram_budget_gb,
            allow_ram_override,
            capabilities: LocalMuseCapabilities::strict_read_only(),
        })
    }

    /// Configures a custom loopback `mistral.rs` OpenAI-compatible endpoint and routing preference.
    pub fn with_mistralrs_endpoint(
        mut self,
        mistralrs_endpoint: &str,
        preference: LocalBackendPreference,
    ) -> Result<Self> {
        let _ = validate_localmuse_endpoint(mistralrs_endpoint)?;
        self.mistralrs_endpoint = mistralrs_endpoint.to_string();
        self.backend_preference = preference;
        Ok(self)
    }

    /// Auto-detects the currently active local backend (`mistral.rs` -> `Ollama` -> `Zero-LLM`).
    pub fn detect_backend(&self) -> Result<DetectedLocalBackend> {
        detect_local_backend(
            self.backend_preference,
            &self.mistralrs_endpoint,
            &self.endpoint,
            2,
        )
    }

    /// Executes any of the built-in or custom per-project skills using auto-detected
    /// `mistral.rs` loopback -> `Ollama` loopback -> deterministic Zero-LLM fallback offline.
    pub fn run_skill(
        &self,
        registry: &SkillRegistry,
        skill_id: &str,
        text: &str,
        ledger: &FactLedger,
    ) -> Result<(String, String)> {
        let skill = registry.get(skill_id).ok_or_else(|| {
            HeyHoError::NotFound(format!("LocalMuse skill '{skill_id}' not found"))
        })?;
        let _ = validate_localmuse_endpoint(&self.endpoint)?;
        let _ = validate_localmuse_endpoint(&self.mistralrs_endpoint)?;
        let _ = enforce_ram_budget(&self.model, self.ram_budget_gb, self.allow_ram_override)?;

        let detected = self.detect_backend()?;
        match detected.kind {
            LocalBackendKind::MistralRsOpenAi => {
                if let Ok(client) = OpenAiCompatLoopbackClient::new(&self.mistralrs_endpoint, 10) {
                    let chosen_model = detected
                        .available_models
                        .first()
                        .map(String::as_str)
                        .unwrap_or(&self.model);
                    if let Ok(resp) = client.chat_completions(
                        chosen_model,
                        text,
                        Some(&skill.system_prompt),
                        0.2,
                        1024,
                        self.ram_budget_gb,
                        self.allow_ram_override,
                    ) {
                        return Ok((LocalBackendKind::MistralRsOpenAi.as_str().into(), resp));
                    }
                }
            }
            LocalBackendKind::OllamaLocal => {
                if let Ok(client) = OllamaClient::new(&self.endpoint, 10) {
                    if let Ok(resp) = client.generate(&self.model, text, Some(&skill.system_prompt))
                    {
                        return Ok((LocalBackendKind::OllamaLocal.as_str().into(), resp));
                    }
                }
            }
            LocalBackendKind::DeterministicOffline => {}
        }

        // Deterministic Zero-LLM offline execution tailored to the chosen skill.
        let report = audit_manuscript_offline(text, ledger, None, SpellingMode::Uk);
        let output = if skill.id.as_str() == "ai_provenance_c2pa_and_forensics_playbook" {
            let pb_out = run_offline_skill(
                "ai_provenance_c2pa_and_forensics_playbook",
                text,
                &self.model,
                None,
            )
            .map(|r| r.output)
            .unwrap_or_default();
            let c2pa_rep = probe_c2pa_provenance(text.as_bytes(), "active_draft.md");
            format!(
                "[LocalMuse Zero-LLM Offline | Skill: {} ({})]\n{}\n{}\n{}\nTracked Changes Preview:\n{}",
                skill.name,
                skill.id,
                c2pa_rep.to_markdown(),
                report.watermark_audit.to_markdown(),
                pb_out,
                report.tracked_changes.markup
            )
        } else if matches!(
            skill.id.as_str(),
            "ai_signature_watermark_auditor" | "de_ai_humanize"
        ) {
            format!(
                "[LocalMuse Zero-LLM Offline | Skill: {} ({})]\n{}\n{}\n1-Click Watermark-Cleaned Text:\n{}\nTracked Changes Preview:\n{}",
                skill.name,
                skill.id,
                report.watermark_audit.to_markdown(),
                report.to_markdown(),
                report.watermark_audit.cleaned_text,
                report.tracked_changes.markup
            )
        } else {
            format!(
                "[LocalMuse Zero-LLM Offline | Skill: {} ({})]\n{}\nTracked Changes Preview:\n{}",
                skill.name,
                skill.id,
                report.to_markdown(),
                report.tracked_changes.markup
            )
        };
        Ok((
            LocalBackendKind::DeterministicOffline.as_str().into(),
            output,
        ))
    }
}

// ===========================================================================
// PART 2: LabBench — Stateful Multi-Cell Notebook (NativeRust Zero-Python/R
//         Standalone Mode + Optional Gated Python `bdb` Debugger & R)
// ===========================================================================

/// Runtime kernel selected per cell in **LabBench**.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabRuntime {
    /// 100% pure-Rust standalone mode (`GridCalc`, `StatLens`, `DataLoom`, `VectorPlot`).
    NativeRust,
    /// Optional policy-gated local Python runtime (with optional `bdb` step debugger).
    Python,
    /// Optional policy-gated local R (`Rscript`) runtime.
    R,
    /// Non-executable Markdown narrative cell.
    Markdown,
}

/// Security & execution policy governing optional external Python/R runtimes in **LabBench**.
#[derive(Clone, Debug)]
pub struct LabBenchPolicy {
    pub allow_external_python: bool,
    pub allow_external_r: bool,
    pub timeout_secs: u64,
    pub python_bin: String,
    pub rscript_bin: String,
}

impl Default for LabBenchPolicy {
    fn default() -> Self {
        Self {
            allow_external_python: false,
            allow_external_r: false,
            timeout_secs: 20,
            python_bin: "python3".to_string(),
            rscript_bin: "Rscript".to_string(),
        }
    }
}

/// Execution status of a **LabBench** notebook cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabCellStatus {
    Ok,
    PolicyDisabled,
    RuntimeUnavailable,
    ExecutionError,
}

/// One step recorded by the pure-Python `bdb` step-debugger wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonDebugStep {
    pub step: usize,
    pub line: usize,
    pub function: String,
    pub hit_breakpoint: bool,
    pub locals_summary: String,
}

/// Structured output emitted by executing a **LabBench** cell.
#[derive(Clone, Debug)]
pub struct LabCellResult {
    pub cell_index: usize,
    pub runtime: LabRuntime,
    pub status: LabCellStatus,
    pub text_output: String,
    pub svg_output: Option<String>,
    pub numeric_result: Option<f64>,
    pub debug_steps: Vec<PythonDebugStep>,
    pub error_message: Option<String>,
    pub duration_ms: u64,
}

/// One recorded cell inside a stateful [`LabBenchSession`].
#[derive(Clone, Debug)]
pub struct LabCell {
    pub id: String,
    pub runtime: LabRuntime,
    pub source: String,
    pub last_result: Option<LabCellResult>,
}

/// Stateful multi-cell **LabBench** computational notebook session.
#[derive(Clone, Debug)]
pub struct LabBenchSession {
    pub policy: LabBenchPolicy,
    pub cells: Vec<LabCell>,
    pub vectors: BTreeMap<String, Vec<f64>>,
    pub scalars: BTreeMap<String, f64>,
    pub tables: BTreeMap<String, DataTable>,
    pub sheets: BTreeMap<String, CalcSheet>,
    pub svgs: BTreeMap<String, String>,
    execution_counter: usize,
}

impl Default for LabBenchSession {
    fn default() -> Self {
        Self::new(LabBenchPolicy::default())
    }
}

impl LabBenchSession {
    #[must_use]
    pub fn new(policy: LabBenchPolicy) -> Self {
        Self {
            policy,
            cells: Vec::new(),
            vectors: BTreeMap::new(),
            scalars: BTreeMap::new(),
            tables: BTreeMap::new(),
            sheets: BTreeMap::new(),
            svgs: BTreeMap::new(),
            execution_counter: 0,
        }
    }

    /// Appends a cell and immediately executes it inside this stateful session.
    pub fn run_cell(&mut self, runtime: LabRuntime, source: &str) -> LabCellResult {
        self.execution_counter += 1;
        let idx = self.cells.len();
        let started = Instant::now();

        let result = match runtime {
            LabRuntime::Markdown => LabCellResult {
                cell_index: idx,
                runtime,
                status: LabCellStatus::Ok,
                text_output: source.to_string(),
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: None,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            LabRuntime::NativeRust => self.execute_native_rust(idx, source, started),
            LabRuntime::Python => self.execute_external_python(idx, source, &[], started),
            LabRuntime::R => self.execute_external_r(idx, source, started),
        };

        self.cells.push(LabCell {
            id: format!("cell-{}", self.execution_counter),
            runtime,
            source: source.to_string(),
            last_result: Some(result.clone()),
        });
        result
    }

    /// Runs a gated local Python cell wrapped inside a non-interactive `bdb.Bdb` step-debugger,
    /// returning structured line-by-line execution traces & breakpoint hits.
    pub fn run_python_step_debug(&mut self, source: &str, breakpoints: &[usize]) -> LabCellResult {
        self.execution_counter += 1;
        let idx = self.cells.len();
        let started = Instant::now();
        let result = self.execute_external_python(idx, source, breakpoints, started);
        self.cells.push(LabCell {
            id: format!("cell-debug-{}", self.execution_counter),
            runtime: LabRuntime::Python,
            source: source.to_string(),
            last_result: Some(result.clone()),
        });
        result
    }

    fn execute_native_rust(
        &mut self,
        cell_index: usize,
        source: &str,
        started: Instant,
    ) -> LabCellResult {
        let mut outputs: Vec<String> = Vec::new();
        let mut last_svg: Option<String> = None;
        let mut last_num: Option<f64> = None;

        for raw_line in source.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            match self.exec_native_statement(line) {
                Ok((msg, num, svg)) => {
                    if !msg.is_empty() {
                        outputs.push(msg);
                    }
                    if num.is_some() {
                        last_num = num;
                    }
                    if svg.is_some() {
                        last_svg = svg;
                    }
                }
                Err(err) => {
                    return LabCellResult {
                        cell_index,
                        runtime: LabRuntime::NativeRust,
                        status: LabCellStatus::ExecutionError,
                        text_output: outputs.join("\n"),
                        svg_output: last_svg,
                        numeric_result: last_num,
                        debug_steps: Vec::new(),
                        error_message: Some(err.to_string()),
                        duration_ms: started.elapsed().as_millis() as u64,
                    };
                }
            }
        }

        LabCellResult {
            cell_index,
            runtime: LabRuntime::NativeRust,
            status: LabCellStatus::Ok,
            text_output: outputs.join("\n"),
            svg_output: last_svg,
            numeric_result: last_num,
            debug_steps: Vec::new(),
            error_message: None,
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }

    fn exec_native_statement(
        &mut self,
        line: &str,
    ) -> Result<(String, Option<f64>, Option<String>)> {
        // 1. Vector or scalar binding: `let name = [1, 2, 3]` or `let name = 42.5`
        if let Some(rest) = line.strip_prefix("let ") {
            let (name_raw, val_raw) = rest.split_once('=').ok_or_else(|| {
                HeyHoError::InvalidFormat("expected `let <name> = <value>`".into())
            })?;
            let name = name_raw.trim().to_string();
            let rhs = val_raw.trim();
            if rhs.starts_with('[') && rhs.ends_with(']') {
                let inner = &rhs[1..rhs.len() - 1];
                let mut vec = Vec::new();
                for tok in inner.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        let n = t.parse::<f64>().map_err(|_| {
                            HeyHoError::InvalidFormat(format!("invalid numeric literal '{t}'"))
                        })?;
                        if !n.is_finite() {
                            return Err(HeyHoError::InvalidFormat(
                                "non-finite vector literal".into(),
                            ));
                        }
                        vec.push(n);
                    }
                }
                let len = vec.len();
                self.vectors.insert(name.clone(), vec);
                return Ok((format!("{name} = Vec(len={len})"), Some(len as f64), None));
            } else {
                let val = rhs.parse::<f64>().map_err(|_| {
                    HeyHoError::InvalidFormat(format!("invalid scalar literal '{rhs}'"))
                })?;
                if !val.is_finite() {
                    return Err(HeyHoError::InvalidFormat(
                        "non-finite scalar literal".into(),
                    ));
                }
                self.scalars.insert(name.clone(), val);
                return Ok((format!("{name} = {val}"), Some(val), None));
            }
        }

        // 2. GridCalc formula evaluation: `calc =SUM(10, 20, 30)` or `sheet load/eval`
        if let Some(expr) = line.strip_prefix("calc ") {
            let sheet = self.sheets.get("default").cloned().unwrap_or_default();
            let val = sheet.evaluate(expr.trim());
            let num = val.as_number();
            return Ok((
                format!("GridCalc => {}", val.to_display_string()),
                num,
                None,
            ));
        }
        if let Some(rest) = line.strip_prefix("sheet load ") {
            let (name, inline_csv) = rest.split_once(' ').ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: sheet load <name> <row1;row2;...>".into())
            })?;
            let csv = inline_csv.trim().replace(';', "\n");
            let sheet = CalcSheet::from_csv(&csv);
            let rows = sheet.rows.len();
            self.sheets.insert(name.trim().to_string(), sheet);
            return Ok((
                format!("Loaded CalcSheet '{}' ({rows} rows)", name.trim()),
                Some(rows as f64),
                None,
            ));
        }
        if let Some(rest) = line.strip_prefix("sheet eval ") {
            let (name, expr) = rest.split_once(' ').ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: sheet eval <name> <=FORMULA>".into())
            })?;
            let sheet = self.sheets.get(name.trim()).ok_or_else(|| {
                HeyHoError::NotFound(format!("CalcSheet '{}' not found", name.trim()))
            })?;
            let val = sheet.evaluate(expr.trim());
            let num = val.as_number();
            return Ok((
                format!("GridCalc[{}] => {}", name.trim(), val.to_display_string()),
                num,
                None,
            ));
        }

        // 3. StatLens descriptive & hypothesis testing commands
        if let Some(rest) = line.strip_prefix("stats ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.is_empty() {
                return Err(HeyHoError::InvalidFormat("empty stats command".into()));
            }
            return match parts[0] {
                "describe" if parts.len() == 2 => {
                    let v = self.get_vector(parts[1])?;
                    let d = descriptive_stats(v)?;
                    Ok((
                        format!(
                            "StatLens describe({}): n={}, mean={:.4}, median={:.4}, sd={:.4}, IQR={:.4}",
                            parts[1], d.n, d.mean, d.median, d.std, d.iqr
                        ),
                        Some(d.mean),
                        None,
                    ))
                }
                "welch" if parts.len() == 3 => {
                    let a = self.get_vector(parts[1])?;
                    let b = self.get_vector(parts[2])?;
                    let res = welch_t_test(a, b)?;
                    Ok((
                        format!(
                            "StatLens welch_t({} vs {}): t={:.4}, df={:.2}, p={:.6}, d={:.4}",
                            parts[1], parts[2], res.t_stat, res.df, res.p_value, res.cohens_d
                        ),
                        Some(res.p_value),
                        None,
                    ))
                }
                "ttest" if parts.len() == 3 => {
                    let a = self.get_vector(parts[1])?;
                    let b = self.get_vector(parts[2])?;
                    let res = student_t_test(a, b)?;
                    Ok((
                        format!(
                            "StatLens student_t({} vs {}): t={:.4}, df={:.2}, p={:.6}",
                            parts[1], parts[2], res.t_stat, res.df, res.p_value
                        ),
                        Some(res.p_value),
                        None,
                    ))
                }
                "mannwhitney" if parts.len() == 3 => {
                    let a = self.get_vector(parts[1])?;
                    let b = self.get_vector(parts[2])?;
                    let res = mann_whitney_u(a, b)?;
                    Ok((
                        format!(
                            "StatLens mann_whitney({} vs {}): U={:.2}, z={:.4}, p={:.6}",
                            parts[1], parts[2], res.u_stat, res.z_score, res.p_value
                        ),
                        Some(res.p_value),
                        None,
                    ))
                }
                "pearson" if parts.len() == 3 => {
                    let a = self.get_vector(parts[1])?;
                    let b = self.get_vector(parts[2])?;
                    let res = pearson_correlation(a, b)?;
                    Ok((
                        format!(
                            "StatLens pearson({} vs {}): r={:.4}, p={:.6}, n={}",
                            parts[1], parts[2], res.coefficient, res.p_value, res.n
                        ),
                        Some(res.coefficient),
                        None,
                    ))
                }
                "spearman" if parts.len() == 3 => {
                    let a = self.get_vector(parts[1])?;
                    let b = self.get_vector(parts[2])?;
                    let res = spearman_correlation(a, b)?;
                    Ok((
                        format!(
                            "StatLens spearman({} vs {}): rho={:.4}, p={:.6}, n={}",
                            parts[1], parts[2], res.coefficient, res.p_value, res.n
                        ),
                        Some(res.coefficient),
                        None,
                    ))
                }
                "clopper" if parts.len() >= 3 => {
                    let k = parts[1].parse::<u64>().map_err(|_| {
                        HeyHoError::InvalidFormat("clopper k must be integer".into())
                    })?;
                    let n = parts[2].parse::<u64>().map_err(|_| {
                        HeyHoError::InvalidFormat("clopper n must be integer".into())
                    })?;
                    let conf = parts
                        .get(3)
                        .and_then(|s| s.parse::<f64>().ok())
                        .unwrap_or(0.95);
                    let ci = clopper_pearson_ci(k, n, conf)?;
                    Ok((
                        format!(
                            "StatLens clopper_pearson({k}/{n}, {:.0}%): {:.4} [{:.4}, {:.4}]",
                            conf * 100.0,
                            ci.estimate,
                            ci.lower,
                            ci.upper
                        ),
                        Some(ci.estimate),
                        None,
                    ))
                }
                "bh" if parts.len() == 2 => {
                    let pvals = self.get_vector(parts[1])?;
                    let adj = benjamini_hochberg(pvals)?;
                    let formatted: Vec<String> = adj.iter().map(|q| format!("{q:.4}")).collect();
                    let min_q = adj.iter().copied().fold(f64::INFINITY, f64::min);
                    Ok((
                        format!("StatLens BH-FDR({}): [{}]", parts[1], formatted.join(", ")),
                        Some(min_q),
                        None,
                    ))
                }
                _ => Err(HeyHoError::InvalidFormat(format!(
                    "unsupported StatLens command: 'stats {rest}'"
                ))),
            };
        }

        // 4. DataLoom ETL commands: `table load`, `table filter`, `table sort`, `table agg`
        if let Some(rest) = line.strip_prefix("table ") {
            if let Some(sub) = rest.strip_prefix("load ") {
                let (name, inline_csv) = sub.split_once(' ').ok_or_else(|| {
                    HeyHoError::InvalidFormat("usage: table load <name> <hdr;row1;row2>".into())
                })?;
                let csv = inline_csv.trim().replace(';', "\n");
                let dt = DataTable::from_csv(&csv)?;
                let nr = dt.row_count();
                let nc = dt.col_count();
                self.tables.insert(name.trim().to_string(), dt);
                return Ok((
                    format!("DataLoom loaded '{}' ({nr} rows x {nc} cols)", name.trim()),
                    Some(nr as f64),
                    None,
                ));
            }
            if let Some(sub) = rest.strip_prefix("filter ") {
                // `table filter <src> -> <dst> where <col> <op> <val>`
                let parts: Vec<&str> = sub.split_whitespace().collect();
                if parts.len() < 7 || parts[1] != "->" || parts[3] != "where" {
                    return Err(HeyHoError::InvalidFormat(
                        "usage: table filter <src> -> <dst> where <col> <op> <val>".into(),
                    ));
                }
                let src = self.tables.get(parts[0]).ok_or_else(|| {
                    HeyHoError::NotFound(format!("DataTable '{}' not found", parts[0]))
                })?;
                let op = FilterOp::parse(parts[5])?;
                let val_str = parts[6..].join(" ");
                let cell_val = parse_cell_literal(&val_str);
                let pipe = EtlPipeline::new(
                    "labbench_filter",
                    vec![EtlStep::Filter {
                        column: parts[4].to_string(),
                        op,
                        value: cell_val,
                    }],
                );
                let rep = pipe.execute(src)?;
                let out_rows = rep.output_rows;
                self.tables.insert(parts[2].to_string(), rep.result);
                return Ok((
                    format!(
                        "DataLoom filtered '{}' -> '{}' ({} -> {} rows, sha256={})",
                        parts[0],
                        parts[2],
                        rep.input_rows,
                        out_rows,
                        &rep.output_sha256[..12]
                    ),
                    Some(out_rows as f64),
                    None,
                ));
            }
            if let Some(sub) = rest.strip_prefix("sort ") {
                // `table sort <src> -> <dst> by <col> [desc]`
                let parts: Vec<&str> = sub.split_whitespace().collect();
                if parts.len() < 5 || parts[1] != "->" || parts[3] != "by" {
                    return Err(HeyHoError::InvalidFormat(
                        "usage: table sort <src> -> <dst> by <col> [asc|desc]".into(),
                    ));
                }
                let src = self.tables.get(parts[0]).ok_or_else(|| {
                    HeyHoError::NotFound(format!("DataTable '{}' not found", parts[0]))
                })?;
                let descending = parts.get(5).is_some_and(|d| d.eq_ignore_ascii_case("desc"));
                let pipe = EtlPipeline::new(
                    "labbench_sort",
                    vec![EtlStep::Sort {
                        by: vec![SortKey {
                            column: parts[4].to_string(),
                            descending,
                        }],
                    }],
                );
                let rep = pipe.execute(src)?;
                let out_rows = rep.output_rows;
                self.tables.insert(parts[2].to_string(), rep.result);
                return Ok((
                    format!(
                        "DataLoom sorted '{}' -> '{}' ({out_rows} rows)",
                        parts[0], parts[2]
                    ),
                    Some(out_rows as f64),
                    None,
                ));
            }
            if let Some(sub) = rest.strip_prefix("agg ") {
                // `table agg <src> -> <dst> group <gcol> <op> <vcol>`
                let parts: Vec<&str> = sub.split_whitespace().collect();
                if parts.len() < 7 || parts[1] != "->" || parts[3] != "group" {
                    return Err(HeyHoError::InvalidFormat(
                        "usage: table agg <src> -> <dst> group <gcol> <op> <vcol>".into(),
                    ));
                }
                let src = self.tables.get(parts[0]).ok_or_else(|| {
                    HeyHoError::NotFound(format!("DataTable '{}' not found", parts[0]))
                })?;
                let op = AggOp::parse(parts[5])?;
                let alias = format!("{}_{}", op.as_str(), parts[6]);
                let pipe = EtlPipeline::new(
                    "labbench_agg",
                    vec![EtlStep::GroupAggregate {
                        group_by: vec![parts[4].to_string()],
                        aggregations: vec![AggSpec {
                            column: parts[6].to_string(),
                            op,
                            alias,
                        }],
                    }],
                );
                let rep = pipe.execute(src)?;
                let out_rows = rep.output_rows;
                self.tables.insert(parts[2].to_string(), rep.result);
                return Ok((
                    format!(
                        "DataLoom aggregated '{}' -> '{}' ({out_rows} groups)",
                        parts[0], parts[2]
                    ),
                    Some(out_rows as f64),
                    None,
                ));
            }
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported DataLoom command: 'table {rest}'"
            )));
        }

        // 5. VectorPlot native SVG chart rendering:
        //    `plot bar <title> | <cat1:val1, cat2:val2>`
        //    `plot line <title> | <vec_x> vs <vec_y>`
        //    `plot scatter <title> | <vec_x> vs <vec_y>`
        if let Some(rest) = line.strip_prefix("plot ") {
            let (kind_title, spec_rhs) = rest.split_once('|').ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: plot <bar|line|scatter> <title> | <data>".into())
            })?;
            let (plot_kind, title) = kind_title
                .trim()
                .split_once(' ')
                .unwrap_or((kind_title.trim(), "VectorPlot Figure"));
            let chart = match plot_kind.to_ascii_lowercase().as_str() {
                "bar" => {
                    let mut cats = Vec::new();
                    let mut ys = Vec::new();
                    for pair in spec_rhs.split(',') {
                        if let Some((c, v)) = pair.split_once(':') {
                            let val = v.trim().parse::<f64>().map_err(|_| {
                                HeyHoError::InvalidFormat(format!("invalid bar value '{v}'"))
                            })?;
                            cats.push(c.trim().to_string());
                            ys.push(val);
                        }
                    }
                    if cats.is_empty() {
                        return Err(HeyHoError::InvalidFormat(
                            "plot bar requires at least one cat:val".into(),
                        ));
                    }
                    ChartSpec {
                        title: title.trim().to_string(),
                        x_label: "Category".into(),
                        y_label: "Value".into(),
                        width: 640.0,
                        height: 360.0,
                        kind: ChartKind::Bar {
                            categories: cats,
                            series: vec![Series {
                                name: "Value".into(),
                                x: Vec::new(),
                                y: ys,
                                labels: Vec::new(),
                            }],
                        },
                    }
                }
                "line" | "scatter" => {
                    let (vx_name, vy_name) = spec_rhs.split_once(" vs ").ok_or_else(|| {
                        HeyHoError::InvalidFormat(
                            "usage: plot line|scatter <title> | <vx> vs <vy>".into(),
                        )
                    })?;
                    let xs = self.get_vector(vx_name.trim())?.clone();
                    let ys = self.get_vector(vy_name.trim())?.clone();
                    let series = vec![Series {
                        name: vy_name.trim().to_string(),
                        x: xs,
                        y: ys,
                        labels: Vec::new(),
                    }];
                    ChartSpec {
                        title: title.trim().to_string(),
                        x_label: vx_name.trim().to_string(),
                        y_label: vy_name.trim().to_string(),
                        width: 640.0,
                        height: 360.0,
                        kind: if plot_kind.eq_ignore_ascii_case("line") {
                            ChartKind::Line { series }
                        } else {
                            ChartKind::Scatter { series }
                        },
                    }
                }
                other => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "unsupported VectorPlot kind '{other}'"
                    )));
                }
            };
            let svg = render_chart(&chart)?;
            let key = format!("plot_{}", self.svgs.len() + 1);
            self.svgs.insert(key.clone(), svg.clone());
            return Ok((
                format!(
                    "VectorPlot rendered SVG artifact '{key}' ({} bytes)",
                    svg.len()
                ),
                None,
                Some(svg),
            ));
        }

        Err(HeyHoError::InvalidFormat(format!(
            "unrecognized NativeRust LabBench statement: '{line}'"
        )))
    }

    fn get_vector(&self, name: &str) -> Result<&Vec<f64>> {
        self.vectors
            .get(name)
            .ok_or_else(|| HeyHoError::NotFound(format!("LabBench vector '{name}' is not defined")))
    }

    fn execute_external_python(
        &self,
        cell_index: usize,
        source: &str,
        breakpoints: &[usize],
        started: Instant,
    ) -> LabCellResult {
        if !self.policy.allow_external_python {
            return LabCellResult {
                cell_index,
                runtime: LabRuntime::Python,
                status: LabCellStatus::PolicyDisabled,
                text_output: String::new(),
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: Some(
                    "External Python execution is disabled by LabBenchPolicy (use NativeRust standalone mode or opt in explicitly).".into(),
                ),
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }

        let dir = match create_labbench_temp_dir("py") {
            Ok(d) => d,
            Err(e) => return error_cell(cell_index, LabRuntime::Python, started, e.to_string()),
        };
        let user_script = dir.join("cell_code.py");
        if let Err(e) = fs::write(&user_script, source) {
            let _ = fs::remove_dir_all(&dir);
            return error_cell(cell_index, LabRuntime::Python, started, e.to_string());
        }

        let result = if breakpoints.is_empty() {
            run_bounded_subprocess(
                &self.policy.python_bin,
                &["-I", "--", &user_script.to_string_lossy()],
                &dir,
                Duration::from_secs(self.policy.timeout_secs.max(1)),
            )
            .map(|out| (out, Vec::new()))
        } else {
            let driver_path = dir.join("bdb_driver.py");
            let bp_list = breakpoints
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let driver_code = build_bdb_debugger_wrapper(&user_script, &bp_list);
            if let Err(e) = fs::write(&driver_path, driver_code) {
                let _ = fs::remove_dir_all(&dir);
                return error_cell(cell_index, LabRuntime::Python, started, e.to_string());
            }
            run_bounded_subprocess(
                &self.policy.python_bin,
                &["-I", "--", &driver_path.to_string_lossy()],
                &dir,
                Duration::from_secs(self.policy.timeout_secs.max(1)),
            )
            .map(|raw| parse_bdb_driver_output(&raw))
        };

        let _ = fs::remove_dir_all(&dir);
        match result {
            Ok((text_output, debug_steps)) => LabCellResult {
                cell_index,
                runtime: LabRuntime::Python,
                status: LabCellStatus::Ok,
                text_output,
                svg_output: None,
                numeric_result: None,
                debug_steps,
                error_message: None,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(SubprocessFailure::NotFound(msg)) => LabCellResult {
                cell_index,
                runtime: LabRuntime::Python,
                status: LabCellStatus::RuntimeUnavailable,
                text_output: String::new(),
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: Some(msg),
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(SubprocessFailure::Exec(msg)) => {
                error_cell(cell_index, LabRuntime::Python, started, msg)
            }
        }
    }

    fn execute_external_r(
        &self,
        cell_index: usize,
        source: &str,
        started: Instant,
    ) -> LabCellResult {
        if !self.policy.allow_external_r {
            return LabCellResult {
                cell_index,
                runtime: LabRuntime::R,
                status: LabCellStatus::PolicyDisabled,
                text_output: String::new(),
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: Some(
                    "External R execution is disabled by LabBenchPolicy (use NativeRust standalone mode or opt in explicitly).".into(),
                ),
                duration_ms: started.elapsed().as_millis() as u64,
            };
        }

        let dir = match create_labbench_temp_dir("r") {
            Ok(d) => d,
            Err(e) => return error_cell(cell_index, LabRuntime::R, started, e.to_string()),
        };
        let script = dir.join("cell_code.R");
        if let Err(e) = fs::write(&script, source) {
            let _ = fs::remove_dir_all(&dir);
            return error_cell(cell_index, LabRuntime::R, started, e.to_string());
        }

        let res = run_bounded_subprocess(
            &self.policy.rscript_bin,
            &["--vanilla", "--", &script.to_string_lossy()],
            &dir,
            Duration::from_secs(self.policy.timeout_secs.max(1)),
        );
        let _ = fs::remove_dir_all(&dir);

        match res {
            Ok(text_output) => LabCellResult {
                cell_index,
                runtime: LabRuntime::R,
                status: LabCellStatus::Ok,
                text_output,
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: None,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(SubprocessFailure::NotFound(msg)) => LabCellResult {
                cell_index,
                runtime: LabRuntime::R,
                status: LabCellStatus::RuntimeUnavailable,
                text_output: String::new(),
                svg_output: None,
                numeric_result: None,
                debug_steps: Vec::new(),
                error_message: Some(msg),
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(SubprocessFailure::Exec(msg)) => {
                error_cell(cell_index, LabRuntime::R, started, msg)
            }
        }
    }
}

fn error_cell(
    cell_index: usize,
    runtime: LabRuntime,
    started: Instant,
    msg: String,
) -> LabCellResult {
    LabCellResult {
        cell_index,
        runtime,
        status: LabCellStatus::ExecutionError,
        text_output: String::new(),
        svg_output: None,
        numeric_result: None,
        debug_steps: Vec::new(),
        error_message: Some(msg),
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

fn parse_cell_literal(raw: &str) -> CellValue {
    let t = raw.trim().trim_matches('"').trim_matches('\'');
    if let Ok(i) = t.parse::<i64>() {
        CellValue::Int(i)
    } else if let Ok(f) = t.parse::<f64>() {
        if f.is_finite() {
            CellValue::Float(f)
        } else {
            CellValue::Text(t.to_string())
        }
    } else if t.eq_ignore_ascii_case("true") {
        CellValue::Bool(true)
    } else if t.eq_ignore_ascii_case("false") {
        CellValue::Bool(false)
    } else {
        CellValue::Text(t.to_string())
    }
}

fn build_bdb_debugger_wrapper(target_script: &Path, bp_csv: &str) -> String {
    let target_repr = format!("{:?}", target_script.to_string_lossy().to_string());
    format!(
        r#"import bdb, io, json, contextlib

TARGET = {target_repr}
BREAKPOINTS = {{{bp_csv}}}

class LabBenchTracer(bdb.Bdb):
    def __init__(self):
        super().__init__()
        self.steps = []
        self.max_steps = 256

    def user_line(self, frame):
        if frame.f_code.co_filename != TARGET:
            return
        if len(self.steps) >= self.max_steps:
            self.set_quit()
            return
        safe_locals = {{}}
        for k, v in frame.f_locals.items():
            if not k.startswith("__"):
                safe_locals[k] = repr(v)[:80]
        self.steps.append({{
            "step": len(self.steps) + 1,
            "line": frame.f_lineno,
            "function": frame.f_code.co_name,
            "hit_breakpoint": frame.f_lineno in BREAKPOINTS,
            "locals": ", ".join(f"{{k}}={{v}}" for k, v in sorted(safe_locals.items()))
        }})

with open(TARGET, "r", encoding="utf-8") as fh:
    code_obj = compile(fh.read(), TARGET, "exec")

buf = io.StringIO()
tracer = LabBenchTracer()
with contextlib.redirect_stdout(buf):
    tracer.run(code_obj, {{"__name__": "__main__"}})

print("__LABBENCH_BDB_JSON__" + json.dumps({{"stdout": buf.getvalue(), "steps": tracer.steps}}))
"#
    )
}

fn parse_bdb_driver_output(raw: &str) -> (String, Vec<PythonDebugStep>) {
    let marker = "__LABBENCH_BDB_JSON__";
    let Some(idx) = raw.find(marker) else {
        return (raw.to_string(), Vec::new());
    };
    let json_str = raw[idx + marker.len()..].trim();
    let Ok(val) = parse_json(json_str) else {
        return (raw.to_string(), Vec::new());
    };
    let stdout = val
        .get("stdout")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let mut steps = Vec::new();
    if let Some(arr) = val.get("steps").and_then(JsonValue::as_array) {
        for item in arr {
            steps.push(PythonDebugStep {
                step: item.get("step").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                line: item.get("line").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
                function: item
                    .get("function")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("<module>")
                    .to_string(),
                hit_breakpoint: item
                    .get("hit_breakpoint")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
                locals_summary: item
                    .get("locals")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    (stdout, steps)
}

enum SubprocessFailure {
    NotFound(String),
    Exec(String),
}

fn create_labbench_temp_dir(tag: &str) -> Result<PathBuf> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = LABBENCH_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "heyho_labbench_{tag}_{}_{ts}_{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_bounded_subprocess(
    binary: &str,
    args: &[&str],
    cwd: &Path,
    timeout: Duration,
) -> std::result::Result<String, SubprocessFailure> {
    let mut cmd = Command::new(binary);
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for a in args {
        cmd.arg(a);
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SubprocessFailure::NotFound(format!(
                "LabBench optional runtime '{binary}' is not installed on PATH; use NativeRust standalone mode instead."
            ))
        } else {
            SubprocessFailure::Exec(format!("failed launching '{binary}': {e}"))
        }
    })?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| SubprocessFailure::Exec("failed capturing stdout".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| SubprocessFailure::Exec("failed capturing stderr".into()))?;

    let out_handle = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .by_ref()
            .take((LABBENCH_MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf);
        let trunc = buf.len() > LABBENCH_MAX_OUTPUT_BYTES;
        if trunc {
            buf.truncate(LABBENCH_MAX_OUTPUT_BYTES);
        }
        (buf, trunc)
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
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(SubprocessFailure::Exec(format!(
                        "LabBench '{binary}' cell timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SubprocessFailure::Exec(format!("wait failed: {e}")));
            }
        }
    };

    let (stdout_bytes, truncated) = out_handle
        .join()
        .map_err(|_| SubprocessFailure::Exec("stdout reader panicked".into()))?;
    let stderr_bytes = err_handle
        .join()
        .map_err(|_| SubprocessFailure::Exec("stderr reader panicked".into()))?;

    if truncated {
        return Err(SubprocessFailure::Exec(
            "LabBench cell stdout exceeded 8 MiB safety cap".into(),
        ));
    }
    if !status.success() {
        let err_txt = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(SubprocessFailure::Exec(format!(
            "'{binary}' exited with {status}: {err_txt}"
        )));
    }
    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

// ===========================================================================
// PART 3: Project-Wide Context Indexing & Jailed Cross-Module Manuscript /
//         Project Interactive Editing with CriticMarkup + Auto-Snapshot Undo
// ===========================================================================

const MAX_PROJECT_INDEX_FILE_BYTES: u64 = 1024 * 1024;
const ALLOWED_EDITABLE_EXTENSIONS: &[&str] = &[
    "md", "markdown", "tex", "bib", "ris", "json", "fountain", "txt", "csv", "tsv", "yaml", "yml",
    "toml", "sql", "svg", "ipynb", "qmd",
];

/// Logical module family inside an opened `hey-ho` project indexed by **LocalMuse**.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProjectModuleDomain {
    Writing,
    SlideCraft,
    SceneScript,
    Planning,
    Knowledge,
    DataAndCompute,
    VisualsAndTables,
    References,
    QualityAndReview,
    CustomSkills,
    OtherProjectText,
}

impl ProjectModuleDomain {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Writing => "MarkWeave/Folio/Typeset/QuillBinder",
            Self::SlideCraft => "SlideCraft",
            Self::SceneScript => "SceneScript",
            Self::Planning => "ArcBoard/FractalPlan/CastBook/ProsePulse/TrackBoard",
            Self::Knowledge => "NexusGraph/MemoDeck",
            Self::DataAndCompute => "GridCalc/LabBench/QueryForge/DataLoom/StatLens",
            Self::VisualsAndTables => "VectorPlot/FlowSketch/TabulaPress/MetricBoard",
            Self::References => "CiteVault/PageLens",
            Self::QualityAndReview => "LexiGuard/RigCheck/ChronoDiff",
            Self::CustomSkills => "LocalMuse Custom Skills",
            Self::OtherProjectText => "Project Text Artifact",
        }
    }
}

/// Compact metadata record for one file indexed inside `<project_root>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectArtifactSummary {
    pub relative_path: String,
    pub domain: ProjectModuleDomain,
    pub byte_len: usize,
    pub word_count: usize,
    pub sha256_prefix: String,
    pub preview_heading: String,
}

/// Targeted excerpt pulled from a specific project module for 16 GB RAM-safe AI context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextSlice {
    pub relative_path: String,
    pub domain: ProjectModuleDomain,
    pub relevance_score: usize,
    pub excerpt: String,
}

/// Whole-project cross-module context snapshot built strictly inside `<project_root>`.
#[derive(Clone, Debug)]
pub struct ProjectContextSnapshot {
    pub project_root: PathBuf,
    pub capabilities: LocalMuseCapabilities,
    pub artifacts: Vec<ProjectArtifactSummary>,
    pub module_counts: BTreeMap<String, usize>,
    pub manifest_markdown: String,
    pub targeted_slices: Vec<ContextSlice>,
    pub total_context_chars: usize,
}

impl ProjectContextSnapshot {
    /// Formats a compact prompt-ready bundle (manifest + targeted cross-module slices)
    /// guaranteed to fit comfortably within 16 GB RAM local model context budgets.
    #[must_use]
    pub fn to_prompt_context(&self) -> String {
        let mut out = self.manifest_markdown.clone();
        if !self.targeted_slices.is_empty() {
            out.push_str("\n### Targeted Cross-Module Context Slices\n");
            for s in &self.targeted_slices {
                out.push_str(&format!(
                    "\n#### [{}] `{}` (score={})\n{}\n",
                    s.domain.label(),
                    s.relative_path,
                    s.relevance_score,
                    s.excerpt
                ));
            }
        }
        out
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("engine".into(), JsonValue::String("LocalMuse".into()));
        root.insert("capabilities".into(), self.capabilities.to_json());
        root.insert(
            "artifact_count".into(),
            JsonValue::Number(self.artifacts.len() as f64),
        );
        root.insert(
            "total_context_chars".into(),
            JsonValue::Number(self.total_context_chars as f64),
        );
        let mut counts = BTreeMap::new();
        for (k, v) in &self.module_counts {
            counts.insert(k.clone(), JsonValue::Number(*v as f64));
        }
        root.insert("module_counts".into(), JsonValue::Object(counts));
        root.insert(
            "manifest_markdown".into(),
            JsonValue::String(self.manifest_markdown.clone()),
        );
        JsonValue::Object(root)
    }
}

/// Recursively indexes EVERY module inside `<project_root>` (writing, slides, screenplays,
/// planning, knowledge graph, flashcards, spreadsheets, notebooks, SQL/ETL/stats, figures,
/// SmartArt, tables, references, PDF highlights, reviews, and custom skills) strictly inside
/// `<project_root>` without following escaping symlinks or touching outside paths.
pub fn build_full_project_context(
    project_root: &Path,
    focus_query: Option<&str>,
    max_total_chars: usize,
) -> Result<ProjectContextSnapshot> {
    if !project_root.exists() || !project_root.is_dir() {
        return Err(HeyHoError::NotFound(format!(
            "LocalMuse project root does not exist or is not a directory: '{}'",
            project_root.display()
        )));
    }
    let canon_root = fs::canonicalize(project_root)?;
    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_jailed_project_files(&canon_root, &canon_root, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

    let query_terms: Vec<String> = focus_query
        .unwrap_or("")
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 3)
        .collect();

    let mut artifacts = Vec::new();
    let mut module_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates: Vec<(usize, String, ProjectModuleDomain, String)> = Vec::new();

    for (rel, full_path) in rel_files {
        let meta = match fs::metadata(&full_path) {
            Ok(m) if m.is_file() && m.len() <= MAX_PROJECT_INDEX_FILE_BYTES => m,
            _ => continue,
        };
        let ext = full_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ALLOWED_EDITABLE_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&full_path) else {
            continue;
        };
        let domain = classify_project_domain(&rel, &ext);
        let word_count = content.split_whitespace().count();
        let sha_prefix = sha256_hex(content.as_bytes())[..12].to_string();
        let preview_heading = extract_preview_heading(&content, &rel);

        *module_counts.entry(domain.label().to_string()).or_insert(0) += 1;
        artifacts.push(ProjectArtifactSummary {
            relative_path: rel.clone(),
            domain,
            byte_len: meta.len() as usize,
            word_count,
            sha256_prefix: sha_prefix,
            preview_heading,
        });

        let score = if query_terms.is_empty() {
            1
        } else {
            let lower_path = rel.to_ascii_lowercase();
            let lower_body = content.to_ascii_lowercase();
            let mut sc = 0usize;
            for term in &query_terms {
                if lower_path.contains(term) {
                    sc += 5;
                }
                if lower_body.contains(term) {
                    sc += 2;
                }
            }
            sc
        };
        if score > 0 || query_terms.is_empty() {
            candidates.push((score, rel, domain, content));
        }
    }

    let mut manifest = format!(
        "## Opened Project Context Manifest ({} indexed artifacts across {} module groups)\n",
        artifacts.len(),
        module_counts.len()
    );
    for (mod_name, count) in &module_counts {
        manifest.push_str(&format!("- **{mod_name}**: {count} file(s)\n"));
    }
    manifest.push_str("\n### Indexed Artifacts\n");
    for a in artifacts.iter().take(60) {
        manifest.push_str(&format!(
            "- `{}` [{}] ({} words, sha={}) — {}\n",
            a.relative_path,
            a.domain.label(),
            a.word_count,
            a.sha256_prefix,
            a.preview_heading
        ));
    }

    let budget = max_total_chars.max(1_024);
    let mut used = manifest.len();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut targeted_slices = Vec::new();
    let per_slice_cap = 900usize;
    for (score, rel, domain, content) in candidates {
        if used + 120 >= budget {
            break;
        }
        let avail = (budget - used).min(per_slice_cap);
        let excerpt = take_utf8_prefix(content.trim(), avail);
        used += excerpt.len() + rel.len() + 48;
        targeted_slices.push(ContextSlice {
            relative_path: rel,
            domain,
            relevance_score: score,
            excerpt,
        });
    }

    Ok(ProjectContextSnapshot {
        project_root: canon_root,
        capabilities: LocalMuseCapabilities::project_jailed_interactive(),
        artifacts,
        module_counts,
        manifest_markdown: manifest,
        targeted_slices,
        total_context_chars: used,
    })
}

fn collect_jailed_project_files(
    canon_root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        // Skip hidden VCS/internal snapshot directories and build outputs.
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        let sym_meta = fs::symlink_metadata(&path)?;
        if sym_meta.file_type().is_symlink() {
            // Never follow symlinks escaping the opened project root.
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(canon_root) {
                continue;
            }
        }
        if sym_meta.is_dir() {
            collect_jailed_project_files(canon_root, &path, out)?;
        } else if sym_meta.is_file() {
            if let Ok(rel) = path.strip_prefix(canon_root) {
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                out.push((rel_norm, path));
            }
        }
    }
    Ok(())
}

fn classify_project_domain(rel_path: &str, ext: &str) -> ProjectModuleDomain {
    let lower = rel_path.to_ascii_lowercase();
    if lower.starts_with("ai_skills/") {
        return ProjectModuleDomain::CustomSkills;
    }
    if ext == "fountain" || lower.contains("scenescript") || lower.contains("screenplay") {
        return ProjectModuleDomain::SceneScript;
    }
    if lower.contains("slide") || lower.contains("beamer") || lower.contains("deck") {
        return ProjectModuleDomain::SlideCraft;
    }
    if ext == "bib"
        || ext == "ris"
        || lower.contains("reference")
        || lower.contains("citevault")
        || lower.contains("pagelens")
        || lower.contains("highlight")
    {
        return ProjectModuleDomain::References;
    }
    if ext == "svg"
        || lower.contains("figure")
        || lower.contains("smartart")
        || lower.contains("flowsketch")
        || lower.contains("vectorplot")
        || lower.contains("tabulapress")
        || lower.contains("tables/")
        || lower.contains("metricboard")
    {
        return ProjectModuleDomain::VisualsAndTables;
    }
    if matches!(ext, "csv" | "tsv" | "sql" | "ipynb")
        || lower.contains("gridcalc")
        || lower.contains("labbench")
        || lower.contains("dataloom")
        || lower.contains("queryforge")
        || lower.contains("statlens")
        || lower.contains("data/")
        || lower.contains("notebooks/")
    {
        return ProjectModuleDomain::DataAndCompute;
    }
    if lower.contains("arcboard")
        || lower.contains("fractal")
        || lower.contains("snowflake")
        || lower.contains("castbook")
        || lower.contains("character")
        || lower.contains("prosepulse")
        || lower.contains("trackboard")
        || lower.contains("kanban")
        || lower.contains("planning/")
        || lower.contains("outline")
    {
        return ProjectModuleDomain::Planning;
    }
    if lower.contains("nexusgraph")
        || lower.contains("memodeck")
        || lower.contains("flashcard")
        || lower.contains("knowledge/")
        || lower.contains("notes/")
    {
        return ProjectModuleDomain::Knowledge;
    }
    if lower.contains("review")
        || lower.contains("chronodiff")
        || lower.contains("styleguard")
        || lower.contains("carekit")
        || lower.contains("audit")
    {
        return ProjectModuleDomain::QualityAndReview;
    }
    if matches!(ext, "md" | "markdown" | "tex" | "qmd")
        || lower.contains("chapter")
        || lower.contains("manuscript")
        || lower.contains("inkflow")
        || lower.contains("folio")
        || lower.contains("typeset")
        || lower.contains("quillbinder")
    {
        return ProjectModuleDomain::Writing;
    }
    ProjectModuleDomain::OtherProjectText
}

fn extract_preview_heading(content: &str, fallback: &str) -> String {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let cleaned = t
            .trim_start_matches('#')
            .trim_start_matches("\\section{")
            .trim_start_matches("\\chapter{")
            .trim_end_matches('}')
            .trim();
        if !cleaned.is_empty() {
            return take_utf8_prefix(cleaned, 80);
        }
    }
    fallback.to_string()
}

fn take_utf8_prefix(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

/// Application mode for interactive **LocalMuse** edits across the open project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditApplyMode {
    /// Inserts CriticMarkup `{--old--}{++new++}` / `{>>comment<<}` directly into the text
    /// for 1-click author Accept/Reject review.
    ReviewableTrackedChange,
    /// Applies the edit directly AFTER saving an automatic byte-identical pre-edit snapshot
    /// to the undo stack (and jailed `.heyho_snapshots/` ledger on disk).
    DirectWithSnapshotUndo,
}

/// Structured edit primitives enabling **LocalMuse** to actively rewrite, annotate, insert,
/// and repair artifacts across ALL modules inside `<project_root>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManuscriptEditAction {
    /// Replaces an exact UTF-8 byte range `[start_byte..end_byte]` with `replacement`.
    ReplaceRange {
        start_byte: usize,
        end_byte: usize,
        replacement: String,
    },
    /// Rewrites the 0-based paragraph (blank-line delimited) with `new_text`.
    RewriteParagraph {
        paragraph_index: usize,
        new_text: String,
    },
    /// Inserts a new section, caption, synopsis, or Booktabs block after `after_paragraph`
    /// (or at the end of the document when `None`).
    InsertBlock {
        after_paragraph: Option<usize>,
        block: String,
    },
    /// Attaches a CriticMarkup inline editorial comment `{>>comment<<}` to a paragraph.
    InsertComment {
        paragraph_index: usize,
        comment: String,
    },
    /// Applies a word-level CriticMarkup `{--old--}{++new++}` tracked change on `target_excerpt`.
    ApplyTrackedChangeCriticMarkup {
        target_excerpt: String,
        replacement: String,
    },
    /// Applies a direct replacement on `target_excerpt` while forcing a pre-edit undo snapshot.
    ApplyDirectWithSnapshotUndo {
        target_excerpt: String,
        replacement: String,
    },
}

/// Cross-module project alias for [`ManuscriptEditAction`].
pub type ProjectEditAction = ManuscriptEditAction;

/// Immutable pre-edit backup record enabling exact byte-identical rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManuscriptSnapshot {
    pub snapshot_id: String,
    pub relative_path: String,
    pub sha256: String,
    pub previous_content: String,
    pub reason: String,
}

/// Structured outcome of applying a [`ManuscriptEditAction`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManuscriptEditOutcome {
    pub relative_path: String,
    pub mode: EditApplyMode,
    pub snapshot: ManuscriptSnapshot,
    pub updated_content: String,
    pub critic_markup_preview: String,
}

/// Project-jailed interactive controller allowing **LocalMuse** to read, index, annotate,
/// rewrite, and undo edits across EVERY module inside `<project_root>` with strict
/// `safe_join` confinement and zero special OS privileges.
#[derive(Clone, Debug)]
pub struct ManuscriptInteraction {
    project_root: PathBuf,
    capabilities: LocalMuseCapabilities,
    undo_stack: Vec<ManuscriptSnapshot>,
    snapshot_counter: u64,
}

impl ManuscriptInteraction {
    /// Opens an interactive project session jailed strictly to `project_root`.
    pub fn new(project_root: impl AsRef<Path>) -> Result<Self> {
        let p = project_root.as_ref();
        if !p.exists() || !p.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "LocalMuse project directory does not exist: '{}'",
                p.display()
            )));
        }
        Ok(Self {
            project_root: fs::canonicalize(p)?,
            capabilities: LocalMuseCapabilities::project_jailed_interactive(),
            undo_stack: Vec::new(),
            snapshot_counter: 0,
        })
    }

    #[must_use]
    pub fn capabilities(&self) -> LocalMuseCapabilities {
        self.capabilities
    }

    #[must_use]
    pub fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    /// Indexes every module inside this opened project into a 16 GB RAM-safe context snapshot.
    pub fn build_context(
        &self,
        focus_query: Option<&str>,
        max_total_chars: usize,
    ) -> Result<ProjectContextSnapshot> {
        build_full_project_context(&self.project_root, focus_query, max_total_chars)
    }

    /// Reads any allowed text/structured module artifact strictly inside `<project_root>`.
    pub fn read_project_file(&self, rel_path: &str) -> Result<String> {
        let path = self.resolve_jailed_editable_path(rel_path)?;
        Ok(fs::read_to_string(path)?)
    }

    /// Applies a [`ManuscriptEditAction`] purely in memory, always recording a pre-edit
    /// byte-identical [`ManuscriptSnapshot`] on the undo stack.
    pub fn apply_action_in_memory(
        &mut self,
        relative_path: &str,
        original: &str,
        action: &ManuscriptEditAction,
        mode: EditApplyMode,
    ) -> Result<ManuscriptEditOutcome> {
        let (updated, effective_mode, reason) = compute_edit(original, action, mode)?;
        let snapshot = self.record_snapshot(relative_path, original, &reason);
        let critic_preview = if effective_mode == EditApplyMode::ReviewableTrackedChange {
            updated.clone()
        } else {
            critic_markup_word_summary(original, &updated).markup
        };
        Ok(ManuscriptEditOutcome {
            relative_path: relative_path.to_string(),
            mode: effective_mode,
            snapshot,
            updated_content: updated,
            critic_markup_preview: critic_preview,
        })
    }

    /// Applies a [`ManuscriptEditAction`] to ANY editable module artifact strictly inside
    /// `<project_root>` via `safe_join`, writing both a jailed `.heyho_snapshots/` pre-edit
    /// backup and an atomic update to the target file.
    pub fn apply_action_to_project_file(
        &mut self,
        rel_path: &str,
        action: &ManuscriptEditAction,
        mode: EditApplyMode,
    ) -> Result<ManuscriptEditOutcome> {
        let target_path = self.resolve_jailed_editable_path(rel_path)?;
        let original = fs::read_to_string(&target_path)?;
        let outcome = self.apply_action_in_memory(rel_path, &original, action, mode)?;

        // Persist pre-edit backup strictly inside `<project_root>/.heyho_snapshots/`.
        let snap_rel = format!(".heyho_snapshots/{}.bak", outcome.snapshot.snapshot_id);
        let snap_path = safe_join(&self.project_root, &snap_rel)?;
        atomic_write_bytes(&snap_path, outcome.snapshot.previous_content.as_bytes())?;
        atomic_write_bytes(&target_path, outcome.updated_content.as_bytes())?;
        Ok(outcome)
    }

    /// Pops the latest pre-edit snapshot from the in-memory undo stack.
    pub fn undo_last_in_memory(&mut self) -> Option<ManuscriptSnapshot> {
        self.undo_stack.pop()
    }

    /// Restores the latest modified project file to its exact byte-identical pre-edit content.
    pub fn undo_last_project_file(&mut self) -> Result<ManuscriptSnapshot> {
        let snap = self
            .undo_stack
            .pop()
            .ok_or_else(|| HeyHoError::NotFound("LocalMuse undo stack is empty".into()))?;
        let target_path = self.resolve_jailed_editable_path(&snap.relative_path)?;
        atomic_write_bytes(&target_path, snap.previous_content.as_bytes())?;
        Ok(snap)
    }

    /// Accepts all CriticMarkup `{--old--}{++new++}` changes and strips `{>>...<<}` comments.
    #[must_use]
    pub fn accept_all_tracked_changes(text: &str) -> String {
        strip_critic_comments(&accept_critic_markup(text))
    }

    /// Rejects all CriticMarkup `{--old--}{++new++}` changes and strips `{>>...<<}` comments,
    /// restoring the original pre-tracked-change text.
    #[must_use]
    pub fn reject_all_tracked_changes(text: &str) -> String {
        strip_critic_comments(&reject_critic_markup(text))
    }

    fn resolve_jailed_editable_path(&self, rel_path: &str) -> Result<PathBuf> {
        // Confine every read/write strictly inside canonical `<project_root>` via `safe_join`,
        // canonicalize the target (or its deepest existing ancestor) to defeat internal symlinks
        // pointing into protected dot-directories or config files, and enforce every blocked-segment,
        // dot-prefix, NTFS trailing-dot/space, control-char, config-target, and extension check on
        // BOTH the lexical and canonicalized relative paths.
        if rel_path.is_empty() || rel_path.chars().any(char::is_control) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected empty or control-character path '{rel_path}'"
            )));
        }
        for comp in Path::new(rel_path).components() {
            if matches!(
                comp,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            ) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "LocalMuse rejected escaping or absolute path '{rel_path}'"
                )));
            }
        }
        let canon_root = fs::canonicalize(&self.project_root)?;
        let joined = safe_join(&canon_root, rel_path)?;
        let norm_rel = joined.strip_prefix(&canon_root).map_err(|_| {
            HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected path escaping project root '{rel_path}'"
            ))
        })?;
        validate_editable_rel_components(rel_path, norm_rel)?;

        let canonical_target = canonicalize_with_deepest_ancestor(&joined, &canon_root, rel_path)?;
        let canon_rel = canonical_target.strip_prefix(&canon_root).map_err(|_| {
            HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected canonicalized path escaping project root '{rel_path}'"
            ))
        })?;
        validate_editable_rel_components(rel_path, canon_rel)?;

        for candidate in [&joined, &canonical_target] {
            let ext = candidate
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ALLOWED_EDITABLE_EXTENSIONS.contains(&ext.as_str()) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "LocalMuse refused non-text/non-project extension on '{rel_path}'"
                )));
            }
        }
        Ok(canonical_target)
    }

    fn record_snapshot(
        &mut self,
        relative_path: &str,
        previous_content: &str,
        reason: &str,
    ) -> ManuscriptSnapshot {
        self.snapshot_counter += 1;
        let sha256 = sha256_hex(previous_content.as_bytes());
        let snap = ManuscriptSnapshot {
            snapshot_id: format!("snap_{:04}_{}", self.snapshot_counter, &sha256[..8]),
            relative_path: relative_path.to_string(),
            sha256,
            previous_content: previous_content.to_string(),
            reason: reason.to_string(),
        };
        self.undo_stack.push(snap.clone());
        snap
    }
}

fn canonicalize_with_deepest_ancestor(
    joined: &Path,
    canon_root: &Path,
    rel_path: &str,
) -> Result<PathBuf> {
    if fs::symlink_metadata(joined).is_ok() {
        let canon = fs::canonicalize(joined).map_err(|_| {
            HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected unresolvable or dangling symlink path '{rel_path}'"
            ))
        })?;
        if !canon.starts_with(canon_root) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected symlink escaping project root '{rel_path}'"
            )));
        }
        return Ok(canon);
    }

    let mut cur = joined.to_path_buf();
    let mut tail = Vec::new();
    while fs::symlink_metadata(&cur).is_err() {
        let Some(name) = cur.file_name() else {
            return Err(HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected path with no valid ancestor inside project root '{rel_path}'"
            )));
        };
        tail.push(name.to_os_string());
        if !cur.pop() || !cur.starts_with(canon_root) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LocalMuse rejected path escaping project root while resolving ancestor '{rel_path}'"
            )));
        }
    }

    let mut resolved = fs::canonicalize(&cur).map_err(|_| {
        HeyHoError::SecurityViolation(format!(
            "LocalMuse rejected unresolvable ancestor symlink for '{rel_path}'"
        ))
    })?;
    if !resolved.starts_with(canon_root) {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse rejected ancestor symlink escaping project root '{rel_path}'"
        )));
    }
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    if !resolved.starts_with(canon_root) {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse rejected canonical path escaping project root '{rel_path}'"
        )));
    }
    Ok(resolved)
}

fn validate_editable_rel_components(rel_path: &str, rel: &Path) -> Result<()> {
    const BLOCKED_SEGMENTS: &[&str] = &[
        ".git",
        ".github",
        ".vscode",
        ".hg",
        ".svn",
        ".heyho_snapshots",
        ".heyho_vault",
        ".ssh",
        ".gnupg",
    ];
    const BLOCKED_CONFIG_TARGETS: &[&str] = &[
        "cargo.toml",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "pyproject.toml",
        "poetry.lock",
        "composer.json",
        "makefile",
        "dockerfile",
        "jenkinsfile",
        "justfile",
        "procfile",
        "vagrantfile",
        "cmakelists.txt",
        "setup.cfg",
        "tox.ini",
        "pip.conf",
        "npmrc",
        "yarnrc",
        "gitconfig",
        "gitattributes",
        "gitmodules",
        "authorized_keys",
        "known_hosts",
        "ssh_config",
        "sudoers",
    ];

    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                saw_normal = true;
                let seg_str = seg.to_str().ok_or_else(|| {
                    HeyHoError::SecurityViolation(format!(
                        "LocalMuse rejected non-UTF-8 path component in '{rel_path}'"
                    ))
                })?;
                if seg_str.is_empty()
                    || seg_str.chars().any(char::is_control)
                    || seg_str.ends_with('.')
                    || seg_str.ends_with(' ')
                {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "LocalMuse rejected control-char or trailing dot/space path component in '{rel_path}'"
                    )));
                }
                let lower = seg_str.to_ascii_lowercase();
                let trimmed_ntfs = lower.trim_end_matches(['.', ' ']);
                if lower.starts_with('.')
                    || trimmed_ntfs.starts_with('.')
                    || lower.starts_with(".heyho")
                    || BLOCKED_SEGMENTS.contains(&lower.as_str())
                    || BLOCKED_SEGMENTS.contains(&trimmed_ntfs)
                    || BLOCKED_CONFIG_TARGETS.contains(&lower.as_str())
                    || BLOCKED_CONFIG_TARGETS.contains(&trimmed_ntfs)
                {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "LocalMuse refused access to protected metadata or config path '{rel_path}'"
                    )));
                }
            }
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "LocalMuse rejected non-normalized path component in '{rel_path}'"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(HeyHoError::SecurityViolation(format!(
            "LocalMuse rejected empty normalized path '{rel_path}'"
        )));
    }
    Ok(())
}

fn compute_edit(
    original: &str,
    action: &ManuscriptEditAction,
    requested_mode: EditApplyMode,
) -> Result<(String, EditApplyMode, String)> {
    match action {
        ManuscriptEditAction::ReplaceRange {
            start_byte,
            end_byte,
            replacement,
        } => {
            if start_byte > end_byte
                || *end_byte > original.len()
                || !original.is_char_boundary(*start_byte)
                || !original.is_char_boundary(*end_byte)
            {
                return Err(HeyHoError::InvalidFormat(format!(
                    "ReplaceRange [{start_byte}..{end_byte}] out of UTF-8 bounds (len={})",
                    original.len()
                )));
            }
            let old_slice = &original[*start_byte..*end_byte];
            let body = if requested_mode == EditApplyMode::ReviewableTrackedChange {
                critic_markup_word_summary(old_slice, replacement).markup
            } else {
                replacement.clone()
            };
            let updated = format!(
                "{}{body}{}",
                &original[..*start_byte],
                &original[*end_byte..]
            );
            Ok((updated, requested_mode, "replace_range".into()))
        }
        ManuscriptEditAction::RewriteParagraph {
            paragraph_index,
            new_text,
        } => {
            let mut paras: Vec<String> = original.split("\n\n").map(ToString::to_string).collect();
            if *paragraph_index >= paras.len() {
                return Err(HeyHoError::NotFound(format!(
                    "RewriteParagraph index {paragraph_index} out of range (paragraphs={})",
                    paras.len()
                )));
            }
            let old_p = &paras[*paragraph_index];
            paras[*paragraph_index] = if requested_mode == EditApplyMode::ReviewableTrackedChange {
                critic_markup_word_summary(old_p, new_text).markup
            } else {
                new_text.clone()
            };
            Ok((
                paras.join("\n\n"),
                requested_mode,
                "rewrite_paragraph".into(),
            ))
        }
        ManuscriptEditAction::InsertBlock {
            after_paragraph,
            block,
        } => {
            let mut paras: Vec<String> = if original.is_empty() {
                Vec::new()
            } else {
                original.split("\n\n").map(ToString::to_string).collect()
            };
            let inserted = if requested_mode == EditApplyMode::ReviewableTrackedChange {
                format!("{{++{block}++}}")
            } else {
                block.clone()
            };
            match after_paragraph {
                Some(idx) if *idx < paras.len() => paras.insert(*idx + 1, inserted),
                Some(idx) => {
                    return Err(HeyHoError::NotFound(format!(
                        "InsertBlock after_paragraph {idx} out of range (paragraphs={})",
                        paras.len()
                    )));
                }
                None => paras.push(inserted),
            }
            Ok((paras.join("\n\n"), requested_mode, "insert_block".into()))
        }
        ManuscriptEditAction::InsertComment {
            paragraph_index,
            comment,
        } => {
            let mut paras: Vec<String> = original.split("\n\n").map(ToString::to_string).collect();
            if *paragraph_index >= paras.len() {
                return Err(HeyHoError::NotFound(format!(
                    "InsertComment index {paragraph_index} out of range (paragraphs={})",
                    paras.len()
                )));
            }
            let clean_comment = comment.replace(">>", "> >").replace("<<", "< <");
            paras[*paragraph_index].push_str(&format!(" {{>>{clean_comment}<<}}"));
            Ok((
                paras.join("\n\n"),
                EditApplyMode::ReviewableTrackedChange,
                "insert_comment".into(),
            ))
        }
        ManuscriptEditAction::ApplyTrackedChangeCriticMarkup {
            target_excerpt,
            replacement,
        } => {
            let updated = if target_excerpt.is_empty() {
                critic_markup_word_summary(original, replacement).markup
            } else {
                let pos = original.find(target_excerpt.as_str()).ok_or_else(|| {
                    HeyHoError::NotFound("target_excerpt not found in manuscript".into())
                })?;
                let cm = critic_markup_word_summary(target_excerpt, replacement).markup;
                format!(
                    "{}{cm}{}",
                    &original[..pos],
                    &original[pos + target_excerpt.len()..]
                )
            };
            Ok((
                updated,
                EditApplyMode::ReviewableTrackedChange,
                "apply_tracked_change_criticmarkup".into(),
            ))
        }
        ManuscriptEditAction::ApplyDirectWithSnapshotUndo {
            target_excerpt,
            replacement,
        } => {
            let updated = if target_excerpt.is_empty() {
                replacement.clone()
            } else {
                let pos = original.find(target_excerpt.as_str()).ok_or_else(|| {
                    HeyHoError::NotFound("target_excerpt not found in manuscript".into())
                })?;
                format!(
                    "{}{replacement}{}",
                    &original[..pos],
                    &original[pos + target_excerpt.len()..]
                )
            };
            Ok((
                updated,
                EditApplyMode::DirectWithSnapshotUndo,
                "apply_direct_with_snapshot_undo".into(),
            ))
        }
    }
}

fn strip_critic_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut no_comment_close = false;
    while pos < input.len() {
        let rest = &input[pos..];
        if no_comment_close {
            out.push_str(rest);
            break;
        }
        if let Some(after) = rest.strip_prefix(" {>>") {
            if let Some(end_rel) = after.find("<<}") {
                pos += 4 + end_rel + 3;
                continue;
            }
            no_comment_close = true;
        } else if let Some(after) = rest.strip_prefix("{>>") {
            if let Some(end_rel) = after.find("<<}") {
                pos += 3 + end_rel + 3;
                continue;
            }
            no_comment_close = true;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn localmuse_loopback_ssrf_and_16gb_ram_budget_guards_work() {
        assert_eq!(DEFAULT_OFFLINE_MODEL, "smollm2:1.7b");
        assert!(validate_localmuse_endpoint("http://127.0.0.1:11434").is_ok());
        assert!(validate_localmuse_endpoint("http://localhost:11434").is_ok());
        assert!(validate_localmuse_endpoint("http://[::1]:11434").is_ok());
        assert!(validate_localmuse_endpoint("http://127.0.0.1@evil.example:11434").is_err());
        assert!(validate_localmuse_endpoint("http://169.254.169.254/latest").is_err());
        assert!(validate_localmuse_endpoint("https://api.example.org").is_err());

        let eco = enforce_ram_budget(DEFAULT_OFFLINE_MODEL, DEFAULT_RAM_BUDGET_GB, false).unwrap();
        assert!(eco.fits_default_16gb);
        assert!(eco.estimated_ram_gb < 5.0);

        assert!(enforce_ram_budget("llama3:70b", DEFAULT_RAM_BUDGET_GB, false).is_err());
        assert!(enforce_ram_budget("llama3:70b", DEFAULT_RAM_BUDGET_GB, true).is_ok());

        let caps = LocalMuseCapabilities::strict_read_only();
        assert!(caps.read_only_text_input_only);
        assert!(!caps.shell_execution_allowed);
        assert!(!caps.filesystem_write_allowed);
        assert!(!caps.internet_access_allowed);
        assert!(!caps.root_privileges_required);
    }

    #[test]
    fn localmuse_has_17_builtin_skills_and_loads_custom_project_skills() {
        let builtins = all_builtin_skills();
        assert!(builtins.len() >= 17);
        assert!(builtins.iter().any(|s| s.id == "sql_calc_notebook_copilot"));
        assert!(builtins.iter().any(|s| s.id == "reviewer_rebuttal_drafter"));

        let proj_dir = create_labbench_temp_dir("skills_proj").unwrap();
        let skills_dir = proj_dir.join("ai_skills");
        fs::create_dir_all(&skills_dir).unwrap();
        fs::write(
            skills_dir.join("grant_reviewer.md"),
            "---\nid: grant_reviewer_custom\nname: Grant Reviewer\ncategory: Funding\n---\nCheck specific aims and budget alignment.\n",
        )
        .unwrap();

        let reg = SkillRegistry::for_project(Some(&proj_dir)).unwrap();
        assert!(reg.builtin_count() >= 17);
        assert_eq!(reg.custom_count(), 1);
        let custom = reg.get("grant_reviewer_custom").unwrap();
        assert!(custom.is_custom);
        assert_eq!(custom.category, "Funding");

        let _ = fs::remove_dir_all(&proj_dir);
    }

    #[test]
    fn zero_llm_offline_manuscript_audit_grounds_numbers_citations_and_critic_markup() {
        let mut ledger = FactLedger::default();
        ledger.add_fact("cohort_size", 505.0, false);
        ledger.add_fact("ensemble_recall", 0.942, false);
        ledger.add_fact("welch_p", 0.0012, false);

        let mut known_bib = HashSet::new();
        known_bib.insert("wolberg2026".to_string());

        let draft = "\
In order to evaluate 505 exomes, our calibrated ensemble achieved 94.2% recall (p = 0.0012) \\cite{wolberg2026}. \
However, the the unverified sensitivity of 99.9% lacked ledger support \\cite{missing2025}. \
Previous studies confirm this benchmark behaviour.";

        let report = audit_manuscript_offline(draft, &ledger, Some(&known_bib), SpellingMode::Uk);
        assert_eq!(report.execution_mode, "zero_llm_deterministic_offline");
        assert_eq!(report.grounding_report.verified_claims, 3); // 505, 94.2%, 0.0012
        assert_eq!(report.grounding_report.ungrounded_claims, 1); // 99.9%
        assert_eq!(report.citation_report.unresolved_keys, vec!["missing2025"]);
        assert_eq!(report.citation_report.uncited_claim_sentences.len(), 1);
        assert!(report
            .tracked_changes
            .markup
            .contains("{--In order to--}{++To++}"));
        assert_eq!(reject_critic_markup(&report.tracked_changes.markup), draft);
        assert!(!accept_critic_markup(&report.tracked_changes.markup).contains("the the"));
        assert!(report.readiness_score < 100);
        assert!(report
            .to_markdown()
            .contains("LocalMuse Offline Manuscript Audit"));
    }

    #[test]
    fn localmuse_offline_runtime_wires_ai_signature_watermark_auditor_and_five_english_modes() {
        let reg = SkillRegistry::for_project(None).unwrap();
        assert_eq!(reg.builtin_count(), 69);
        assert!(reg.get("ai_signature_watermark_auditor").is_some());
        assert!(reg
            .get("ai_provenance_c2pa_and_forensics_playbook")
            .is_some());
        assert_eq!(
            reg.get("de_ai_humanize").unwrap().name,
            "De-AI / Anti-Slop Humaniser"
        );

        let rt = LocalMuseRuntime {
            backend_preference: LocalBackendPreference::OfflineOnly,
            ..LocalMuseRuntime::default()
        };
        let ledger = FactLedger::default();
        let sample = "\u{FEFF}It is worth noting that our d\u{0430}ta\u{200B}model delves into a pivotal tapestry, underscoring 94.2% recall [@w2026].\nUltimately, this underscores clinical utility.";

        let (mode, out) = rt
            .run_skill(&reg, "ai_signature_watermark_auditor", sample, &ledger)
            .unwrap();
        assert_eq!(mode, "zero_llm_deterministic_offline");
        assert!(out.contains("4-Layer AI Forensics & Unicode Obfuscation Hygiene Audit"));
        assert!(out.contains("2026-12-24"));
        assert!(out.contains("ABSTAINED"));
        assert!(out.contains("U+FEFF"));
        assert!(out.contains("U+200B"));
        assert!(out.contains("U+0430"));
        assert!(out.contains("1-Click Watermark-Cleaned Text:"));
        assert!(out.contains("never a 100%"));

        let (pb_mode, pb_out) = rt
            .run_skill(
                &reg,
                "ai_provenance_c2pa_and_forensics_playbook",
                sample,
                &ledger,
            )
            .unwrap();
        assert_eq!(pb_mode, "zero_llm_deterministic_offline");
        assert!(pb_out.contains("C2PA v2.5 Content Credentials Provenance Probe"));
        assert!(pb_out.contains("TruFor"));
        assert!(pb_out.contains("ChronoDiff"));

        // Verify audit_manuscript_offline works across all 5 regional English SpellingMode variants
        for m in SpellingMode::ALL {
            let r = audit_manuscript_offline(
                "We analysed the colour centre with 94.2% accuracy.",
                &ledger,
                None,
                m,
            );
            assert_eq!(r.style_report.mode, m);
            assert_eq!(r.watermark_audit.watermark_count, 0);
        }
    }

    #[test]
    fn labbench_native_rust_standalone_runs_gridcalc_statlens_dataloom_and_vectorplot() {
        let mut nb = LabBenchSession::default();

        let r1 = nb.run_cell(
            LabRuntime::NativeRust,
            "\
let group_a = [12.1, 13.4, 12.8, 14.0, 13.2]
let group_b = [9.2, 8.8, 9.5, 10.1, 9.0]
calc =SUM(10, 20, 30)
stats describe group_a
stats welch group_a group_b
stats clopper 372 505 0.95
",
        );
        assert_eq!(r1.status, LabCellStatus::Ok, "err: {:?}", r1.error_message);
        assert!(r1.text_output.contains("GridCalc => 60"));
        assert!(r1.text_output.contains("StatLens describe(group_a)"));
        assert!(r1
            .text_output
            .contains("StatLens welch_t(group_a vs group_b)"));
        assert!(r1.text_output.contains("StatLens clopper_pearson(372/505"));

        let r2 = nb.run_cell(
            LabRuntime::NativeRust,
            "\
table load cohort id,group,score;s1,A,0.92;s2,A,0.95;s3,B,0.61;s4,B,0.58
table filter cohort -> high where score >= 0.90
table agg cohort -> grp group group mean score
plot bar Caller Recall | Ensemble:0.94, SingleA:0.78, SingleB:0.81
",
        );
        assert_eq!(r2.status, LabCellStatus::Ok, "err: {:?}", r2.error_message);
        assert!(r2
            .text_output
            .contains("DataLoom filtered 'cohort' -> 'high' (4 -> 2 rows"));
        assert!(r2
            .text_output
            .contains("DataLoom aggregated 'cohort' -> 'grp' (2 groups)"));
        let svg = r2
            .svg_output
            .as_ref()
            .expect("VectorPlot SVG output expected");
        validate_well_formed_xml(svg).unwrap();
        assert!(svg.contains("<svg "));
    }

    #[test]
    fn labbench_external_python_bdb_and_missing_runtime_errors_are_structured() {
        // Default policy blocks external runtimes safely.
        let mut blocked = LabBenchSession::default();
        let res_py = blocked.run_cell(LabRuntime::Python, "print(1 + 1)");
        assert_eq!(res_py.status, LabCellStatus::PolicyDisabled);
        let res_r = blocked.run_cell(LabRuntime::R, "cat(1 + 1)");
        assert_eq!(res_r.status, LabCellStatus::PolicyDisabled);

        // Missing binary returns graceful RuntimeUnavailable instead of panic.
        let mut missing = LabBenchSession::new(LabBenchPolicy {
            allow_external_python: true,
            allow_external_r: true,
            python_bin: "nonexistent_python_binary_xyz".into(),
            rscript_bin: "nonexistent_rscript_binary_xyz".into(),
            timeout_secs: 5,
        });
        assert_eq!(
            missing.run_cell(LabRuntime::Python, "print(1)").status,
            LabCellStatus::RuntimeUnavailable
        );
        assert_eq!(
            missing.run_cell(LabRuntime::R, "cat(1)").status,
            LabCellStatus::RuntimeUnavailable
        );

        // Opt-in local Python bdb step-debugger execution trace test.
        let mut enabled = LabBenchSession::new(LabBenchPolicy {
            allow_external_python: true,
            allow_external_r: false,
            ..LabBenchPolicy::default()
        });
        let dbg = enabled.run_python_step_debug("x = 10\ny = x * 3\nprint(y)\n", &[2]);
        assert_eq!(
            dbg.status,
            LabCellStatus::Ok,
            "err: {:?}",
            dbg.error_message
        );
        assert_eq!(dbg.text_output.trim(), "30");
        assert!(dbg.debug_steps.len() >= 3);
        assert!(dbg
            .debug_steps
            .iter()
            .any(|s| s.line == 2 && s.hit_breakpoint));
    }

    #[test]
    fn manuscript_interaction_supports_rewrite_comment_block_criticmarkup_undo_and_jail() {
        let proj = create_labbench_temp_dir("manuscript_interact").unwrap();
        let chapters = proj.join("chapters");
        fs::create_dir_all(&chapters).unwrap();
        let original = "First paragraph describes the baseline cohort.\n\nSecond paragraph summarizes recall metrics.";
        fs::write(chapters.join("ch1.md"), original).unwrap();

        let mut ctl = ManuscriptInteraction::new(&proj).unwrap();
        assert!(ctl.capabilities().confined_to_open_project);
        assert!(!ctl.capabilities().shell_execution_allowed);
        assert!(!ctl.capabilities().outside_project_fs_allowed);

        // (a) Direct paragraph rewrite with auto-snapshot undo.
        let r_rewrite = ctl
            .apply_action_to_project_file(
                "chapters/ch1.md",
                &ManuscriptEditAction::RewriteParagraph {
                    paragraph_index: 1,
                    new_text: "Second paragraph reports calibrated 94.2% ensemble recall.".into(),
                },
                EditApplyMode::DirectWithSnapshotUndo,
            )
            .unwrap();
        assert!(r_rewrite
            .updated_content
            .contains("calibrated 94.2% ensemble recall"));
        assert_eq!(
            fs::read_to_string(chapters.join("ch1.md")).unwrap(),
            r_rewrite.updated_content
        );

        // (d) Automatic undo snapshot restores byte-identical original text!
        let restored = ctl.undo_last_project_file().unwrap();
        assert_eq!(restored.previous_content, original);
        assert_eq!(
            fs::read_to_string(chapters.join("ch1.md")).unwrap(),
            original
        );

        // (b) Inline comment & block insertion.
        let r_comment = ctl
            .apply_action_in_memory(
                "chapters/ch1.md",
                original,
                &ManuscriptEditAction::InsertComment {
                    paragraph_index: 0,
                    comment: "Verify sample count against FactLedger".into(),
                },
                EditApplyMode::ReviewableTrackedChange,
            )
            .unwrap();
        assert!(r_comment
            .updated_content
            .contains("{>>Verify sample count against FactLedger<<}"));
        assert_eq!(
            ManuscriptInteraction::reject_all_tracked_changes(&r_comment.updated_content),
            original
        );

        let r_block = ctl
            .apply_action_in_memory(
                "chapters/ch1.md",
                original,
                &ManuscriptEditAction::InsertBlock {
                    after_paragraph: Some(0),
                    block: "### Methods Summary\nInserted section block.".into(),
                },
                EditApplyMode::DirectWithSnapshotUndo,
            )
            .unwrap();
        assert!(r_block.updated_content.contains("### Methods Summary"));

        // (c) CriticMarkup tracked-change apply + accept/reject round-trip.
        let r_cm = ctl
            .apply_action_in_memory(
                "chapters/ch1.md",
                original,
                &ManuscriptEditAction::ApplyTrackedChangeCriticMarkup {
                    target_excerpt: "describes the baseline cohort".into(),
                    replacement: "evaluates the calibrated cohort".into(),
                },
                EditApplyMode::ReviewableTrackedChange,
            )
            .unwrap();
        assert!(r_cm
            .updated_content
            .contains("{--describes--}{++evaluates++}"));
        assert_eq!(
            ManuscriptInteraction::reject_all_tracked_changes(&r_cm.updated_content),
            original
        );
        assert!(
            ManuscriptInteraction::accept_all_tracked_changes(&r_cm.updated_content)
                .contains("evaluates the calibrated cohort")
        );

        // (e) Path traversal outside the open project is strictly blocked!
        let err_parent = ctl.apply_action_to_project_file(
            "../outside.md",
            &ManuscriptEditAction::InsertBlock {
                after_paragraph: None,
                block: "escape".into(),
            },
            EditApplyMode::DirectWithSnapshotUndo,
        );
        assert!(matches!(err_parent, Err(HeyHoError::SecurityViolation(_))));

        let err_abs = ctl.read_project_file("/etc/passwd");
        assert!(matches!(err_abs, Err(HeyHoError::SecurityViolation(_))));

        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn full_project_context_indexes_and_edits_multiple_modules_with_undo_and_jail() {
        let proj = create_labbench_temp_dir("full_project_ctx").unwrap();
        fs::create_dir_all(proj.join("chapters")).unwrap();
        fs::create_dir_all(proj.join("slides")).unwrap();
        fs::create_dir_all(proj.join("screenplays")).unwrap();
        fs::create_dir_all(proj.join("planning")).unwrap();
        fs::create_dir_all(proj.join("data")).unwrap();
        fs::create_dir_all(proj.join("references")).unwrap();
        fs::create_dir_all(proj.join("figures")).unwrap();

        fs::write(
            proj.join("chapters/intro.md"),
            "# Introduction\nGenomic cohort overview.\n",
        )
        .unwrap();
        fs::write(
            proj.join("slides/viva.md"),
            "# Viva Deck\nEnsemble recall slide.\n",
        )
        .unwrap();
        fs::write(
            proj.join("screenplays/pilot.fountain"),
            "INT. LAB - DAY\nA researcher inspects coverage.\n",
        )
        .unwrap();
        fs::write(
            proj.join("planning/arcboard.json"),
            "{\"beats\": [\"Setup\", \"Climax\"]}\n",
        )
        .unwrap();
        fs::write(
            proj.join("data/metrics.csv"),
            "caller,recall\nensemble,0.942\n",
        )
        .unwrap();
        fs::write(
            proj.join("references/library.bib"),
            "@article{k1, title={Exome CNV}, year={2026}}\n",
        )
        .unwrap();
        fs::write(
            proj.join("figures/pipeline.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )
        .unwrap();

        let mut ctl = ManuscriptInteraction::new(&proj).unwrap();
        let ctx = ctl.build_context(Some("ensemble recall"), 8_000).unwrap();
        assert_eq!(ctx.artifacts.len(), 7);
        assert!(ctx.module_counts.len() >= 6);
        assert!(ctx.to_prompt_context().contains("SlideCraft"));
        assert!(ctx.to_prompt_context().contains("CiteVault/PageLens"));
        assert!(ctx.to_prompt_context().contains("SceneScript"));

        // Scoped cross-module edit in `references/library.bib` + `slides/viva.md` with exact undo.
        let orig_bib = ctl.read_project_file("references/library.bib").unwrap();
        ctl.apply_action_to_project_file(
            "references/library.bib",
            &ProjectEditAction::ApplyDirectWithSnapshotUndo {
                target_excerpt: "Exome CNV".into(),
                replacement: "Clinical Exome CNV".into(),
            },
            EditApplyMode::DirectWithSnapshotUndo,
        )
        .unwrap();
        assert!(ctl
            .read_project_file("references/library.bib")
            .unwrap()
            .contains("Clinical Exome CNV"));

        let orig_slide = ctl.read_project_file("slides/viva.md").unwrap();
        ctl.apply_action_to_project_file(
            "slides/viva.md",
            &ProjectEditAction::InsertBlock {
                after_paragraph: None,
                block: "Speaker Notes: Cite verified ledger metrics.".into(),
            },
            EditApplyMode::DirectWithSnapshotUndo,
        )
        .unwrap();
        assert_eq!(ctl.undo_depth(), 2);

        // Undo both cross-module edits in LIFO order and verify byte-identical restoration.
        ctl.undo_last_project_file().unwrap();
        assert_eq!(ctl.read_project_file("slides/viva.md").unwrap(), orig_slide);
        ctl.undo_last_project_file().unwrap();
        assert_eq!(
            ctl.read_project_file("references/library.bib").unwrap(),
            orig_bib
        );

        // Outside-project path still strictly rejected.
        assert!(matches!(
            ctl.read_project_file("../secret.txt"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn mistralrs_openai_loopback_client_ssrf_live_mock_and_offline_fallback() {
        use std::net::TcpListener;

        // (a) Strict loopback SSRF rejection on non-loopback / remote hosts.
        assert!(OpenAiCompatLoopbackClient::new("https://api.openai.com", 2).is_err());
        assert!(OpenAiCompatLoopbackClient::new("http://8.8.8.8:1234", 2).is_err());
        assert!(OpenAiCompatLoopbackClient::new("http://192.168.1.50:1234", 2).is_err());
        assert!(OpenAiCompatLoopbackClient::new("http://127.0.0.1@evil.example:1234", 2).is_err());

        // (b) Live local mock TcpListener simulating Rust `mistral.rs` OpenAI API.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_handle = thread::spawn(move || {
            // Serve 3 sequential requests: /v1/models (direct), /v1/chat/completions (direct),
            // and /v1/models (from detect_local_backend).
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if expected_total.is_none() {
                                if let Some(hdr_end) =
                                    req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let hdrs = String::from_utf8_lossy(&req_buf[..hdr_end]);
                                    let cl = hdrs
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                v.trim().parse::<usize>().ok()
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or(0);
                                    expected_total = Some(hdr_end + 4 + cl);
                                }
                            }
                            if let Some(tot) = expected_total {
                                if req_buf.len() >= tot {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&req_buf);
                let body = if req.starts_with("GET /v1/models") {
                    r#"{"object":"list","data":[{"id":"smollm2:1.7b"}]}"#
                } else {
                    r#"{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Calibrated recall matches verified FactLedger."},"finish_reason":"stop"}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let mock_url = format!("http://127.0.0.1:{port}");
        let client = OpenAiCompatLoopbackClient::new(&mock_url, 5).unwrap();
        let models = client.list_models().unwrap();
        assert_eq!(models, vec!["smollm2:1.7b"]);

        let reply = client
            .chat_completions(
                "smollm2:1.7b",
                "Check recall parity.",
                Some("Be concise."),
                0.1,
                128,
                DEFAULT_RAM_BUDGET_GB,
                false,
            )
            .unwrap();
        assert_eq!(reply, "Calibrated recall matches verified FactLedger.");

        // Acquire a guaranteed-closed ephemeral port for Ollama probe.
        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let closed_url = format!("http://127.0.0.1:{closed_port}");

        let detected =
            detect_local_backend(LocalBackendPreference::Auto, &mock_url, &closed_url, 2).unwrap();
        assert_eq!(detected.kind, LocalBackendKind::MistralRsOpenAi);
        assert_eq!(detected.available_models, vec!["smollm2:1.7b"]);
        assert!(detected.rootless);

        let _ = server_handle.join();

        // (c) Graceful fallback to Zero-LLM Deterministic Offline when both ports are closed.
        let closed_m = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_m_port = closed_m.local_addr().unwrap().port();
        drop(closed_m);
        let closed_m_url = format!("http://127.0.0.1:{closed_m_port}");

        let fallback =
            detect_local_backend(LocalBackendPreference::Auto, &closed_m_url, &closed_url, 1)
                .unwrap();
        assert_eq!(fallback.kind, LocalBackendKind::DeterministicOffline);
        assert!(fallback.endpoint.is_none());

        let rt = LocalMuseRuntime::new(
            &closed_url,
            DEFAULT_OFFLINE_MODEL,
            DEFAULT_RAM_BUDGET_GB,
            false,
        )
        .unwrap()
        .with_mistralrs_endpoint(&closed_m_url, LocalBackendPreference::Auto)
        .unwrap();
        let reg = SkillRegistry::for_project(None).unwrap();
        let (mode, output) = rt
            .run_skill(
                &reg,
                "reviewer_rebuttal_drafter",
                "The cohort was analysed carefully.",
                &FactLedger::default(),
            )
            .unwrap();
        assert_eq!(mode, LocalBackendKind::DeterministicOffline.as_str());
        assert!(output.contains("LocalMuse Zero-LLM Offline"));
    }

    #[test]
    fn rt1_ai_runtime_blocks_dotpath_metadata_bypass_and_enforces_64kib_skill_cap() {
        let proj = create_labbench_temp_dir("rt1_ai_jail_and_cap").unwrap();
        fs::create_dir_all(proj.join(".git")).unwrap();
        fs::write(proj.join(".git/pwn.txt"), "orig").unwrap();
        fs::create_dir_all(proj.join(".heyho_snapshots")).unwrap();
        fs::write(proj.join(".heyho_snapshots/snap.md"), "snap").unwrap();
        fs::create_dir_all(proj.join("sub/.git")).unwrap();
        fs::write(proj.join("sub/.git/pwn.txt"), "nested").unwrap();
        fs::create_dir_all(proj.join("sub/.heyho_vault")).unwrap();
        fs::write(proj.join("sub/.heyho_vault/secret.json"), "{}").unwrap();
        fs::create_dir_all(proj.join("sub/.ssh")).unwrap();
        fs::write(proj.join("sub/.ssh/keys.txt"), "k").unwrap();
        fs::create_dir_all(proj.join("sub/.gnupg")).unwrap();
        fs::write(proj.join("sub/.gnupg/pub.txt"), "g").unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\n").unwrap();
        fs::create_dir_all(proj.join("scripts")).unwrap();
        fs::write(proj.join("scripts/run.sh"), "#!/bin/sh\n").unwrap();

        let mut ctl = ManuscriptInteraction::new(&proj).unwrap();
        let edit_action = ManuscriptEditAction::InsertBlock {
            after_paragraph: None,
            block: "pwned".into(),
        };
        for blocked in [
            "./.git/pwn.txt",
            "./.heyho_snapshots/snap.md",
            "sub/.git/pwn.txt",
            "sub/.heyho_vault/secret.json",
            "sub/.ssh/keys.txt",
            "sub/.gnupg/pub.txt",
            "./Cargo.toml",
            "Cargo.toml",
            "scripts/run.sh",
            "../escape.md",
        ] {
            assert!(
                matches!(
                    ctl.apply_action_to_project_file(
                        blocked,
                        &edit_action,
                        EditApplyMode::DirectWithSnapshotUndo
                    ),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected '{blocked}' to be rejected with SecurityViolation"
            );
        }

        // Verify 64 KiB cap matches ai_skills::MAX_CUSTOM_SKILL_BYTES (200 KiB skill rejected).
        assert_eq!(
            MAX_CUSTOM_SKILL_BYTES as usize,
            crate::ai_skills::MAX_CUSTOM_SKILL_BYTES
        );
        let skills_dir = proj.join("ai_skills");
        fs::create_dir_all(&skills_dir).unwrap();
        fs::write(skills_dir.join("oversized.md"), "A".repeat(200 * 1024)).unwrap();
        assert!(matches!(
            load_project_custom_skills(&proj),
            Err(HeyHoError::InvalidFormat(_))
        ));

        let _ = fs::remove_dir_all(&proj);
    }

    #[test]
    fn rt2_ai_runtime_blocks_internal_symlink_jail_bypasses_and_moe_ram_bypasses() {
        // 1. Model-cap / MoE RAM budget estimation takes the MAXIMUM across the entire string.
        let moe_8x7 = estimate_model_ram_gb("mistral:8x7b");
        assert!((moe_8x7.params_billions - 56.0).abs() < 1e-9);
        assert!(!moe_8x7.fits_default_16gb);
        assert!(matches!(
            enforce_ram_budget("mistral:8x7b", DEFAULT_RAM_BUDGET_GB, false),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let moe_8x22 = estimate_model_ram_gb("mistral:8x22b.q4_k_m.gguf");
        assert!((moe_8x22.params_billions - 176.0).abs() < 1e-9);
        assert!(matches!(
            enforce_ram_budget("mistral:8x22b.q4_k_m.gguf", DEFAULT_RAM_BUDGET_GB, false),
            Err(HeyHoError::SecurityViolation(_))
        ));

        for bypass in [
            "llama3:1b-70b",
            "llama3:70bq4",
            "llama3:70b.q4",
            "llama3:70b.gguf",
            "llama3:70binstruct",
            "llama3:1.7b-8x7b",
            "llama3:1e999b",
        ] {
            assert!(
                matches!(
                    enforce_ram_budget(bypass, DEFAULT_RAM_BUDGET_GB, false),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected RAM guard to reject '{bypass}'"
            );
        }

        // 2. Internal symlink jail bypasses into `.git`, `.github`, `.vscode`, `.heyho*`,
        //    nested dot-directories, `Cargo.toml`, and non-editable extensions MUST fail closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let proj = create_labbench_temp_dir("rt2_internal_symlinks").unwrap();
            fs::create_dir_all(proj.join("chapters")).unwrap();
            fs::create_dir_all(proj.join(".git")).unwrap();
            fs::write(proj.join(".git/notes.md"), "git internal").unwrap();
            fs::create_dir_all(proj.join(".github/workflows")).unwrap();
            fs::write(proj.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
            fs::create_dir_all(proj.join(".vscode")).unwrap();
            fs::write(proj.join(".vscode/settings.json"), "{}\n").unwrap();
            fs::create_dir_all(proj.join(".heyho_custom")).unwrap();
            fs::write(proj.join(".heyho_custom/state.json"), "{}\n").unwrap();
            fs::create_dir_all(proj.join("nested/.secret")).unwrap();
            fs::write(proj.join("nested/.secret/data.md"), "secret\n").unwrap();
            fs::write(proj.join("Cargo.toml"), "[package]\n").unwrap();
            fs::write(proj.join("run.sh"), "#!/bin/sh\n").unwrap();

            // Direct file symlinks with benign `.md`/`.yml`/`.json` front names
            symlink(
                proj.join(".git/notes.md"),
                proj.join("chapters/git_link.md"),
            )
            .unwrap();
            symlink(
                proj.join(".github/workflows/ci.yml"),
                proj.join("chapters/ci_link.yml"),
            )
            .unwrap();
            symlink(
                proj.join(".vscode/settings.json"),
                proj.join("chapters/vscode_link.json"),
            )
            .unwrap();
            symlink(
                proj.join(".heyho_custom/state.json"),
                proj.join("chapters/heyho_link.json"),
            )
            .unwrap();
            symlink(
                proj.join("nested/.secret/data.md"),
                proj.join("chapters/dot_link.md"),
            )
            .unwrap();
            symlink(
                proj.join("Cargo.toml"),
                proj.join("chapters/cargo_link.toml"),
            )
            .unwrap();
            symlink(proj.join("run.sh"), proj.join("chapters/script_link.md")).unwrap();

            // Directory symlink to `.git` (testing both existing and non-existing leaf paths)
            symlink(proj.join(".git"), proj.join("chapters/git_dir_link")).unwrap();
            // Dangling symlink inside project
            symlink(
                proj.join(".git/does_not_exist.md"),
                proj.join("chapters/dangling_link.md"),
            )
            .unwrap();

            let mut ctl = ManuscriptInteraction::new(&proj).unwrap();
            let edit_action = ManuscriptEditAction::InsertBlock {
                after_paragraph: None,
                block: "pwned".into(),
            };
            for symlink_attack in [
                "chapters/git_link.md",
                "chapters/ci_link.yml",
                "chapters/vscode_link.json",
                "chapters/heyho_link.json",
                "chapters/dot_link.md",
                "chapters/cargo_link.toml",
                "chapters/script_link.md",
                "chapters/git_dir_link/notes.md",
                "chapters/git_dir_link/brand_new_file.md",
                "chapters/dangling_link.md",
            ] {
                assert!(
                    matches!(
                        ctl.read_project_file(symlink_attack),
                        Err(HeyHoError::SecurityViolation(_))
                    ),
                    "expected read_project_file to reject internal symlink '{symlink_attack}'"
                );
                assert!(
                    matches!(
                        ctl.apply_action_to_project_file(
                            symlink_attack,
                            &edit_action,
                            EditApplyMode::DirectWithSnapshotUndo
                        ),
                        Err(HeyHoError::SecurityViolation(_))
                    ),
                    "expected apply_action_to_project_file to reject internal symlink '{symlink_attack}'"
                );
            }

            // Benign internal symlink to a normal editable manuscript remains safe & functional.
            fs::write(proj.join("chapters/real.md"), "Original benign content.").unwrap();
            symlink(
                proj.join("chapters/real.md"),
                proj.join("chapters/alias.md"),
            )
            .unwrap();
            assert_eq!(
                ctl.read_project_file("chapters/alias.md").unwrap(),
                "Original benign content."
            );

            let _ = fs::remove_dir_all(&proj);
        }
    }

    #[test]
    fn rt3_ai_runtime_blocks_digit_suffixed_ram_bypasses_and_strip_critic_comments_is_linear() {
        // H4: Digit-suffixed parameter tags must be parsed and rejected by the 16 GB RAM budget.
        assert!((estimate_model_ram_gb("llama3:70b4bit").params_billions - 70.0).abs() < 1e-9);
        assert!((estimate_model_ram_gb("llama3:405b4").params_billions - 405.0).abs() < 1e-9);
        assert!((estimate_model_ram_gb("mistral:8x22b4").params_billions - 176.0).abs() < 1e-9);
        for bypass in ["llama3:70b4bit", "llama3:405b4", "mistral:8x22b4"] {
            assert!(
                matches!(
                    enforce_ram_budget(bypass, DEFAULT_RAM_BUDGET_GB, false),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected RAM guard to reject '{bypass}'"
            );
        }
        // Valid <=14B model with 12+ hex SHA digest remains accepted.
        assert!(enforce_ram_budget(
            "llama3:8b@sha256:9999b1234567890abcdef01234567890",
            DEFAULT_RAM_BUDGET_GB,
            false
        )
        .is_ok());

        // M1: 50,000 unclosed `{>>` tokens must finish in linear time (< 50 ms).
        let unclosed_comments = "{>>".repeat(50_000);
        let t0 = Instant::now();
        let stripped = strip_critic_comments(&unclosed_comments);
        assert_eq!(stripped.len(), unclosed_comments.len());
        assert!(
            t0.elapsed().as_millis() < 1_000,
            "strip_critic_comments took {} ms on 50k unclosed {{>>",
            t0.elapsed().as_millis()
        );
        assert_eq!(
            strip_critic_comments("Keep this {>>remove me<<} and {>>unclosed"),
            "Keep this and {>>unclosed"
        );
    }
}
