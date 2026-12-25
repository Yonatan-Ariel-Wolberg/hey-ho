//! **`RigCheck` Rootless Runtime Detector & Opt-In Bootstrapper** — Offline Probe & Verified User-Space Setup Plans.
//!
//! - **Crate / Layer:** `heyho-core` (Rootless Operations & Toolchain Bootstrap Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-wide `#![forbid(unsafe_code)]`; strictly
//!   user-space target paths (`~/.local/share/hey-ho/{tex,ai}` on Unix,
//!   `%LOCALAPPDATA%\hey-ho\{tex,ai}` on Windows), zero `sudo`, zero `HKLM`, 100% read-only
//!   offline `detect_runtimes()`, dry-run default (`executed: false`), and hard fail-closed
//!   refusal of any network download unless BOTH `confirm_download == true` AND a valid
//!   pinned 64-hex SHA-256 checksum are verified before execution.
//! - **Key Public APIs:** `RUNTIME_PROBED_TOOLS`, `TexEngine`, `AiBackend`,
//!   `RuntimeProbe`, `RuntimeDetectionReport`, `TurboEcoProfile`, `BootstrapPlan`,
//!   `BootstrapExecOptions`, `BootstrapExecResult`, `user_data_root`, `detect_runtimes`,
//!   `detect_runtimes_with_roots`, `plan_tex_bootstrap`, `plan_ai_bootstrap`,
//!   `validate_sha256_hex`, `verify_artifact_sha256`, `verify_and_stage_local_artifact`,
//!   `execute_bootstrap_plan`.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write_bytes, safe_join};
use crate::json::JsonValue;
use crate::sha256::{sha256_file, sha256_hex};
use crate::vault::{ct_eq, enforce_rootless_unprivileged};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Complete inventory of optional external runtimes probed offline by [`detect_runtimes`].
pub const RUNTIME_PROBED_TOOLS: [(&str, &str); 8] = [
    ("pdflatex", "tex"),
    ("biber", "tex"),
    ("tectonic", "tex"),
    ("typst", "tex"),
    ("mistralrs-server", "ai"),
    ("ollama", "ai"),
    ("python3", "compute"),
    ("Rscript", "compute"),
];

/// Default local model for the 16 GB Laptop Turbo-Eco profile.
pub const DEFAULT_TURBO_ECO_MODEL: &str = "smollm2:1.7b-q8_0";

/// Supported opt-in rootless TeX / Typst engines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TexEngine {
    Tectonic,
    TinyTex,
    Typst,
}

impl TexEngine {
    /// Parses `"tectonic"`, `"tinytex"`, or `"typst"` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tectonic" => Ok(Self::Tectonic),
            "tinytex" | "tiny-tex" => Ok(Self::TinyTex),
            "typst" => Ok(Self::Typst),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unsupported TeX/typesetting bootstrap engine '{other}' (expected: tectonic | tinytex | typst)"
            ))),
        }
    }

    /// Canonical engine identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tectonic => "tectonic",
            Self::TinyTex => "tinytex",
            Self::Typst => "typst",
        }
    }
}

/// Supported opt-in rootless local loopback AI inference backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiBackend {
    MistralRs,
    Ollama,
}

impl AiBackend {
    /// Parses `"mistralrs"` (or `"mistral.rs"`) or `"ollama"` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mistralrs" | "mistral.rs" | "mistral-rs" => Ok(Self::MistralRs),
            "ollama" => Ok(Self::Ollama),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unsupported local AI bootstrap backend '{other}' (expected: mistralrs | ollama)"
            ))),
        }
    }

    /// Canonical backend identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MistralRs => "mistralrs",
            Self::Ollama => "ollama",
        }
    }
}

/// Read-only probe result for a single optional external runtime tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProbe {
    pub name: String,
    pub category: String,
    pub available: bool,
    pub path: Option<PathBuf>,
    pub source: String,
}

impl RuntimeProbe {
    /// Serializes this probe result into a deterministic JSON object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("category".into(), JsonValue::String(self.category.clone()));
        m.insert("available".into(), JsonValue::Bool(self.available));
        m.insert(
            "path".into(),
            match &self.path {
                Some(p) => JsonValue::String(p.display().to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert("source".into(), JsonValue::String(self.source.clone()));
        JsonValue::Object(m)
    }
}

/// Complete offline read-only runtime probe report across `PATH` and Hey-Ho user-space directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeDetectionReport {
    pub tex_dir: PathBuf,
    pub ai_dir: PathBuf,
    pub offline_read_only: bool,
    pub rootless: bool,
    pub runtimes: Vec<RuntimeProbe>,
}

impl RuntimeDetectionReport {
    /// Looks up a probed runtime by tool name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&RuntimeProbe> {
        self.runtimes.iter().find(|r| r.name == name)
    }

    /// Serializes this runtime detection report into JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        let mut by_name = BTreeMap::new();
        for rt in &self.runtimes {
            by_name.insert(rt.name.clone(), JsonValue::Bool(rt.available));
        }
        map.insert(
            "tex_user_dir".into(),
            JsonValue::String(self.tex_dir.display().to_string()),
        );
        map.insert(
            "ai_user_dir".into(),
            JsonValue::String(self.ai_dir.display().to_string()),
        );
        map.insert(
            "offline_read_only".into(),
            JsonValue::Bool(self.offline_read_only),
        );
        map.insert("rootless".into(), JsonValue::Bool(self.rootless));
        map.insert("summary".into(), JsonValue::Object(by_name));
        map.insert(
            "runtimes".into(),
            JsonValue::Array(self.runtimes.iter().map(RuntimeProbe::to_json).collect()),
        );
        JsonValue::Object(map)
    }
}

/// Pre-configured 16 GB Laptop Turbo-Eco local AI inference guardrails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurboEcoProfile {
    pub profile_name: String,
    pub model: String,
    pub kv_cache_quantization: String,
    pub flash_attention: bool,
    pub max_loaded_models: u32,
    pub keep_alive: String,
    pub bind_host: String,
    pub bind_port: u16,
}

impl TurboEcoProfile {
    /// Builds the default 16 GB Laptop Turbo-Eco profile bound strictly to `127.0.0.1`.
    #[must_use]
    pub fn for_backend(backend: AiBackend, model: &str) -> Self {
        let port = match backend {
            AiBackend::MistralRs => 1234,
            AiBackend::Ollama => 11434,
        };
        Self {
            profile_name: "16GB-Laptop-Turbo-Eco".into(),
            model: model.to_string(),
            kv_cache_quantization: "q8_0".into(),
            flash_attention: true,
            max_loaded_models: 1,
            keep_alive: "3m".into(),
            bind_host: "127.0.0.1".into(),
            bind_port: port,
        }
    }

    /// Serializes the Turbo-Eco profile into JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "profile_name".into(),
            JsonValue::String(self.profile_name.clone()),
        );
        m.insert("model".into(), JsonValue::String(self.model.clone()));
        m.insert(
            "kv_cache_quantization".into(),
            JsonValue::String(self.kv_cache_quantization.clone()),
        );
        m.insert(
            "flash_attention".into(),
            JsonValue::Bool(self.flash_attention),
        );
        m.insert(
            "max_loaded_models".into(),
            JsonValue::Number(f64::from(self.max_loaded_models)),
        );
        m.insert(
            "keep_alive".into(),
            JsonValue::String(self.keep_alive.clone()),
        );
        m.insert(
            "bind_host".into(),
            JsonValue::String(self.bind_host.clone()),
        );
        m.insert(
            "bind_port".into(),
            JsonValue::Number(f64::from(self.bind_port)),
        );
        JsonValue::Object(m)
    }
}

/// Declarative, dry-run-by-default rootless bootstrap plan for TeX/Typst or Local AI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapPlan {
    pub kind: String,
    pub target_name: String,
    pub target_dir: PathBuf,
    pub rootless: bool,
    pub executed: bool,
    pub confirm_download_required: bool,
    pub sha256_verification_required: bool,
    pub download_url: String,
    pub checksum_manifest_url: String,
    pub expected_sha256: Option<String>,
    pub commands: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub turbo_eco: Option<TurboEcoProfile>,
    pub builtin_fallback: String,
    pub notes: Vec<String>,
}

impl BootstrapPlan {
    /// Serializes the bootstrap plan to deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".into(), JsonValue::String(self.kind.clone()));
        m.insert("target".into(), JsonValue::String(self.target_name.clone()));
        m.insert(
            "target_dir".into(),
            JsonValue::String(self.target_dir.display().to_string()),
        );
        m.insert("rootless".into(), JsonValue::Bool(self.rootless));
        m.insert("executed".into(), JsonValue::Bool(self.executed));
        m.insert(
            "confirm_download_required".into(),
            JsonValue::Bool(self.confirm_download_required),
        );
        m.insert(
            "sha256_verification_required".into(),
            JsonValue::Bool(self.sha256_verification_required),
        );
        m.insert(
            "download_url".into(),
            JsonValue::String(self.download_url.clone()),
        );
        m.insert(
            "checksum_manifest_url".into(),
            JsonValue::String(self.checksum_manifest_url.clone()),
        );
        m.insert(
            "expected_sha256".into(),
            match &self.expected_sha256 {
                Some(h) => JsonValue::String(h.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "commands".into(),
            JsonValue::Array(
                self.commands
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        let mut env_map = BTreeMap::new();
        for (k, v) in &self.env_overrides {
            env_map.insert(k.clone(), JsonValue::String(v.clone()));
        }
        m.insert("env_overrides".into(), JsonValue::Object(env_map));
        if let Some(te) = &self.turbo_eco {
            m.insert("turbo_eco".into(), te.to_json());
        }
        m.insert(
            "builtin_fallback".into(),
            JsonValue::String(self.builtin_fallback.clone()),
        );
        m.insert(
            "notes".into(),
            JsonValue::Array(
                self.notes
                    .iter()
                    .map(|n| JsonValue::String(n.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Execution options for [`execute_bootstrap_plan`]. Defaults to dry-run (`confirm_download = false`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapExecOptions {
    /// Must be explicitly `true` to permit any network download. Defaults to `false` (dry-run).
    pub confirm_download: bool,
    /// Pinned 64-character hexadecimal SHA-256 checksum required when `confirm_download == true`.
    pub expected_sha256: Option<String>,
}

/// Structured outcome of [`execute_bootstrap_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapExecResult {
    pub executed: bool,
    pub dry_run: bool,
    pub verified_sha256: Option<String>,
    pub staged_artifact: Option<PathBuf>,
    pub message: String,
    pub plan: BootstrapPlan,
}

impl BootstrapExecResult {
    /// Serializes the bootstrap execution outcome into JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("executed".into(), JsonValue::Bool(self.executed));
        m.insert("dry_run".into(), JsonValue::Bool(self.dry_run));
        m.insert(
            "verified_sha256".into(),
            match &self.verified_sha256 {
                Some(h) => JsonValue::String(h.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "staged_artifact".into(),
            match &self.staged_artifact {
                Some(p) => JsonValue::String(p.display().to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert("message".into(), JsonValue::String(self.message.clone()));
        m.insert("plan".into(), self.plan.to_json());
        JsonValue::Object(m)
    }
}

/// Resolves the rootless Hey-Ho user-space data directory:
/// - Unix: `$XDG_DATA_HOME/hey-ho` or `$HOME/.local/share/hey-ho`
/// - Windows: `%LOCALAPPDATA%\hey-ho`
#[must_use]
pub fn user_data_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("hey-ho");
            }
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return PathBuf::from(profile)
                    .join("AppData")
                    .join("Local")
                    .join("hey-ho");
            }
        }
        PathBuf::from(".hey-ho-local")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("hey-ho");
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("hey-ho");
            }
        }
        PathBuf::from(".local").join("share").join("hey-ho")
    }
}

/// Returns candidate executable filenames for a binary name on the current platform.
fn candidate_bin_names(name: &str) -> Vec<String> {
    if cfg!(windows) {
        if name.ends_with(".exe") {
            vec![name.to_string()]
        } else {
            vec![
                format!("{name}.exe"),
                format!("{name}.cmd"),
                name.to_string(),
            ]
        }
    } else {
        vec![name.to_string()]
    }
}

fn find_executable_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    for cand in candidate_bin_names(name) {
        let p = dir.join(&cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_executable_in_tree(root: &Path, name: &str, max_depth: usize) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    if let Some(hit) = find_executable_in_dir(root, name) {
        return Some(hit);
    }
    if max_depth == 0 {
        return None;
    }
    let entries = fs::read_dir(root).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            subdirs.push(path);
        }
    }
    subdirs.sort();
    for sub in subdirs {
        if let Some(hit) = find_executable_in_tree(&sub, name, max_depth - 1) {
            return Some(hit);
        }
    }
    None
}

/// 100% read-only offline probe of `PATH` and user-space `~/.local/share/hey-ho/{tex,ai}`
/// (`%LOCALAPPDATA%\hey-ho\{tex,ai}` on Windows) for `pdflatex`, `biber`, `tectonic`,
/// `typst`, `mistralrs-server`, `ollama`, `python3`, and `Rscript`.
#[must_use]
pub fn detect_runtimes() -> RuntimeDetectionReport {
    let data_root = user_data_root();
    let path_dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    detect_runtimes_with_roots(&data_root, &path_dirs)
}

/// Testable read-only runtime detector accepting explicit user-space root and `PATH` directories.
#[must_use]
pub fn detect_runtimes_with_roots(
    data_root: &Path,
    path_dirs: &[PathBuf],
) -> RuntimeDetectionReport {
    let tex_dir = data_root.join("tex");
    let ai_dir = data_root.join("ai");
    let mut runtimes = Vec::with_capacity(RUNTIME_PROBED_TOOLS.len());

    for &(tool, category) in &RUNTIME_PROBED_TOOLS {
        let managed_root = match category {
            "tex" => Some(tex_dir.as_path()),
            "ai" => Some(ai_dir.as_path()),
            _ => None,
        };
        let mut found: Option<(PathBuf, &'static str)> = None;

        // 1. Check Hey-Ho user-space managed directory first (up to depth 3 for bin/<arch> layouts)
        if let Some(mroot) = managed_root {
            if let Some(p) = find_executable_in_tree(mroot, tool, 3) {
                found = Some((p, "user_space_heyho"));
            }
        }
        // 2. Fallback to read-only PATH scan
        if found.is_none() {
            for dir in path_dirs {
                if let Some(p) = find_executable_in_dir(dir, tool) {
                    found = Some((p, "path"));
                    break;
                }
            }
        }

        let (available, path, source) = match found {
            Some((p, src)) => (true, Some(p), src.to_string()),
            None => (false, None, "missing".to_string()),
        };
        runtimes.push(RuntimeProbe {
            name: tool.to_string(),
            category: category.to_string(),
            available,
            path,
            source,
        });
    }

    RuntimeDetectionReport {
        tex_dir,
        ai_dir,
        offline_read_only: true,
        rootless: true,
        runtimes,
    }
}

/// Builds a dry-run-by-default rootless TeX / Typst bootstrap plan for
/// `"tectonic"`, `"tinytex"`, or `"typst"`.
///
/// Strictly targets user-space `~/.local/share/hey-ho/tex/<engine>` (Unix) or
/// `%LOCALAPPDATA%\hey-ho\tex\<engine>` (Windows), never invokes `sudo` or writes to `HKLM`,
/// and always defaults to `executed = false` (dry-run).
pub fn plan_tex_bootstrap(engine: &str) -> Result<BootstrapPlan> {
    plan_tex_bootstrap_in(engine, &user_data_root())
}

/// Validates that a user-space bootstrap root directory contains no traversal (`..`),
/// NUL/control characters, or shell-breaking characters interpolated into dry-run commands.
fn validate_safe_bootstrap_root(dir: &Path) -> Result<()> {
    let raw = dir.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "bootstrap target directory must not be empty".into(),
        ));
    }
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\0' | '"' | '\'' | '`' | '$' | ';' | '&' | '|' | '<' | '>'
            )
    }) {
        return Err(HeyHoError::SecurityViolation(format!(
            "unsafe control or shell metacharacters in bootstrap target directory '{}'",
            dir.display()
        )));
    }
    for comp in dir.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(HeyHoError::SecurityViolation(format!(
                "path traversal ('..') rejected in bootstrap target directory '{}'",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Validates a model identifier against a strict allowlist preventing shell/flag injection
/// and path traversal (`--model` must start with an alphanumeric char, stay <= 128 chars,
/// contain only `[A-Za-z0-9._:/@-]`, and contain no `..` or `//`).
fn validate_safe_model_id(raw_model: &str) -> Result<()> {
    if raw_model.is_empty() || raw_model.len() > 128 {
        return Err(HeyHoError::SecurityViolation(format!(
            "AI model identifier length out of safe bounds (1..=128): '{raw_model}'"
        )));
    }
    let mut chars = raw_model.chars();
    let first = chars.next().unwrap_or('\0');
    if !first.is_ascii_alphanumeric() {
        return Err(HeyHoError::SecurityViolation(format!(
            "AI model identifier must start with an ASCII letter or digit (blocks flag/path injection): '{raw_model}'"
        )));
    }
    if raw_model.contains("..") || raw_model.contains("//") {
        return Err(HeyHoError::SecurityViolation(format!(
            "path traversal sequence rejected in AI model identifier '{raw_model}'"
        )));
    }
    if !raw_model
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'))
    {
        return Err(HeyHoError::SecurityViolation(format!(
            "unsafe characters in AI model identifier '{raw_model}'"
        )));
    }
    Ok(())
}

/// Testable variant of [`plan_tex_bootstrap`] accepting an explicit user-space root directory.
pub fn plan_tex_bootstrap_in(engine: &str, data_root: &Path) -> Result<BootstrapPlan> {
    validate_safe_bootstrap_root(data_root)?;
    let eng = TexEngine::parse(engine)?;
    let target_dir = data_root.join("tex").join(eng.as_str());
    let target_display = target_dir.display().to_string();
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("HEYHO_TEX_ROOT".into(), target_display.clone());

    let (download_url, checksum_url, commands, fallback, notes) = match eng {
        TexEngine::Tectonic => (
            if cfg!(windows) {
                "https://github.com/tectonic-typesetting/tectonic/releases/latest/download/tectonic-x86_64-pc-windows-msvc.zip".to_string()
            } else if cfg!(target_os = "macos") {
                "https://github.com/tectonic-typesetting/tectonic/releases/latest/download/tectonic-aarch64-apple-darwin.tar.gz".to_string()
            } else {
                "https://github.com/tectonic-typesetting/tectonic/releases/latest/download/tectonic-x86_64-unknown-linux-gnu.tar.gz".to_string()
            },
            "https://github.com/tectonic-typesetting/tectonic/releases/latest".to_string(),
            vec![
                format!("mkdir -p \"{target_display}/bin\""),
                format!("# Download verified Tectonic release archive and verify SHA-256 before extracting into \"{target_display}/bin\""),
                format!("# Add user-space bin directory to PATH: \"{target_display}/bin\" (100% rootless per-user install)"),
            ],
            "PageLens pure-Rust Native PDF 1.4 writer (`hey-ho pdf native`) + pure-Rust LaTeX/Typst emitters".to_string(),
            vec![
                "Dry-run default: executed=false; pass --confirm-download AND --sha256 <64-hex> to download.".into(),
                "100% rootless user-space install under ~/.local/share/hey-ho/tex/tectonic (%LOCALAPPDATA%\\hey-ho\\tex\\tectonic).".into(),
                "Self-contained XeTeX-compatible engine; requires zero root privileges or system TeX Live packages.".into(),
            ],
        ),
        TexEngine::TinyTex => {
            env_overrides.insert("TINYTEX_DIR".into(), target_display.clone());
            (
                if cfg!(windows) {
                    "https://yihui.org/tinytex/TinyTeX-1.zip".to_string()
                } else if cfg!(target_os = "macos") {
                    "https://yihui.org/tinytex/TinyTeX-1.tgz".to_string()
                } else {
                    "https://yihui.org/tinytex/TinyTeX-1.tar.gz".to_string()
                },
                "https://github.com/rstudio/tinytex-releases/releases".to_string(),
                vec![
                    format!("mkdir -p \"{target_display}\""),
                    format!("# Verify TinyTeX archive SHA-256 from tinytex-releases before extracting into \"{target_display}\""),
                    format!("# Optional user-space BibLaTeX support: \"{target_display}/bin/*/tlmgr\" install biber biblatex"),
                ],
                "PageLens pure-Rust Native PDF 1.4 writer + CiteVault pure-Rust CSL 1.0.2 formatter".to_string(),
                vec![
                    "Dry-run default: executed=false; pass --confirm-download AND --sha256 <64-hex> to download.".into(),
                    "Provides pdflatex + tlmgr strictly in user-space (zero sudo / zero HKLM).".into(),
                ],
            )
        }
        TexEngine::Typst => (
            if cfg!(windows) {
                "https://github.com/typst/typst/releases/latest/download/typst-x86_64-pc-windows-msvc.zip".to_string()
            } else if cfg!(target_os = "macos") {
                "https://github.com/typst/typst/releases/latest/download/typst-aarch64-apple-darwin.tar.xz".to_string()
            } else {
                "https://github.com/typst/typst/releases/latest/download/typst-x86_64-unknown-linux-musl.tar.xz".to_string()
            },
            "https://github.com/typst/typst/releases/latest".to_string(),
            vec![
                format!("mkdir -p \"{target_display}/bin\""),
                format!("# Download verified Typst static binary archive and verify SHA-256 before extracting into \"{target_display}/bin\""),
                format!("# Compile generated manuscripts: \"{target_display}/bin/typst\" compile manuscript.typ manuscript.pdf"),
            ],
            "Built-in pure-Rust `hey-ho typst` (.md -> .typ) + PageLens Native PDF 1.4 writer".to_string(),
            vec![
                "Dry-run default: executed=false; pass --confirm-download AND --sha256 <64-hex> to download.".into(),
                "Pairs directly with `hey-ho typst <in.md> --out <out.typ>` for sub-second vector PDF typesetting.".into(),
            ],
        ),
    };

    Ok(BootstrapPlan {
        kind: "tex".into(),
        target_name: eng.as_str().into(),
        target_dir,
        rootless: true,
        executed: false,
        confirm_download_required: true,
        sha256_verification_required: true,
        download_url,
        checksum_manifest_url: checksum_url,
        expected_sha256: None,
        commands,
        env_overrides,
        turbo_eco: None,
        builtin_fallback: fallback,
        notes,
    })
}

/// Builds a dry-run-by-default rootless Local AI bootstrap plan for `"mistralrs"` or `"ollama"`,
/// pre-configured for **16 GB Laptop Turbo-Eco** (`q8_0` KV-cache + Flash Attention +
/// `MAX_LOADED_MODELS=1` + `keep_alive=3m` + strictly `127.0.0.1` loopback).
pub fn plan_ai_bootstrap(backend: &str, model: Option<&str>) -> Result<BootstrapPlan> {
    plan_ai_bootstrap_in(backend, model, &user_data_root())
}

/// Testable variant of [`plan_ai_bootstrap`] accepting an explicit user-space root directory.
pub fn plan_ai_bootstrap_in(
    backend: &str,
    model: Option<&str>,
    data_root: &Path,
) -> Result<BootstrapPlan> {
    validate_safe_bootstrap_root(data_root)?;
    let bk = AiBackend::parse(backend)?;
    let raw_model = model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TURBO_ECO_MODEL);

    // Strict allowlist blocks shell metacharacters, whitespace flag injection, leading '-', and '..' traversal.
    validate_safe_model_id(raw_model)?;

    let target_dir = data_root.join("ai").join(bk.as_str());
    let target_display = target_dir.display().to_string();
    let turbo = TurboEcoProfile::for_backend(bk, raw_model);

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("HEYHO_AI_ROOT".into(), target_display.clone());
    env_overrides.insert(
        "HEYHO_AI_BIND".into(),
        format!("{}:{}", turbo.bind_host, turbo.bind_port),
    );
    env_overrides.insert(
        "HEYHO_AI_KV_CACHE".into(),
        turbo.kv_cache_quantization.clone(),
    );
    env_overrides.insert("HEYHO_AI_FLASH_ATTENTION".into(), "1".into());
    env_overrides.insert("HEYHO_AI_MAX_LOADED_MODELS".into(), "1".into());
    env_overrides.insert("HEYHO_AI_KEEP_ALIVE".into(), turbo.keep_alive.clone());

    let (download_url, checksum_url, commands, notes) = match bk {
        AiBackend::MistralRs => {
            env_overrides.insert("MISTRALRS_HOST".into(), "127.0.0.1".into());
            env_overrides.insert("MISTRALRS_PORT".into(), "1234".into());
            env_overrides.insert("MISTRALRS_ISQ".into(), "q8_0".into());
            env_overrides.insert("MISTRALRS_FLASH_ATTN".into(), "1".into());
            env_overrides.insert("MISTRALRS_MAX_LOADED_MODELS".into(), "1".into());
            env_overrides.insert("MISTRALRS_KEEP_ALIVE".into(), "3m".into());
            (
                "https://github.com/EricLBuehler/mistral.rs/releases/latest".to_string(),
                "https://github.com/EricLBuehler/mistral.rs/releases/latest".to_string(),
                vec![
                    format!("mkdir -p \"{target_display}/bin\""),
                    format!(
                        "# Install user-space mistralrs-server into \"{target_display}/bin\" after verifying SHA-256"
                    ),
                    format!(
                        "\"{target_display}/bin/mistralrs-server\" --host 127.0.0.1 --port 1234 --isq q8_0 --paged-attn plain -m {raw_model}"
                    ),
                ],
                vec![
                    "Dry-run default: executed=false; pass --confirm-download AND --sha256 <64-hex> to download.".into(),
                    "Pre-configured for 16 GB Laptop Turbo-Eco: q8_0 KV-cache + Flash Attention + MAX_LOADED_MODELS=1 + keep_alive=3m.".into(),
                    "Loopback-only invariant: strictly binds 127.0.0.1:1234 (never 0.0.0.0 or LAN interfaces).".into(),
                    "100% rootless user-space install (zero sudo / zero HKLM).".into(),
                ],
            )
        }
        AiBackend::Ollama => {
            env_overrides.insert("OLLAMA_HOST".into(), "127.0.0.1:11434".into());
            env_overrides.insert("OLLAMA_KV_CACHE_TYPE".into(), "q8_0".into());
            env_overrides.insert("OLLAMA_FLASH_ATTENTION".into(), "1".into());
            env_overrides.insert("OLLAMA_MAX_LOADED_MODELS".into(), "1".into());
            env_overrides.insert("OLLAMA_KEEP_ALIVE".into(), "3m".into());
            env_overrides.insert("OLLAMA_MODELS".into(), format!("{target_display}/models"));
            (
                if cfg!(windows) {
                    "https://github.com/ollama/ollama/releases/latest/download/ollama-windows-amd64.zip".to_string()
                } else if cfg!(target_os = "macos") {
                    "https://github.com/ollama/ollama/releases/latest/download/Ollama-darwin.zip".to_string()
                } else {
                    "https://github.com/ollama/ollama/releases/latest/download/ollama-linux-amd64.tgz".to_string()
                },
                "https://github.com/ollama/ollama/releases/latest/download/sha256sum.txt".to_string(),
                vec![
                    format!("mkdir -p \"{target_display}/bin\" \"{target_display}/models\""),
                    format!(
                        "# Verify Ollama tarball SHA-256 against sha256sum.txt before extracting into \"{target_display}\""
                    ),
                    format!(
                        "OLLAMA_HOST=127.0.0.1:11434 OLLAMA_KV_CACHE_TYPE=q8_0 OLLAMA_FLASH_ATTENTION=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_KEEP_ALIVE=3m \"{target_display}/bin/ollama\" serve"
                    ),
                    format!("\"{target_display}/bin/ollama\" pull {raw_model}"),
                ],
                vec![
                    "Dry-run default: executed=false; pass --confirm-download AND --sha256 <64-hex> to download.".into(),
                    "Pre-configured for 16 GB Laptop Turbo-Eco: OLLAMA_KV_CACHE_TYPE=q8_0, OLLAMA_FLASH_ATTENTION=1, OLLAMA_MAX_LOADED_MODELS=1, OLLAMA_KEEP_ALIVE=3m.".into(),
                    "Loopback-only invariant: strictly binds OLLAMA_HOST=127.0.0.1:11434 (never 0.0.0.0).".into(),
                    "100% rootless user-space install (zero sudo / zero HKLM).".into(),
                ],
            )
        }
    };

    Ok(BootstrapPlan {
        kind: "ai".into(),
        target_name: bk.as_str().into(),
        target_dir,
        rootless: true,
        executed: false,
        confirm_download_required: true,
        sha256_verification_required: true,
        download_url,
        checksum_manifest_url: checksum_url,
        expected_sha256: None,
        commands,
        env_overrides,
        turbo_eco: Some(turbo),
        builtin_fallback:
            "LocalMuse 68-Skill Always-On Auto-Router + Deterministic Zero-LLM pure-Rust analyser"
                .into(),
        notes,
    })
}

/// Validates that `digest` is a non-placeholder 64-character lowercase hexadecimal SHA-256 hash.
pub fn validate_sha256_hex(digest: &str) -> Result<String> {
    let norm = digest.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HeyHoError::SecurityViolation(format!(
            "pinned SHA-256 checksum must be exactly 64 hexadecimal characters (got {} chars)",
            norm.len()
        )));
    }
    if norm.bytes().all(|b| b == b'0') || norm.bytes().all(|b| b == b'f') {
        return Err(HeyHoError::SecurityViolation(
            "placeholder all-zero/all-f SHA-256 digest rejected fail-closed".into(),
        ));
    }
    Ok(norm)
}

/// Verifies an in-memory artifact payload against a pinned 64-hex SHA-256 checksum in constant time.
pub fn verify_artifact_sha256(bytes: &[u8], expected_sha256: &str) -> Result<String> {
    let expected = validate_sha256_hex(expected_sha256)?;
    let actual = sha256_hex(bytes);
    if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(HeyHoError::IntegrityError(format!(
            "bootstrap artifact SHA-256 mismatch (expected {expected}, got {actual})"
        )));
    }
    Ok(actual)
}

/// Verifies a locally downloaded archive against a pinned SHA-256 checksum and stages it atomically
/// inside `target_dir` without ever contacting the network (100% offline-testable staging path).
pub fn verify_and_stage_local_artifact(
    source_file: &Path,
    expected_sha256: &str,
    target_dir: &Path,
) -> Result<(PathBuf, String)> {
    enforce_rootless_unprivileged()?;
    validate_safe_bootstrap_root(target_dir)?;
    let expected = validate_sha256_hex(expected_sha256)?;
    let src_meta = fs::symlink_metadata(source_file)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err(HeyHoError::SecurityViolation(format!(
            "bootstrap local artifact must be a regular non-symlink file: {}",
            source_file.display()
        )));
    }
    let actual = sha256_file(source_file)?;
    if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
        return Err(HeyHoError::IntegrityError(format!(
            "bootstrap artifact SHA-256 mismatch for {} (expected {expected}, got {actual})",
            source_file.display()
        )));
    }
    let file_name = source_file
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            !n.is_empty()
                && !n.starts_with('.')
                && !n.contains('/')
                && !n.contains('\\')
                && !n.contains("..")
                && !n.chars().any(char::is_control)
        })
        .ok_or_else(|| {
            HeyHoError::SecurityViolation("invalid bootstrap artifact filename".into())
        })?;
    fs::create_dir_all(target_dir)?;
    let dest = safe_join(target_dir, file_name)?;
    let data = fs::read(source_file)?;
    atomic_write_bytes(&dest, &data)?;
    Ok((dest, actual))
}

/// Evaluates and optionally executes a [`BootstrapPlan`] under strict opt-in & SHA-256 gates.
///
/// - **Dry-run default:** when `opts.confirm_download` is `false`, performs **ZERO network I/O**
///   and **ZERO filesystem writes**, returning `Ok(BootstrapExecResult { executed: false, dry_run: true, .. })`.
/// - **Fail-closed download gate:** when `opts.confirm_download` is `true`, refuses execution
///   unless `plan.download_url` uses `https://` AND a valid non-placeholder 64-hex SHA-256
///   digest is supplied (via `opts.expected_sha256` or `plan.expected_sha256`). Any mismatch
///   deletes the temporary download immediately before returning [`HeyHoError::IntegrityError`].
pub fn execute_bootstrap_plan(
    plan: &BootstrapPlan,
    opts: &BootstrapExecOptions,
) -> Result<BootstrapExecResult> {
    enforce_rootless_unprivileged()?;

    if !opts.confirm_download {
        return Ok(BootstrapExecResult {
            executed: false,
            dry_run: true,
            verified_sha256: None,
            staged_artifact: None,
            message: format!(
                "Dry-run only (zero network downloads, zero writes). Review plan for '{}' and re-run with --confirm-download --sha256 <pinned-64-hex> to fetch into {}.",
                plan.target_name,
                plan.target_dir.display()
            ),
            plan: plan.clone(),
        });
    }

    if !plan.download_url.starts_with("https://")
        || plan
            .download_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(HeyHoError::SecurityViolation(format!(
            "refusing non-HTTPS or malformed bootstrap URL '{}'",
            plan.download_url
        )));
    }
    validate_safe_bootstrap_root(&plan.target_dir)?;

    if let (Some(opt_hash), Some(plan_hash)) = (
        opts.expected_sha256.as_deref(),
        plan.expected_sha256.as_deref(),
    ) {
        let a = validate_sha256_hex(opt_hash)?;
        let b = validate_sha256_hex(plan_hash)?;
        if !ct_eq(a.as_bytes(), b.as_bytes()) {
            return Err(HeyHoError::SecurityViolation(
                "conflicting expected SHA-256 digests between plan and CLI options".into(),
            ));
        }
    }

    let pinned_raw = opts
        .expected_sha256
        .as_deref()
        .or(plan.expected_sha256.as_deref())
        .ok_or_else(|| {
            HeyHoError::SecurityViolation(format!(
                "refusing unverified download for '{}': --confirm-download requires a pinned 64-hex SHA-256 checksum (--sha256 <digest> from {})",
                plan.target_name, plan.checksum_manifest_url
            ))
        })?;
    let expected = validate_sha256_hex(pinned_raw)?;

    fs::create_dir_all(&plan.target_dir)?;
    let archive_name = plan
        .download_url
        .rsplit('/')
        .next()
        .filter(|s| {
            !s.is_empty()
                && !s.starts_with('.')
                && !s.contains("..")
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
        .unwrap_or("bootstrap-artifact.bin");
    let final_path = safe_join(&plan.target_dir, archive_name)?;
    let tmp_name = format!("heyho_dl_{}_{}.tmp", std::process::id(), archive_name);
    let tmp_path = safe_join(&plan.target_dir, &tmp_name)?;

    let status = if cfg!(windows) {
        Command::new("curl.exe")
            .args(["-fsSL", "--proto", "=https", "-o"])
            .arg(&tmp_path)
            .arg("--")
            .arg(&plan.download_url)
            .status()
    } else {
        Command::new("curl")
            .args(["-fsSL", "--proto", "=https", "-o"])
            .arg(&tmp_path)
            .arg("--")
            .arg(&plan.download_url)
            .status()
    }
    .map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        HeyHoError::Other(format!("failed to invoke curl for verified download: {e}"))
    })?;

    if !status.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err(HeyHoError::Other(format!(
            "verified download failed for {} (exit code {:?})",
            plan.download_url,
            status.code()
        )));
    }

    let actual = match sha256_file(&tmp_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HeyHoError::IntegrityError(format!(
            "SHA-256 verification FAILED for {} (expected {expected}, got {actual}); unverified download deleted immediately",
            plan.download_url
        )));
    }

    fs::rename(&tmp_path, &final_path)?;

    let mut updated_plan = plan.clone();
    updated_plan.executed = true;
    updated_plan.expected_sha256 = Some(actual.clone());

    Ok(BootstrapExecResult {
        executed: true,
        dry_run: false,
        verified_sha256: Some(actual),
        staged_artifact: Some(final_path.clone()),
        message: format!(
            "Verified SHA-256 download staged in user-space at {} (zero sudo / zero HKLM).",
            final_path.display()
        ),
        plan: updated_plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static BOOTSTRAP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_bootstrap_dir(label: &str) -> PathBuf {
        let n = BOOTSTRAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "heyho_bootstrap_{label}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detect_runtimes_probes_all_8_tools_offline_readonly() {
        let root = temp_bootstrap_dir("detect");
        let data_root = root.join("heyho_data");
        let fake_path = root.join("fake_bin");
        fs::create_dir_all(data_root.join("tex/typst/bin")).unwrap();
        fs::create_dir_all(data_root.join("ai/mistralrs/bin")).unwrap();
        fs::create_dir_all(&fake_path).unwrap();

        let typst_name = if cfg!(windows) { "typst.exe" } else { "typst" };
        let mistral_name = if cfg!(windows) {
            "mistralrs-server.exe"
        } else {
            "mistralrs-server"
        };
        let py_name = if cfg!(windows) {
            "python3.exe"
        } else {
            "python3"
        };

        fs::write(data_root.join("tex/typst/bin").join(typst_name), b"stub").unwrap();
        fs::write(
            data_root.join("ai/mistralrs/bin").join(mistral_name),
            b"stub",
        )
        .unwrap();
        fs::write(fake_path.join(py_name), b"stub").unwrap();

        let rep = detect_runtimes_with_roots(&data_root, &[fake_path]);
        assert!(rep.offline_read_only);
        assert!(rep.rootless);
        assert_eq!(rep.runtimes.len(), 8);

        let typst = rep.find("typst").unwrap();
        assert!(typst.available);
        assert_eq!(typst.source, "user_space_heyho");

        let mistral = rep.find("mistralrs-server").unwrap();
        assert!(mistral.available);
        assert_eq!(mistral.source, "user_space_heyho");

        let py = rep.find("python3").unwrap();
        assert!(py.available);
        assert_eq!(py.source, "path");

        for missing in ["pdflatex", "biber", "tectonic", "ollama", "Rscript"] {
            let p = rep.find(missing).unwrap();
            assert!(
                !p.available,
                "{missing} should be missing in isolated fixture"
            );
            assert_eq!(p.source, "missing");
        }

        let json = rep.to_json();
        assert_eq!(
            json.get("offline_read_only").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("rootless").and_then(JsonValue::as_bool),
            Some(true)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tex_and_ai_bootstrap_plans_default_dry_run_rootless_and_turbo_eco() {
        let root = temp_bootstrap_dir("plans");

        for eng in ["tectonic", "tinytex", "typst"] {
            let plan = plan_tex_bootstrap_in(eng, &root).unwrap();
            assert_eq!(plan.kind, "tex");
            assert_eq!(plan.target_name, eng);
            assert!(plan.rootless);
            assert!(!plan.executed);
            assert!(plan.confirm_download_required);
            assert!(plan.sha256_verification_required);
            assert!(plan.download_url.starts_with("https://"));
            assert!(plan.target_dir.starts_with(&root));
            for cmd in &plan.commands {
                assert!(!cmd.contains("sudo "), "forbidden sudo in command: {cmd}");
                assert!(!cmd.contains("HKLM"), "forbidden HKLM in command: {cmd}");
            }
        }
        assert!(plan_tex_bootstrap_in("unknown-tex", &root).is_err());

        for bk in ["mistralrs", "ollama"] {
            let plan = plan_ai_bootstrap_in(bk, Some("qwen2.5:3b-instruct-q8_0"), &root).unwrap();
            assert_eq!(plan.kind, "ai");
            assert_eq!(plan.target_name, bk);
            assert!(plan.rootless);
            assert!(!plan.executed);
            let te = plan.turbo_eco.as_ref().expect("turbo_eco profile missing");
            assert_eq!(te.kv_cache_quantization, "q8_0");
            assert!(te.flash_attention);
            assert_eq!(te.max_loaded_models, 1);
            assert_eq!(te.keep_alive, "3m");
            assert_eq!(te.bind_host, "127.0.0.1");
            assert_eq!(te.model, "qwen2.5:3b-instruct-q8_0");
            for cmd in &plan.commands {
                assert!(
                    !cmd.contains("0.0.0.0"),
                    "AI command must bind loopback only: {cmd}"
                );
                assert!(
                    !cmd.contains("sudo "),
                    "forbidden sudo in AI command: {cmd}"
                );
            }
        }
        assert!(plan_ai_bootstrap_in("bad-backend", None, &root).is_err());
        assert!(plan_ai_bootstrap_in("ollama", Some("bad;rm -rf /"), &root).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bootstrap_execution_enforces_dry_run_and_pinned_sha256_gate() {
        let root = temp_bootstrap_dir("gate");
        let plan = plan_tex_bootstrap_in("typst", &root).unwrap();

        // 1. Dry-run default never downloads or creates target_dir
        let dry = execute_bootstrap_plan(&plan, &BootstrapExecOptions::default()).unwrap();
        assert!(!dry.executed);
        assert!(dry.dry_run);
        assert!(!plan.target_dir.exists());

        // 2. confirm_download=true WITHOUT pinned SHA-256 MUST fail closed
        assert!(matches!(
            execute_bootstrap_plan(
                &plan,
                &BootstrapExecOptions {
                    confirm_download: true,
                    expected_sha256: None,
                }
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 3. confirm_download=true with placeholder all-zero SHA-256 MUST fail closed
        assert!(matches!(
            execute_bootstrap_plan(
                &plan,
                &BootstrapExecOptions {
                    confirm_download: true,
                    expected_sha256: Some("0".repeat(64)),
                }
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 4. Local artifact SHA-256 verification passes on exact hash and rejects 1-byte tamper
        let payload = b"verified-rootless-typst-binary-fixture";
        let good_hash = sha256_hex(payload);
        assert_eq!(
            verify_artifact_sha256(payload, &good_hash).unwrap(),
            good_hash
        );
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        assert!(matches!(
            verify_artifact_sha256(&tampered, &good_hash),
            Err(HeyHoError::IntegrityError(_))
        ));

        let src_archive = root.join("typst-test.tar.xz");
        fs::write(&src_archive, payload).unwrap();
        let stage_dir = root.join("staged");
        let (staged, verified) =
            verify_and_stage_local_artifact(&src_archive, &good_hash, &stage_dir).unwrap();
        assert_eq!(verified, good_hash);
        assert_eq!(fs::read(&staged).unwrap(), payload);

        // Tampered file fails staging
        fs::write(&src_archive, &tampered).unwrap();
        assert!(matches!(
            verify_and_stage_local_artifact(&src_archive, &good_hash, &stage_dir),
            Err(HeyHoError::IntegrityError(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rt4_bootstrap_blocks_model_injection_path_traversal_unconfirmed_and_sha256_bypass() {
        let root = temp_bootstrap_dir("rt4_sec");

        // 1. Model injection: whitespace flag injection, leading dash, shell metacharacters, path traversal
        for evil_model in [
            "smollm2 --host 0.0.0.0 --port 9999",
            "--host=0.0.0.0",
            "-m evil",
            "../../../etc/passwd",
            "org/model/../../escape",
            "model$(id)",
            "model`whoami`",
            "model;rm -rf /",
            "model|sh",
            "model&id",
            "model\nid",
            "model*",
            "model?a=1",
            "model{a,b}",
            &"a".repeat(129),
        ] {
            assert!(
                matches!(
                    plan_ai_bootstrap_in("mistralrs", Some(evil_model), &root),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for evil --model: {evil_model:?}"
            );
            assert!(
                matches!(
                    plan_ai_bootstrap_in("ollama", Some(evil_model), &root),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for evil ollama --model: {evil_model:?}"
            );
        }

        // Valid HuggingFace / Ollama tags remain allowed
        for good_model in [
            "smollm2:1.7b-q8_0",
            "qwen2.5:3b-instruct-q8_0",
            "Qwen/Qwen2.5-3B-Instruct",
            "hf.co/user/model@main",
        ] {
            assert!(
                plan_ai_bootstrap_in("mistralrs", Some(good_model), &root).is_ok(),
                "legitimate model rejected: {good_model}"
            );
        }

        // 2. Path traversal / shell injection in bootstrap data_root / target_dir
        assert!(matches!(
            plan_tex_bootstrap_in("typst", Path::new("/tmp/foo/../bar")),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            plan_tex_bootstrap_in("typst", Path::new("/tmp/foo\"$(id)")),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 3. Unconfirmed download, non-HTTPS URL, URL with whitespace, missing/bad/conflicting SHA-256
        let mut plan = plan_tex_bootstrap_in("typst", &root).unwrap();
        let good_hash = sha256_hex(b"verified-fixture");
        let other_hash = sha256_hex(b"other-fixture");

        // Unconfirmed always stays dry-run (0 writes)
        let dry = execute_bootstrap_plan(
            &plan,
            &BootstrapExecOptions {
                confirm_download: false,
                expected_sha256: Some(good_hash.clone()),
            },
        )
        .unwrap();
        assert!(dry.dry_run && !dry.executed);

        // Non-HTTPS URL rejected fail-closed
        plan.download_url = "http://example.invalid/typst.tar.xz".into();
        assert!(matches!(
            execute_bootstrap_plan(
                &plan,
                &BootstrapExecOptions {
                    confirm_download: true,
                    expected_sha256: Some(good_hash.clone()),
                }
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Conflicting SHA-256 digests between plan and CLI options rejected fail-closed
        plan.download_url = "https://example.invalid/typst.tar.xz".into();
        plan.expected_sha256 = Some(other_hash);
        assert!(matches!(
            execute_bootstrap_plan(
                &plan,
                &BootstrapExecOptions {
                    confirm_download: true,
                    expected_sha256: Some(good_hash.clone()),
                }
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // All-f placeholder SHA-256 rejected fail-closed
        plan.expected_sha256 = None;
        assert!(matches!(
            execute_bootstrap_plan(
                &plan,
                &BootstrapExecOptions {
                    confirm_download: true,
                    expected_sha256: Some("f".repeat(64)),
                }
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 4. Symlink artifact and traversal target_dir rejected in verify_and_stage_local_artifact
        let real_file = root.join("ok.tar.xz");
        fs::write(&real_file, b"verified-fixture").unwrap();
        assert!(matches!(
            verify_and_stage_local_artifact(&real_file, &good_hash, &root.join("a/../b")),
            Err(HeyHoError::SecurityViolation(_))
        ));
        #[cfg(unix)]
        {
            let link = root.join("link.tar.xz");
            std::os::unix::fs::symlink(&real_file, &link).unwrap();
            assert!(matches!(
                verify_and_stage_local_artifact(&link, &good_hash, &root.join("stage")),
                Err(HeyHoError::SecurityViolation(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }
}
