//! Pure-Rust Overleaf Dual-Engine Thesis Compiler (strictly READ-ONLY on source projects).
//!
//! Features:
//! - Loads an Overleaf directory or `.zip` archive without mutating a single byte of the source.
//! - Auto-detects `main.tex` (or root `\documentclass` file), recursively resolves `\input`/`\include`
//!   via `safe_join` / `validate_zip_entry_name` with cycle guard and expansion caps.
//! - Anti-billion-laughs macro expansion cap (`MAX_MACRO_DEPTH = 16`, `MAX_MACRO_EXPANSIONS = 5_000`,
//!   `MAX_EXPANDED_BYTES = 8 MiB`).
//! - Splits doctoral/book projects into logical parts:
//!   * `00_Front_Matter` (Roman `i..N` + `<w:titlePg/>`)
//!   * `01_Chapter_1` .. `0N_Chapter_N` (Arabic `1..N`)
//!   * `09_Consolidated_References` (Harvard-ordered `.bib`/`.bbl` bibliography)
//!   * `10_Appendix_A` .. `12_Appendix_C` (appendices after `\appendix`)
//! - Converts LaTeX richly into [`Document`] -> native OOXML `.docx` (`compile_overleaf_to_docx`
//!   and `compile_overleaf_split_docx`), preserving chapters/sections, bold/italic/`\code`/`\texttt`,
//!   lists, links, `<m:oMath>` equations, Booktabs tables with `TC \f T` LOT fields, figures with
//!   `TC \f F` LOF fields, Roman->Arabic numbering, and `\begin{landscape}` orientation breaks.
//! - Isolated READ-ONLY PDF compilation (`compile_overleaf_to_pdf`) via disposable temp staging dir,
//!   running `pdflatex -interaction=nonstopmode -no-shell-escape` + `biber` + 2 `pdflatex` passes.

use crate::docx::{export_docx_bytes, DocxOptions};
use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TocFieldKind,
};
use crate::latex::read_balanced_braces;
use crate::markdown::{parse_inlines, render_markdown};
use crate::preflight::{inspect_pdf_bytes, run_command_with_timeout};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write_bytes, safe_join};
use heyho_core::zip::{validate_zip_entry_name, ZipReader};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_INCLUDE_DEPTH: usize = 32;
const MAX_INCLUDE_FILES: usize = 256;
const MAX_TOTAL_LATEX_BYTES: usize = 16 * 1024 * 1024;
const MAX_MACRO_DEPTH: usize = 16;
const MAX_MACRO_EXPANSIONS: usize = 5_000;
const MAX_EXPANDED_BYTES: usize = 8 * 1024 * 1024;
const PDF_PASS_TIMEOUT_SECS: u64 = 180;

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Logical part classification within a multi-file Overleaf thesis/book project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverleafPartKind {
    FrontMatter,
    Chapter(usize),
    References,
    Appendix(char),
}

/// One logical section/chapter/appendix extracted from an [`OverleafProject`].
#[derive(Clone, Debug)]
pub struct OverleafPart {
    pub slug: String,
    pub title: String,
    pub kind: OverleafPartKind,
    pub source_files: Vec<String>,
    pub latex: String,
    pub document: Document,
}

/// Parsed BibTeX / `.bbl` bibliographic entry for Harvard-style Consolidated References.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BibEntry {
    pub key: String,
    pub entry_type: String,
    pub author: String,
    pub year: String,
    pub title: String,
    pub venue: String,
    pub volume: String,
    pub number: String,
    pub pages: String,
    pub doi: String,
    pub url: String,
}

impl BibEntry {
    /// Formats an in-text Harvard author-year citation (e.g. `Wright et al., 2023`).
    #[must_use]
    pub fn harvard_in_text(&self) -> String {
        let surname = self.primary_surname();
        let authors = split_bib_authors(&self.author);
        let auth_str = match authors.len() {
            0 => self.key.clone(),
            1 => surname,
            2 => format!("{} and {}", extract_surname(&authors[0]), extract_surname(&authors[1])),
            _ => format!("{surname} et al."),
        };
        if self.year.is_empty() {
            auth_str
        } else {
            format!("{auth_str}, {}", self.year)
        }
    }

    /// Formats a full Harvard bibliography reference string.
    #[must_use]
    pub fn harvard_reference(&self) -> String {
        let mut parts = Vec::new();
        let authors = format_harvard_authors(&self.author);
        if !authors.is_empty() {
            parts.push(authors);
        } else {
            parts.push(self.key.clone());
        }
        if !self.year.is_empty() {
            parts.push(format!("{}.", self.year));
        }
        if !self.title.is_empty() {
            let t = self.title.trim().trim_end_matches('.');
            parts.push(format!("{t}."));
        }
        if !self.venue.is_empty() {
            let mut v = format!("*{}*", self.venue.trim().trim_end_matches('.'));
            if !self.volume.is_empty() {
                v.push_str(&format!(" {}", self.volume.trim()));
                if !self.number.is_empty() {
                    v.push_str(&format!("({})", self.number.trim()));
                }
            }
            if !self.pages.is_empty() {
                v.push_str(&format!(":{}", self.pages.trim()));
            }
            v.push('.');
            parts.push(v);
        }
        if !self.doi.is_empty() {
            parts.push(format!("DOI: {}.", self.doi.trim()));
        } else if !self.url.is_empty() {
            parts.push(format!("URL: {}.", self.url.trim()));
        }
        parts.join(" ")
    }

    #[must_use]
    pub fn primary_surname(&self) -> String {
        let authors = split_bib_authors(&self.author);
        authors
            .first()
            .map(|a| extract_surname(a))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.key.clone())
    }
}

/// Complete parsed, flattened, and logically partitioned Overleaf project.
#[derive(Clone, Debug)]
pub struct OverleafProject {
    pub root_name: String,
    pub source_dir: Option<PathBuf>,
    pub main_tex_path: String,
    pub title: String,
    pub author: String,
    pub macros: BTreeMap<String, String>,
    pub flattened_latex: String,
    pub included_files: Vec<String>,
    pub bibliography: Vec<BibEntry>,
    pub parts: Vec<OverleafPart>,
    pub full_document: Document,
}

/// Output of split-part `.docx` compilation (`00_Front_Matter.docx`, `01_Chapter_1.docx`, ...).
#[derive(Clone, Debug)]
pub struct SplitDocxOutput {
    pub files: Vec<(String, Vec<u8>)>,
}

/// Telemetry returned by [`compile_overleaf_to_pdf`].
#[derive(Clone, Debug)]
pub struct PdfCompileReport {
    pub pdf_path: PathBuf,
    pub bytes_written: usize,
    pub page_count_estimate: usize,
    pub used_biber: bool,
    pub passes_run: usize,
    pub warnings: Vec<String>,
}

/// Read-only virtual filesystem backing either a local directory or an in-memory ZIP archive.
enum ProjectSource<'a> {
    Dir(&'a Path),
    Zip {
        files: BTreeMap<String, Vec<u8>>,
    },
}

impl ProjectSource<'_> {
    fn read_text(&self, rel: &str) -> Result<String> {
        let norm = normalize_rel_path(rel)?;
        match self {
            Self::Dir(root) => {
                let path = safe_join(root, &norm)?;
                let raw = fs::read(&path)?;
                let text = String::from_utf8_lossy(&raw)
                    .strip_prefix('\u{FEFF}')
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned());
                Ok(text)
            }
            Self::Zip { files } => {
                let raw = files
                    .get(&norm)
                    .ok_or_else(|| HeyHoError::NotFound(format!("ZIP entry '{norm}' not found")))?;
                let text = String::from_utf8_lossy(&raw)
                    .strip_prefix('\u{FEFF}')
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned());
                Ok(text)
            }
        }
    }

    fn exists(&self, rel: &str) -> bool {
        let Ok(norm) = normalize_rel_path(rel) else {
            return false;
        };
        match self {
            Self::Dir(root) => safe_join(root, &norm).map(|p| p.is_file()).unwrap_or(false),
            Self::Zip { files } => files.contains_key(&norm),
        }
    }

    fn list_root_files(&self) -> Vec<String> {
        match self {
            Self::Dir(root) => {
                let mut out = Vec::new();
                if let Ok(rd) = fs::read_dir(root) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_file() {
                            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                                out.push(name.to_string());
                            }
                        }
                    }
                }
                out.sort();
                out
            }
            Self::Zip { files } => {
                let mut out: Vec<String> = files
                    .keys()
                    .filter(|k| !k.contains('/'))
                    .cloned()
                    .collect();
                out.sort();
                out
            }
        }
    }
}

impl OverleafProject {
    /// Loads an Overleaf project strictly READ-ONLY from a directory.
    pub fn from_dir(root: &Path) -> Result<Self> {
        if !root.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "Overleaf project directory not found: {}",
                root.display()
            )));
        }
        let canon = fs::canonicalize(root)?;
        let root_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("overleaf_project")
            .to_string();
        let src = ProjectSource::Dir(&canon);
        let main_tex = detect_main_tex(&src)?;
        Self::load_from_source(&src, Some(canon.clone()), root_name, main_tex)
    }

    /// Loads an Overleaf project starting from a specific `.tex` file (using its parent as project root).
    pub fn from_tex_file(tex_path: &Path) -> Result<Self> {
        if !tex_path.is_file() {
            return Err(HeyHoError::NotFound(format!(
                "LaTeX file not found: {}",
                tex_path.display()
            )));
        }
        let canon_file = fs::canonicalize(tex_path)?;
        let parent = canon_file
            .parent()
            .ok_or_else(|| HeyHoError::InvalidFormat("LaTeX file has no parent directory".into()))?;
        let file_name = canon_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| HeyHoError::InvalidFormat("invalid LaTeX filename".into()))?
            .to_string();
        let root_name = parent
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("latex_project")
            .to_string();
        let src = ProjectSource::Dir(parent);
        Self::load_from_source(&src, Some(parent.to_path_buf()), root_name, file_name)
    }

    /// Loads an Overleaf project strictly READ-ONLY from a `.zip` file on disk.
    pub fn from_zip_file(zip_path: &Path) -> Result<Self> {
        let bytes = fs::read(zip_path)?;
        let mut proj = Self::from_zip_bytes(&bytes)?;
        if let Some(stem) = zip_path.file_stem().and_then(|s| s.to_str()) {
            proj.root_name = stem.to_string();
        }
        Ok(proj)
    }

    /// Loads an Overleaf project from hardened ZIP bytes (blocking Zip-Slip & Zip-Bomb).
    pub fn from_zip_bytes(zip_bytes: &[u8]) -> Result<Self> {
        let zr = ZipReader::from_bytes(zip_bytes)?;
        let mut raw_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in zr.entries() {
            if entry.name.ends_with('/') {
                continue;
            }
            let clean = validate_zip_entry_name(&entry.name)?;
            raw_files.insert(clean, entry.data.clone());
        }
        // If all entries sit under one single wrapper directory (e.g. `Thesis/main.tex`), strip it
        let files = strip_single_zip_prefix(raw_files);
        let src = ProjectSource::Zip { files };
        let main_tex = detect_main_tex(&src)?;
        Self::load_from_source(&src, None, "overleaf_zip".to_string(), main_tex)
    }

    /// Renders the full compiled project document to clean Markdown.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        render_markdown(&self.full_document)
    }

    fn load_from_source(
        src: &ProjectSource<'_>,
        source_dir: Option<PathBuf>,
        root_name: String,
        main_tex_path: String,
    ) -> Result<Self> {
        let raw_main = src.read_text(&main_tex_path)?;
        let (preamble, body) = split_preamble_and_body(&raw_main);

        // Expand any `\input{preamble}` inside preamble safely
        let mut inc_files = vec![main_tex_path.clone()];
        let mut include_count = 1usize;
        let mut total_bytes = raw_main.len();
        let mut active_stack = vec![main_tex_path.clone()];

        let expanded_preamble = expand_includes_recursive(
            src,
            &preamble,
            &mut active_stack,
            &mut inc_files,
            &mut include_count,
            &mut total_bytes,
            0,
            false,
        )?;

        let macros = extract_safe_zero_arg_macros(&expanded_preamble);
        let bib_resources = extract_bib_resources(&expanded_preamble, &body, src);
        let mut bibliography = Vec::new();
        for bib_path in &bib_resources {
            if let Ok(bib_text) = src.read_text(bib_path) {
                bibliography.extend(parse_bibtex_entries(&bib_text));
            }
        }
        // Sort bibliography cleanly in Harvard alphabetical order (Primary Surname, Year, Title)
        bibliography.sort_by(|a, b| {
            let sa = a.primary_surname().to_ascii_lowercase();
            let sb = b.primary_surname().to_ascii_lowercase();
            sa.cmp(&sb)
                .then_with(|| a.year.cmp(&b.year))
                .then_with(|| a.title.to_ascii_lowercase().cmp(&b.title.to_ascii_lowercase()))
        });
        // Deduplicate by key
        let mut seen_bib = HashSet::new();
        bibliography.retain(|e| seen_bib.insert(e.key.to_ascii_lowercase()));

        let bib_map: HashMap<String, BibEntry> = bibliography
            .iter()
            .map(|b| (b.key.clone(), b.clone()))
            .collect();

        // Flatten body while recording logical part boundaries!
        let expanded_body_raw = expand_includes_recursive(
            src,
            &body,
            &mut active_stack,
            &mut inc_files,
            &mut include_count,
            &mut total_bytes,
            0,
            true,
        )?;
        let expanded_body = expand_macros_bounded(&expanded_body_raw, &macros);
        let flattened_latex = format!("{expanded_preamble}\n\\begin{{document}}\n{expanded_body}\n\\end{{document}}\n");

        let (title, author) = extract_title_and_author(&expanded_preamble, &expanded_body);

        // Extract logical parts (`00_Front_Matter`, `01_Chapter_1`.., `09_Consolidated_References`, `10_Appendix_A`..)
        let parts = partition_overleaf_parts(
            &expanded_body,
            &title,
            &author,
            &bibliography,
            &bib_map,
        );

        // Assemble full unified Document across all parts
        let mut full_doc = Document {
            title: title.clone(),
            author: author.clone(),
            date: String::new(),
            metadata: BTreeMap::new(),
            blocks: Vec::new(),
        };
        for part in &parts {
            full_doc.blocks.extend(part.document.blocks.clone());
        }
        if full_doc.title.is_empty() {
            full_doc.title = root_name.clone();
        }

        Ok(Self {
            root_name,
            source_dir,
            main_tex_path,
            title,
            author,
            macros,
            flattened_latex,
            included_files: inc_files,
            bibliography,
            parts,
            full_document: full_doc,
        })
    }
}

/// Compiles an entire [`OverleafProject`] to a single native OOXML `.docx` byte buffer,
/// preserving Roman->Arabic page numbering, Portrait/Landscape breaks, Booktabs tables (`TC \f T`),
/// embedded figures (`TC \f F`), and `<m:oMath>` equations.
pub fn compile_overleaf_to_docx(project: &OverleafProject, opts: &DocxOptions) -> Result<Vec<u8>> {
    let mut effective_opts = opts.clone();
    if effective_opts.author == "Hey-Ho Author" && !project.author.is_empty() {
        effective_opts.author = project.author.clone();
    }
    if effective_opts.base_dir.is_none() {
        if let Some(dir) = &project.source_dir {
            effective_opts.base_dir = Some(dir.clone());
        }
    }
    export_docx_bytes(&project.full_document, &effective_opts)
}

/// Writes a verified full-thesis `.docx` to `out_path` (verify-before-overwrite).
pub fn write_overleaf_docx(
    project: &OverleafProject,
    out_path: &Path,
    opts: &DocxOptions,
) -> Result<()> {
    let bytes = compile_overleaf_to_docx(project, opts)?;
    crate::write_verified_archive_file(out_path, &bytes)?;
    Ok(())
}

/// Compiles every logical part of an [`OverleafProject`] into individual `.docx` buffers:
/// `00_Front_Matter.docx`, `01_Chapter_1.docx`..`0N_Chapter_N.docx`,
/// `09_Consolidated_References.docx`, and `10_Appendix_A.docx`..`12_Appendix_C.docx`.
pub fn compile_overleaf_split_docx(
    project: &OverleafProject,
    opts: &DocxOptions,
) -> Result<SplitDocxOutput> {
    let mut effective_opts = opts.clone();
    if effective_opts.author == "Hey-Ho Author" && !project.author.is_empty() {
        effective_opts.author = project.author.clone();
    }
    if effective_opts.base_dir.is_none() {
        if let Some(dir) = &project.source_dir {
            effective_opts.base_dir = Some(dir.clone());
        }
    }
    let mut files = Vec::with_capacity(project.parts.len());
    for part in &project.parts {
        let filename = format!("{}.docx", part.slug);
        let bytes = export_docx_bytes(&part.document, &effective_opts)?;
        files.push((filename, bytes));
    }
    Ok(SplitDocxOutput { files })
}

/// Writes split chapter `.docx` files into `out_dir` (verify-before-overwrite via `safe_join`).
pub fn write_overleaf_split_docx(
    project: &OverleafProject,
    out_dir: &Path,
    opts: &DocxOptions,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)?;
    let split = compile_overleaf_split_docx(project, opts)?;
    let mut written = Vec::with_capacity(split.files.len());
    for (filename, bytes) in split.files {
        let target = safe_join(out_dir, &filename)?;
        crate::write_verified_archive_file(&target, &bytes)?;
        written.push(target);
    }
    Ok(written)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Compiles an Overleaf project directory (or `.zip`) to PDF strictly READ-ONLY on `project_root`:
/// 1. Copies `project_root` into a disposable temp staging directory (skipping `.git` and unsafe symlinks).
/// 2. Runs `pdflatex -interaction=nonstopmode -no-shell-escape <main.tex>`.
/// 3. Runs `biber <stem>` if `<stem>.bcf` is emitted and `biber` is locally installed.
/// 4. Runs 2 additional `pdflatex -interaction=nonstopmode -no-shell-escape` passes.
/// 5. Verifies `%PDF-` header validity, atomically writes `out_pdf`, and deletes the staging dir.
pub fn compile_overleaf_to_pdf(project_root: &Path, out_pdf: &Path) -> Result<PdfCompileReport> {
    let pdflatex = find_tool(&["pdflatex", "/usr/bin/pdflatex", "/usr/local/bin/pdflatex"])
        .ok_or_else(|| {
            HeyHoError::Other(
                "local `pdflatex` binary not found in PATH for Overleaf PDF compilation".into(),
            )
        })?;

    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage_dir = std::env::temp_dir().join(format!(
        "heyho_overleaf_stage_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    fs::create_dir_all(&stage_dir)?;
    let _cleanup = TempDirGuard(stage_dir.clone());

    if project_root.is_dir() {
        let canon_src = fs::canonicalize(project_root)?;
        copy_project_readonly(&canon_src, &canon_src, &stage_dir)?;
    } else if project_root.is_file()
        && project_root
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        let zip_bytes = fs::read(project_root)?;
        let zr = ZipReader::from_bytes(&zip_bytes)?;
        let mut raw_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in zr.entries() {
            if !entry.name.ends_with('/') {
                let clean = validate_zip_entry_name(&entry.name)?;
                raw_files.insert(clean, entry.data.clone());
            }
        }
        let stripped = strip_single_zip_prefix(raw_files);
        for (rel, data) in stripped {
            let dst = safe_join(&stage_dir, &rel)?;
            atomic_write_bytes(&dst, &data)?;
        }
    } else {
        return Err(HeyHoError::NotFound(format!(
            "Overleaf project root must be a directory or .zip: {}",
            project_root.display()
        )));
    }

    let stage_src = ProjectSource::Dir(&stage_dir);
    let main_tex = detect_main_tex(&stage_src)?;
    let stem = Path::new(&main_tex)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("main")
        .to_string();

    let mut warnings = Vec::new();
    let mut passes_run = 0usize;
    let mut used_biber = false;

    let run_pdflatex = |pass: usize, warnings: &mut Vec<String>| -> Result<()> {
        let mut cmd = Command::new(&pdflatex);
        cmd.current_dir(&stage_dir)
            .args(["-interaction=nonstopmode", "-no-shell-escape", &main_tex]);
        let out = run_command_with_timeout(&mut cmd, Duration::from_secs(PDF_PASS_TIMEOUT_SECS))?;
        if !out.status.success() {
            warnings.push(format!(
                "pdflatex pass {pass} exited with non-zero status ({})",
                out.status
            ));
        }
        Ok(())
    };

    // Pass 1
    run_pdflatex(1, &mut warnings)?;
    passes_run += 1;

    // Optional Biber pass when `.bcf` exists
    let bcf_path = stage_dir.join(format!("{stem}.bcf"));
    if bcf_path.is_file() {
        if let Some(biber) = find_biber() {
            let mut cmd = Command::new(biber);
            cmd.current_dir(&stage_dir).arg(&stem);
            match run_command_with_timeout(&mut cmd, Duration::from_secs(PDF_PASS_TIMEOUT_SECS)) {
                Ok(out) => {
                    used_biber = true;
                    if !out.status.success() {
                        warnings.push(format!(
                            "biber exited with non-zero status: {}",
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                }
                Err(e) => warnings.push(format!("biber execution error: {e}")),
            }
        } else {
            warnings.push("`.bcf` present but local `biber` binary not found".into());
        }
    }

    // Pass 2 & Pass 3 (cross-references, TOC/LOF/LOT, bibliography convergence)
    run_pdflatex(2, &mut warnings)?;
    passes_run += 1;
    run_pdflatex(3, &mut warnings)?;
    passes_run += 1;

    let produced_pdf = stage_dir.join(format!("{stem}.pdf"));
    if !produced_pdf.is_file() {
        return Err(HeyHoError::Other(format!(
            "pdflatex did not produce expected PDF '{}' (warnings: {})",
            produced_pdf.display(),
            warnings.join("; ")
        )));
    }
    let pdf_bytes = fs::read(&produced_pdf)?;
    let report = inspect_pdf_bytes(&pdf_bytes);
    if !report.valid_pdf_header {
        return Err(HeyHoError::IntegrityError(
            "compiled PDF failed %PDF- signature verification".into(),
        ));
    }

    atomic_write_bytes(out_pdf, &pdf_bytes)?;
    Ok(PdfCompileReport {
        pdf_path: out_pdf.to_path_buf(),
        bytes_written: pdf_bytes.len(),
        page_count_estimate: report.page_count_estimate,
        used_biber,
        passes_run,
        warnings,
    })
}

fn find_tool(candidates: &[&str]) -> Option<PathBuf> {
    for cand in candidates {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

fn find_biber() -> Option<PathBuf> {
    if let Some(p) = find_tool(&["biber", "/usr/bin/biber", "/usr/local/bin/biber"]) {
        return Some(p);
    }
    if let Ok(home) = std::env::var("HOME") {
        let local_biber = PathBuf::from(home).join(".local/bin/biber");
        if local_biber.is_file() && Command::new(&local_biber).arg("--version").output().is_ok() {
            return Some(local_biber);
        }
    }
    None
}

fn copy_project_readonly(root: &Path, dir: &Path, stage_root: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == ".heyho.lock" || name.ends_with(".zip") {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            // Skip symlinks escaping source root
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(root) {
                continue;
            }
            if resolved.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| HeyHoError::Other("strip_prefix failed".into()))?;
                let dst = safe_join(stage_root, rel)?;
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&resolved, &dst)?;
            }
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| HeyHoError::Other("strip_prefix failed".into()))?;
        let dst = safe_join(stage_root, rel)?;
        if meta.is_dir() {
            fs::create_dir_all(&dst)?;
            copy_project_readonly(root, &path, stage_root)?;
        } else if meta.is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&path, &dst)?;
        }
    }
    Ok(())
}

fn normalize_rel_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_start_matches("./");
    validate_zip_entry_name(trimmed)
}

fn strip_single_zip_prefix(files: BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Vec<u8>> {
    if files.is_empty() {
        return files;
    }
    let first_prefix = files
        .keys()
        .next()
        .and_then(|k| k.split_once('/').map(|(p, _)| format!("{p}/")));
    if let Some(prefix) = first_prefix {
        if files.keys().all(|k| k.starts_with(&prefix) && k.len() > prefix.len()) {
            return files
                .into_iter()
                .map(|(k, v)| (k[prefix.len()..].to_string(), v))
                .collect();
        }
    }
    files
}

fn detect_main_tex(src: &ProjectSource<'_>) -> Result<String> {
    for preferred in ["main.tex", "thesis.tex", "manuscript.tex", "paper.tex"] {
        if src.exists(preferred) {
            return Ok(preferred.to_string());
        }
    }
    let root_files = src.list_root_files();
    for f in &root_files {
        if f.ends_with(".tex") || f.ends_with(".ltx") {
            if let Ok(txt) = src.read_text(f) {
                if txt.contains("\\documentclass") {
                    return Ok(f.clone());
                }
            }
        }
    }
    for f in &root_files {
        if f.ends_with(".tex") || f.ends_with(".ltx") {
            return Ok(f.clone());
        }
    }
    Err(HeyHoError::NotFound(
        "no root .tex file (e.g. main.tex) found in Overleaf project".into(),
    ))
}

fn split_preamble_and_body(tex: &str) -> (String, String) {
    if let Some(start) = tex.find("\\begin{document}") {
        let preamble = tex[..start].to_string();
        let after = &tex[start + "\\begin{document}".len()..];
        let body = if let Some(end) = after.rfind("\\end{document}") {
            after[..end].to_string()
        } else {
            after.to_string()
        };
        (preamble, body)
    } else {
        (String::new(), tex.to_string())
    }
}

fn strip_tex_comment(line: &str) -> &str {
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '%' {
            return &line[..idx];
        }
    }
    line
}

#[allow(clippy::too_many_arguments)]
fn expand_includes_recursive(
    src: &ProjectSource<'_>,
    tex: &str,
    active_stack: &mut Vec<String>,
    included_files: &mut Vec<String>,
    include_count: &mut usize,
    total_bytes: &mut usize,
    depth: usize,
    emit_markers: bool,
) -> Result<String> {
    if depth >= MAX_INCLUDE_DEPTH {
        return Err(HeyHoError::SecurityViolation(format!(
            "LaTeX \\input/\\include nesting depth exceeded limit ({MAX_INCLUDE_DEPTH})"
        )));
    }
    let mut out = String::with_capacity(tex.len());
    for line in tex.lines() {
        let clean = strip_tex_comment(line);
        let trimmed = clean.trim();
        let inc_cmd = if trimmed.starts_with("\\input{") {
            Some(("\\input", false))
        } else if trimmed.starts_with("\\include{") {
            Some(("\\include", true))
        } else {
            None
        };
        if let Some((cmd, is_include)) = inc_cmd {
            if let Some((raw_target, after)) = read_balanced_braces(trimmed, cmd.len()) {
                let target_clean = raw_target.trim();
                if !target_clean.is_empty() {
                    let candidate = if target_clean.ends_with(".tex") || target_clean.ends_with(".ltx")
                    {
                        target_clean.to_string()
                    } else {
                        format!("{target_clean}.tex")
                    };
                    let norm = normalize_rel_path(&candidate)?;
                    if active_stack.contains(&norm) {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "cyclic LaTeX \\input/\\include detected: {norm}"
                        )));
                    }
                    *include_count += 1;
                    if *include_count > MAX_INCLUDE_FILES {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "LaTeX include expansion exceeded max file limit ({MAX_INCLUDE_FILES})"
                        )));
                    }
                    if src.exists(&norm) {
                        let child_tex = src.read_text(&norm)?;
                        *total_bytes = total_bytes.saturating_add(child_tex.len());
                        if *total_bytes > MAX_TOTAL_LATEX_BYTES {
                            return Err(HeyHoError::SecurityViolation(
                                "LaTeX expanded project exceeded 16 MiB safety cap".into(),
                            ));
                        }
                        included_files.push(norm.clone());
                        active_stack.push(norm.clone());
                        let expanded = expand_includes_recursive(
                            src,
                            &child_tex,
                            active_stack,
                            included_files,
                            include_count,
                            total_bytes,
                            depth + 1,
                            emit_markers,
                        )?;
                        active_stack.pop();
                        if emit_markers {
                            let kind = if is_include { "INCLUDE" } else { "INPUT" };
                            out.push_str(&format!("\n%%HEYHO_{kind}_BEGIN:{norm}%%\n"));
                        }
                        out.push_str(&expanded);
                        if emit_markers {
                            out.push_str(&format!("\n%%HEYHO_FILE_END:{norm}%%\n"));
                        }
                        let rest = trimmed[after..].trim();
                        if !rest.is_empty() {
                            out.push_str(rest);
                            out.push('\n');
                        }
                        continue;
                    }
                }
            }
        }
        out.push_str(clean);
        out.push('\n');
    }
    Ok(out)
}

/// Extracts safe zero-argument `\newcommand{\foo}{val}` / `\providecommand{\foo}{val}` definitions.
fn extract_safe_zero_arg_macros(preamble: &str) -> BTreeMap<String, String> {
    let mut macros = BTreeMap::new();
    let forbidden = [
        "ref",
        "nameref",
        "code",
        "textbf",
        "textit",
        "emph",
        "section",
        "chapter",
        "subsection",
        "label",
        "caption",
        "cite",
        "parencite",
        "textcite",
        "topfraction",
        "bottomfraction",
        "textfraction",
        "floatpagefraction",
        "bottomtitlespace",
        "nomlabel",
    ];
    for cmd in ["\\newcommand", "\\providecommand", "\\renewcommand"] {
        let mut pos = 0usize;
        while let Some(rel) = preamble[pos..].find(cmd) {
            let start = pos + rel;
            let mut cur = start + cmd.len();
            if preamble[cur..].starts_with('*') {
                cur += 1;
            }
            while cur < preamble.len() && preamble.as_bytes()[cur].is_ascii_whitespace() {
                cur += 1;
            }
            let Some((raw_name, after_name)) = read_balanced_braces(preamble, cur) else {
                pos = cur.max(start + cmd.len());
                continue;
            };
            let rest = preamble[after_name..].trim_start();
            // Skip macros taking arguments `[N]`
            if rest.starts_with('[') {
                pos = after_name;
                continue;
            }
            let body_pos = preamble.len() - rest.len();
            if let Some((body, after_body)) = read_balanced_braces(preamble, body_pos) {
                let name = raw_name.trim().trim_start_matches('\\').to_string();
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphabetic())
                    && !forbidden.contains(&name.as_str())
                    && body.len() <= 2048
                {
                    macros.insert(name, body);
                }
                pos = after_body;
            } else {
                pos = after_name;
            }
        }
    }
    macros
}

/// Anti-billion-laughs macro expander with strict depth, expansion-count, and output-size caps.
pub fn expand_macros_bounded(input: &str, macros: &BTreeMap<String, String>) -> String {
    if macros.is_empty() {
        return input.to_string();
    }
    let mut current = input.to_string();
    let mut total_expansions = 0usize;

    for _depth in 0..MAX_MACRO_DEPTH {
        let mut next = String::with_capacity(current.len());
        let mut pos = 0usize;
        let mut changed = false;
        let bytes = current.as_bytes();

        while pos < bytes.len() {
            if bytes[pos] == b'\\' {
                let mut end = pos + 1;
                while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                    end += 1;
                }
                if end > pos + 1 {
                    let name = &current[pos + 1..end];
                    if let Some(replacement) = macros.get(name) {
                        if total_expansions < MAX_MACRO_EXPANSIONS
                            && next.len().saturating_add(replacement.len()) <= MAX_EXPANDED_BYTES
                        {
                            next.push_str(replacement);
                            total_expansions += 1;
                            changed = true;
                            pos = end;
                            // Consume optional empty `{}` following zero-arg macro
                            if current[pos..].starts_with("{}") {
                                pos += 2;
                            }
                            continue;
                        }
                    }
                }
            }
            let ch = current[pos..].chars().next().unwrap();
            next.push(ch);
            pos += ch.len_utf8();
        }
        current = next;
        if !changed || total_expansions >= MAX_MACRO_EXPANSIONS || current.len() >= MAX_EXPANDED_BYTES
        {
            break;
        }
    }
    current
}

fn extract_bib_resources(preamble: &str, body: &str, src: &ProjectSource<'_>) -> Vec<String> {
    let mut paths = Vec::new();
    let combined = format!("{preamble}\n{body}");
    for cmd in ["\\addbibresource", "\\bibliography"] {
        let mut pos = 0usize;
        while let Some(rel) = combined[pos..].find(cmd) {
            let start = pos + rel + cmd.len();
            if let Some((arg, after)) = read_balanced_braces(&combined, start) {
                for item in arg.split(',') {
                    let t = item.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let with_ext = if t.ends_with(".bib") {
                        t.to_string()
                    } else {
                        format!("{t}.bib")
                    };
                    if src.exists(&with_ext) && !paths.contains(&with_ext) {
                        paths.push(with_ext);
                    }
                }
                pos = after;
            } else {
                pos = start;
            }
        }
    }
    if paths.is_empty() && src.exists("references.bib") {
        paths.push("references.bib".to_string());
    }
    paths
}

fn extract_title_and_author(preamble: &str, body: &str) -> (String, String) {
    let mut title = String::new();
    let mut author = String::new();

    if let Some(pos) = preamble.find("pdftitle={") {
        if let Some((t, _)) = read_balanced_braces(preamble, pos + "pdftitle=".len()) {
            title = clean_latex_plain(&t);
        }
    }
    if let Some(pos) = preamble.find("pdfauthor={") {
        if let Some((a, _)) = read_balanced_braces(preamble, pos + "pdfauthor=".len()) {
            author = clean_latex_plain(&a);
        }
    }
    if title.is_empty() {
        if let Some(pos) = preamble.find("\\title{") {
            if let Some((t, _)) = read_balanced_braces(preamble, pos + "\\title".len()) {
                title = clean_latex_plain(&t);
            }
        }
    }
    if author.is_empty() {
        if let Some(pos) = preamble.find("\\author{") {
            if let Some((a, _)) = read_balanced_braces(preamble, pos + "\\author".len()) {
                author = clean_latex_plain(&a);
            }
        }
    }
    if title.is_empty() {
        if let Some(pos) = body.find("\\MakeUppercase{") {
            if let Some((t, _)) = read_balanced_braces(body, pos + "\\MakeUppercase".len()) {
                title = clean_latex_plain(&t);
            }
        }
    }
    (title, author)
}

/// Partitions the flattened LaTeX body into:
/// - `00_Front_Matter` (Roman `i..N`, `<w:titlePg/>`)
/// - `01_Chapter_1` .. `0N_Chapter_N` (Arabic `1..N`)
/// - `09_Consolidated_References` (Harvard-ordered `.bib` bibliography, when present)
/// - `10_Appendix_A` .. `12_Appendix_C` (appendices after `\appendix`)
fn partition_overleaf_parts(
    expanded_body: &str,
    proj_title: &str,
    proj_author: &str,
    bibliography: &[BibEntry],
    bib_map: &HashMap<String, BibEntry>,
) -> Vec<OverleafPart> {
    let mut front_latex = String::new();
    let mut front_files: Vec<String> = Vec::new();
    let mut chapter_chunks: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut appendix_chunks: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut saw_printbib = false;

    enum Zone {
        Front,
        Main,
        Appendix,
    }
    let mut zone = Zone::Front;
    let mut cur_file = String::new();

    for line in expanded_body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("%%HEYHO_INCLUDE_BEGIN:")
            .or_else(|| trimmed.strip_prefix("%%HEYHO_INPUT_BEGIN:"))
        {
            if let Some(fname) = rest.strip_suffix("%%") {
                cur_file = fname.to_string();
                match zone {
                    Zone::Front => {
                        if fname.starts_with("chapters/") {
                            zone = Zone::Main;
                            chapter_chunks.push((
                                String::new(),
                                vec![fname.to_string()],
                                String::new(),
                            ));
                        } else if !front_files.contains(&cur_file) {
                            front_files.push(cur_file.clone());
                        }
                    }
                    Zone::Main => {
                        if fname.starts_with("chapters/") {
                            chapter_chunks.push((
                                String::new(),
                                vec![fname.to_string()],
                                String::new(),
                            ));
                        } else if let Some(last) = chapter_chunks.last_mut() {
                            if !last.1.contains(&cur_file) {
                                last.1.push(cur_file.clone());
                            }
                        }
                    }
                    Zone::Appendix => {
                        if fname.starts_with("appendices/") {
                            appendix_chunks.push((
                                String::new(),
                                vec![fname.to_string()],
                                String::new(),
                            ));
                        } else if let Some(last) = appendix_chunks.last_mut() {
                            if !last.1.contains(&cur_file) {
                                last.1.push(cur_file.clone());
                            }
                        }
                    }
                }
            }
            continue;
        }
        if trimmed.starts_with("%%HEYHO_FILE_END:") {
            cur_file.clear();
            continue;
        }

        if trimmed == "\\appendix" || trimmed.starts_with("\\appendix ") {
            zone = Zone::Appendix;
            continue;
        }
        if trimmed.starts_with("\\printbibliography") || trimmed.starts_with("\\bibliography{") {
            saw_printbib = true;
            continue;
        }
        if trimmed == "\\mainmatter" || trimmed == "\\pagenumbering{arabic}" {
            if matches!(zone, Zone::Front) {
                zone = Zone::Main;
            }
            continue;
        }

        // Handle single-file or non-\include `\chapter{...}` or `\chapter[Short]{...}` splits!
        if trimmed.starts_with("\\chapter{") || trimmed.starts_with("\\chapter[") {
            let after_opt = strip_leading_opt_bracket(&trimmed["\\chapter".len()..]);
            let ch_title = read_balanced_braces(after_opt, 0)
                .map(|(t, _)| clean_latex_plain(&t))
                .unwrap_or_default();
            match zone {
                Zone::Front => {
                    zone = Zone::Main;
                    chapter_chunks.push((
                        ch_title,
                        if cur_file.is_empty() {
                            Vec::new()
                        } else {
                            vec![cur_file.clone()]
                        },
                        format!("{line}\n"),
                    ));
                    continue;
                }
                Zone::Main => {
                    // Reuse empty chunk created just before by %%HEYHO_INCLUDE_BEGIN:chapters/...
                    let reuse = chapter_chunks
                        .last()
                        .is_some_and(|(t, _, body)| t.is_empty() && !body.contains("\\chapter{"));
                    if reuse {
                        if let Some(last) = chapter_chunks.last_mut() {
                            last.0 = ch_title;
                            last.2.push_str(line);
                            last.2.push('\n');
                        }
                    } else {
                        chapter_chunks.push((
                            ch_title,
                            if cur_file.is_empty() {
                                Vec::new()
                            } else {
                                vec![cur_file.clone()]
                            },
                            format!("{line}\n"),
                        ));
                    }
                    continue;
                }
                Zone::Appendix => {
                    let reuse = appendix_chunks
                        .last()
                        .is_some_and(|(t, _, body)| t.is_empty() && !body.contains("\\chapter{"));
                    if reuse {
                        if let Some(last) = appendix_chunks.last_mut() {
                            last.0 = ch_title;
                            last.2.push_str(line);
                            last.2.push('\n');
                        }
                    } else {
                        appendix_chunks.push((
                            ch_title,
                            if cur_file.is_empty() {
                                Vec::new()
                            } else {
                                vec![cur_file.clone()]
                            },
                            format!("{line}\n"),
                        ));
                    }
                    continue;
                }
            }
        }

        match zone {
            Zone::Front => {
                front_latex.push_str(line);
                front_latex.push('\n');
            }
            Zone::Main => {
                if chapter_chunks.is_empty() {
                    chapter_chunks.push((String::new(), Vec::new(), String::new()));
                }
                if let Some(last) = chapter_chunks.last_mut() {
                    last.2.push_str(line);
                    last.2.push('\n');
                }
            }
            Zone::Appendix => {
                if appendix_chunks.is_empty() {
                    appendix_chunks.push((String::new(), Vec::new(), String::new()));
                }
                if let Some(last) = appendix_chunks.last_mut() {
                    last.2.push_str(line);
                    last.2.push('\n');
                }
            }
        }
    }

    let mut parts = Vec::new();

    // 00_Front_Matter
    if !front_latex.trim().is_empty() {
        let mut doc = latex_chunk_to_document(&front_latex, proj_title, proj_author, bib_map);
        // Prepend Roman i..N section directive with <w:titlePg/>
        doc.blocks.insert(
            0,
            Block::SectionBreak(SectionDirective {
                orientation: Some(SectionOrientation::Portrait),
                page_number: Some(PageNumberFormat::LowerRoman),
                page_start: Some(1),
                different_first_page: true,
            }),
        );
        parts.push(OverleafPart {
            slug: "00_Front_Matter".to_string(),
            title: "Front Matter".to_string(),
            kind: OverleafPartKind::FrontMatter,
            source_files: front_files,
            latex: front_latex,
            document: doc,
        });
    }

    // 01_Chapter_1 .. 0N_Chapter_N
    let mut ch_num = 0usize;
    for (raw_title, files, tex) in chapter_chunks {
        if tex.trim().is_empty() {
            continue;
        }
        ch_num += 1;
        let title = if raw_title.is_empty() {
            format!("Chapter {ch_num}")
        } else {
            raw_title
        };
        let mut doc = latex_chunk_to_document(&tex, &title, proj_author, bib_map);
        // Chapter 1 starts Arabic page numbering at 1; subsequent chapters preserve Arabic numbering
        if ch_num == 1 {
            doc.blocks.insert(
                0,
                Block::SectionBreak(SectionDirective {
                    orientation: Some(SectionOrientation::Portrait),
                    page_number: Some(PageNumberFormat::Decimal),
                    page_start: Some(1),
                    different_first_page: false,
                }),
            );
        }
        parts.push(OverleafPart {
            slug: format!("{ch_num:02}_Chapter_{ch_num}"),
            title,
            kind: OverleafPartKind::Chapter(ch_num),
            source_files: files,
            latex: tex,
            document: doc,
        });
    }

    // Consolidated References (`09_Consolidated_References` on an 8-chapter thesis)
    let mut next_idx = ch_num + 1;
    if saw_printbib || !bibliography.is_empty() {
        let mut blocks = vec![Block::Heading {
            level: 1,
            inlines: vec![Inline::Text("Consolidated References".to_string())],
        }];
        for entry in bibliography {
            blocks.push(Block::Paragraph(parse_inlines(&entry.harvard_reference())));
        }
        if bibliography.is_empty() {
            blocks.push(Block::Paragraph(vec![Inline::Text(
                "References compiled from project bibliography.".to_string(),
            )]));
        }
        let ref_doc = Document {
            title: "Consolidated References".to_string(),
            author: proj_author.to_string(),
            date: String::new(),
            metadata: BTreeMap::new(),
            blocks,
        };
        parts.push(OverleafPart {
            slug: format!("{next_idx:02}_Consolidated_References"),
            title: "Consolidated References".to_string(),
            kind: OverleafPartKind::References,
            source_files: Vec::new(),
            latex: "\\printbibliography\n".to_string(),
            document: ref_doc,
        });
        next_idx += 1;
    }

    // Appendices (`10_Appendix_A` .. `12_Appendix_C`)
    let mut app_idx = 0usize;
    for (raw_title, files, tex) in appendix_chunks {
        if tex.trim().is_empty() {
            continue;
        }
        let letter = (b'A' + (app_idx as u8 % 26)) as char;
        app_idx += 1;
        let title = if raw_title.is_empty() {
            format!("Appendix {letter}")
        } else {
            format!("Appendix {letter}: {raw_title}")
        };
        let doc = latex_chunk_to_document(&tex, &title, proj_author, bib_map);
        parts.push(OverleafPart {
            slug: format!("{next_idx:02}_Appendix_{letter}"),
            title,
            kind: OverleafPartKind::Appendix(letter),
            source_files: files,
            latex: tex,
            document: doc,
        });
        next_idx += 1;
    }

    // Fallback when single-file LaTeX had no chapters/frontmatter split
    if parts.is_empty() {
        let doc = latex_chunk_to_document(expanded_body, proj_title, proj_author, bib_map);
        parts.push(OverleafPart {
            slug: "01_Chapter_1".to_string(),
            title: if proj_title.is_empty() {
                "Document".to_string()
            } else {
                proj_title.to_string()
            },
            kind: OverleafPartKind::Chapter(1),
            source_files: Vec::new(),
            latex: expanded_body.to_string(),
            document: doc,
        });
    }

    parts
}

/// Converts a rich LaTeX chunk into a [`Document`] preserving Booktabs tables with
/// `short_caption` (`TC \f T`), figures with `short_caption` (`TC \f F`), `<m:oMath>` equations,
/// landscape breaks, lists, code listings, TOC/LOF/LOT fields, links, and Harvard citations.
fn latex_chunk_to_document(
    tex: &str,
    title: &str,
    author: &str,
    bib_map: &HashMap<String, BibEntry>,
) -> Document {
    let mut blocks: Vec<Block> = Vec::new();
    let lines: Vec<&str> = tex.lines().collect();
    let mut i = 0usize;
    let mut para_buf: Vec<String> = Vec::new();

    let flush_para = |buf: &mut Vec<String>, blocks: &mut Vec<Block>| {
        if buf.is_empty() {
            return;
        }
        let joined = buf.join(" ");
        buf.clear();
        let md_inline = convert_rich_inline_latex(&joined, bib_map);
        let trimmed = md_inline.trim();
        if !trimmed.is_empty() {
            blocks.push(Block::Paragraph(parse_inlines(trimmed)));
        }
    };

    while i < lines.len() {
        let trimmed = strip_tex_comment(lines[i]).trim().to_string();
        if trimmed.is_empty() {
            flush_para(&mut para_buf, &mut blocks);
            i += 1;
            continue;
        }

        // Skip layout/wrapper noise lines
        if matches!(
            trimmed.as_str(),
            "\\clearpage"
                | "\\newpage"
                | "\\cleardoublepage"
                | "\\centering"
                | "\\vfill"
                | "\\bigskip"
                | "\\medskip"
                | "\\smallskip"
                | "\\begin{center}"
                | "\\end{center}"
                | "\\begin{titlepage}"
                | "\\end{titlepage}"
                | "\\begin{refsegment}"
                | "\\end{refsegment}"
                | "\\begin{tcolorbox}"
                | "\\end{tcolorbox}"
                | "\\maketitle"
                | "\\noindent"
        ) || trimmed.starts_with("\\vspace")
            || trimmed.starts_with("\\hspace")
            || trimmed.starts_with("\\hypersetup")
            || trimmed.starts_with("\\pagestyle")
            || trimmed.starts_with("\\setstretch")
            || trimmed.starts_with("\\label{")
            || trimmed.starts_with("\\begin{tcolorbox}[")
            || trimmed.starts_with("\\printbibliography")
        {
            flush_para(&mut para_buf, &mut blocks);
            i += 1;
            continue;
        }

        // Automated index commands
        if trimmed == "\\tableofcontents" {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::TocField(TocFieldKind::TableOfContents));
            i += 1;
            continue;
        }
        if trimmed == "\\listoffigures" {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::TocField(TocFieldKind::ListOfFigures));
            i += 1;
            continue;
        }
        if trimmed == "\\listoftables" {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::TocField(TocFieldKind::ListOfTables));
            i += 1;
            continue;
        }

        // Landscape / Portrait orientation breaks
        if trimmed == "\\begin{landscape}" {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::SectionBreak(SectionDirective {
                orientation: Some(SectionOrientation::Landscape),
                ..SectionDirective::default()
            }));
            i += 1;
            continue;
        }
        if trimmed == "\\end{landscape}" {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::SectionBreak(SectionDirective {
                orientation: Some(SectionOrientation::Portrait),
                ..SectionDirective::default()
            }));
            i += 1;
            continue;
        }

        // Page numbering directives
        if trimmed.starts_with("\\pagenumbering{") {
            flush_para(&mut para_buf, &mut blocks);
            if let Some((arg, _)) = read_balanced_braces(&trimmed, "\\pagenumbering".len()) {
                if let Some(fmt) = PageNumberFormat::parse_token(&arg) {
                    blocks.push(Block::SectionBreak(SectionDirective {
                        orientation: None,
                        page_number: Some(fmt),
                        page_start: Some(1),
                        different_first_page: fmt == PageNumberFormat::None,
                    }));
                }
            }
            i += 1;
            continue;
        }

        // Headings: \chapter -> H1, \section -> H2, \subsection -> H3, \subsubsection -> H4, \paragraph -> H5
        if let Some((level, heading_raw, after_rest)) = parse_thesis_heading(&trimmed) {
            flush_para(&mut para_buf, &mut blocks);
            let mut label = extract_inline_label(after_rest);
            let remainder = strip_inline_labels(after_rest).trim().to_string();
            if label.is_none() && remainder.is_empty() && i + 1 < lines.len() {
                let nxt = lines[i + 1].trim();
                if nxt.starts_with("\\label{") {
                    label = extract_inline_label(nxt);
                    i += 1;
                }
            }
            let mut text = convert_rich_inline_latex(&heading_raw, bib_map);
            if let Some(lbl) = label {
                text.push_str(&format!(" {{#{lbl}}}"));
            }
            blocks.push(Block::Heading {
                level,
                inlines: parse_inlines(text.trim()),
            });
            if !remainder.is_empty() {
                para_buf.push(remainder);
            }
            i += 1;
            continue;
        }

        // Display math: \begin{equation}, \begin{align}, \[ ... \]
        if trimmed.starts_with("\\begin{equation")
            || trimmed.starts_with("\\begin{align")
            || trimmed.starts_with("\\begin{gather")
        {
            flush_para(&mut para_buf, &mut blocks);
            let env = extract_env_name(&trimmed).unwrap_or("equation");
            let end_tok = format!("\\end{{{env}}}");
            i += 1;
            let mut math_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().contains(&end_tok) {
                let l = strip_tex_comment(lines[i]).trim();
                if !l.starts_with("\\label{") && !l.is_empty() {
                    math_lines.push(l.to_string());
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            let expr = math_lines.join(" ");
            if !expr.trim().is_empty() {
                blocks.push(Block::MathBlock(expr));
            }
            continue;
        }
        if trimmed == "\\[" || (trimmed.starts_with("\\[") && !trimmed.contains("\\]")) {
            flush_para(&mut para_buf, &mut blocks);
            let mut math_lines = Vec::new();
            let first = trimmed.trim_start_matches("\\[").trim();
            if !first.is_empty() {
                math_lines.push(first.to_string());
            }
            i += 1;
            while i < lines.len() && !lines[i].trim().contains("\\]") {
                math_lines.push(strip_tex_comment(lines[i]).trim().to_string());
                i += 1;
            }
            if i < lines.len() {
                let last = strip_tex_comment(lines[i])
                    .trim()
                    .trim_end_matches("\\]")
                    .trim();
                if !last.is_empty() {
                    math_lines.push(last.to_string());
                }
                i += 1;
            }
            let expr = math_lines.join(" ");
            if !expr.trim().is_empty() {
                blocks.push(Block::MathBlock(expr));
            }
            continue;
        }

        // Code environments: verbatim, lstlisting, minted
        if trimmed.starts_with("\\begin{verbatim}")
            || trimmed.starts_with("\\begin{lstlisting}")
            || trimmed.starts_with("\\begin{minted}")
        {
            flush_para(&mut para_buf, &mut blocks);
            let env = extract_env_name(&trimmed).unwrap_or("verbatim");
            let end_tok = format!("\\end{{{env}}}");
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && lines[i].trim() != end_tok {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            blocks.push(Block::CodeBlock {
                lang: env.to_string(),
                code: code_lines.join("\n"),
            });
            continue;
        }

        // Figure environment (\begin{figure} ... \includegraphics ... \caption[Short]{Full})
        if trimmed.starts_with("\\begin{figure") {
            flush_para(&mut para_buf, &mut blocks);
            let env = extract_env_name(&trimmed).unwrap_or("figure");
            let end_tok = format!("\\end{{{env}}}");
            i += 1;
            let mut env_buf = String::new();
            while i < lines.len() && !lines[i].trim().contains(&end_tok) {
                env_buf.push_str(strip_tex_comment(lines[i]));
                env_buf.push('\n');
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            let src_path = extract_includegraphics_path(&env_buf).unwrap_or_default();
            let (short_cap, full_cap) = extract_caption_short_and_full(&env_buf, bib_map);
            let alt = full_cap
                .or_else(|| short_cap.clone())
                .unwrap_or_else(|| src_path.clone());
            blocks.push(Block::Image {
                alt,
                src: src_path,
                svg_data: None,
                short_caption: short_cap,
            });
            continue;
        }

        // Standalone \includegraphics outside figure (e.g., titlepage logo)
        if trimmed.contains("\\includegraphics") {
            flush_para(&mut para_buf, &mut blocks);
            if let Some(src_path) = extract_includegraphics_path(&trimmed) {
                blocks.push(Block::Image {
                    alt: src_path.clone(),
                    src: src_path,
                    svg_data: None,
                    short_caption: None,
                });
            }
            i += 1;
            continue;
        }

        // Table / Sidewaystable / Longtable / Tabular / Tabularx / Xltabular environment
        if trimmed.starts_with("\\begin{table")
            || trimmed.starts_with("\\begin{sidewaystable")
            || trimmed.starts_with("\\begin{longtable")
            || trimmed.starts_with("\\begin{xltabular")
            || trimmed.starts_with("\\begin{tabular")
            || trimmed.contains("\\begin{tabularx}")
            || trimmed.contains("\\begin{tabular}")
        {
            flush_para(&mut para_buf, &mut blocks);
            let is_sideways = trimmed.starts_with("\\begin{sidewaystable");
            let env = extract_env_name(&trimmed).unwrap_or("table");
            let end_tok = format!("\\end{{{env}}}");
            let mut env_buf = String::new();
            env_buf.push_str(&trimmed);
            env_buf.push('\n');
            i += 1;
            while i < lines.len() && !lines[i].trim().contains(&end_tok) {
                env_buf.push_str(strip_tex_comment(lines[i]));
                env_buf.push('\n');
                i += 1;
            }
            if i < lines.len() {
                env_buf.push_str(strip_tex_comment(lines[i]));
                env_buf.push('\n');
                i += 1;
            }
            if let Some(tbl) = parse_rich_latex_table(&env_buf, bib_map) {
                if is_sideways {
                    blocks.push(Block::SectionBreak(SectionDirective {
                        orientation: Some(SectionOrientation::Landscape),
                        ..SectionDirective::default()
                    }));
                }
                blocks.push(Block::Table(tbl));
                if is_sideways {
                    blocks.push(Block::SectionBreak(SectionDirective {
                        orientation: Some(SectionOrientation::Portrait),
                        ..SectionDirective::default()
                    }));
                }
            }
            continue;
        }

        // Lists: itemize / enumerate
        if trimmed.starts_with("\\begin{itemize}") || trimmed.starts_with("\\begin{enumerate}") {
            flush_para(&mut para_buf, &mut blocks);
            let ordered = trimmed.starts_with("\\begin{enumerate}");
            let end_tok = if ordered {
                "\\end{enumerate}"
            } else {
                "\\end{itemize}"
            };
            i += 1;
            let mut items: Vec<Vec<Inline>> = Vec::new();
            let mut cur_item = String::new();
            while i < lines.len() && !lines[i].trim().starts_with(end_tok) {
                let l = strip_tex_comment(lines[i]).trim();
                if let Some(after_item) = l.strip_prefix("\\item") {
                    if !cur_item.trim().is_empty() {
                        let md = convert_rich_inline_latex(&cur_item, bib_map);
                        items.push(parse_inlines(md.trim()));
                        cur_item.clear();
                    }
                    // Strip optional `[label]` after `\item`
                    let body = strip_leading_opt_bracket(after_item);
                    cur_item.push_str(body.trim());
                } else if !l.is_empty() {
                    if !cur_item.is_empty() {
                        cur_item.push(' ');
                    }
                    cur_item.push_str(l);
                }
                i += 1;
            }
            if !cur_item.trim().is_empty() {
                let md = convert_rich_inline_latex(&cur_item, bib_map);
                items.push(parse_inlines(md.trim()));
            }
            if i < lines.len() {
                i += 1;
            }
            if !items.is_empty() {
                blocks.push(Block::List { ordered, items });
            }
            continue;
        }

        // Blockquote
        if trimmed == "\\begin{quote}" {
            flush_para(&mut para_buf, &mut blocks);
            i += 1;
            let mut q = Vec::new();
            while i < lines.len() && lines[i].trim() != "\\end{quote}" {
                let l = strip_tex_comment(lines[i]).trim();
                if !l.is_empty() {
                    q.push(l.to_string());
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if !q.is_empty() {
                let md = convert_rich_inline_latex(&q.join(" "), bib_map);
                blocks.push(Block::BlockQuote(parse_inlines(md.trim())));
            }
            continue;
        }

        para_buf.push(trimmed);
        i += 1;
    }

    flush_para(&mut para_buf, &mut blocks);
    Document {
        title: title.to_string(),
        author: author.to_string(),
        date: String::new(),
        metadata: BTreeMap::new(),
        blocks,
    }
}

fn extract_env_name(line: &str) -> Option<&str> {
    let pos = line.find("\\begin{")? + "\\begin{".len();
    let end = line[pos..].find('}')?;
    Some(&line[pos..pos + end])
}

fn strip_leading_opt_bracket(s: &str) -> &str {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('[') {
        let mut depth = 1usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return rest[idx + 1..].trim_start();
                    }
                }
                _ => {}
            }
        }
    }
    t
}

fn parse_thesis_heading(line: &str) -> Option<(u8, String, &str)> {
    for (cmd, lvl) in [
        ("\\chapter*", 1u8),
        ("\\chapter", 1),
        ("\\section*", 2),
        ("\\section", 2),
        ("\\subsection*", 3),
        ("\\subsection", 3),
        ("\\subsubsection*", 4),
        ("\\subsubsection", 4),
        ("\\paragraph*", 5),
        ("\\paragraph", 5),
    ] {
        if let Some(rest) = line.strip_prefix(cmd) {
            let after_opt = strip_leading_opt_bracket(rest);
            if let Some((arg, end)) = read_balanced_braces(after_opt, 0) {
                return Some((lvl, arg, &after_opt[end..]));
            }
        }
    }
    None
}

fn extract_inline_label(s: &str) -> Option<String> {
    let pos = s.find("\\label{")?;
    read_balanced_braces(s, pos + "\\label".len()).map(|(lbl, _)| lbl.trim().to_string())
}

fn strip_inline_labels(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find("\\label{") {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        if let Some((_, after)) = read_balanced_braces(s, start + "\\label".len()) {
            pos = after;
        } else {
            pos = start + "\\label{".len();
        }
    }
    out.push_str(&s[pos..]);
    out
}

fn extract_includegraphics_path(chunk: &str) -> Option<String> {
    let pos = chunk.find("\\includegraphics")?;
    let after = &chunk[pos + "\\includegraphics".len()..];
    let after_opt = strip_leading_opt_bracket(after);
    read_balanced_braces(after_opt, 0).map(|(p, _)| p.trim().to_string())
}

fn extract_caption_short_and_full(
    chunk: &str,
    bib_map: &HashMap<String, BibEntry>,
) -> (Option<String>, Option<String>) {
    let Some(pos) = chunk.find("\\caption") else {
        return (None, None);
    };
    let mut rest = &chunk[pos + "\\caption".len()..];
    if let Some(stripped) = rest.strip_prefix('*') {
        rest = stripped;
    }
    rest = rest.trim_start();
    let mut short = None;
    if let Some(after_lb) = rest.strip_prefix('[') {
        let mut depth = 1usize;
        let mut end_idx = None;
        for (idx, ch) in after_lb.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(e) = end_idx {
            let raw_short = &after_lb[..e];
            short = Some(clean_latex_plain(raw_short));
            rest = after_lb[e + 1..].trim_start();
        }
    }
    let full = read_balanced_braces(rest, 0)
        .map(|(f, _)| clean_latex_plain(&convert_rich_inline_latex(&f, bib_map)));
    (short, full)
}

fn parse_rich_latex_table(
    env_buf: &str,
    bib_map: &HashMap<String, BibEntry>,
) -> Option<Table> {
    let (short_caption, caption) = extract_caption_short_and_full(env_buf, bib_map);

    // Locate inner tabular/longtable/tabularx/xltabular body
    let body_slice = extract_tabular_body(env_buf).unwrap_or(env_buf);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row_accum = String::new();

    for raw_line in body_slice.lines() {
        let t = raw_line.trim();
        if t.is_empty()
            || matches!(
                t,
                "\\toprule"
                    | "\\midrule"
                    | "\\bottomrule"
                    | "\\hline"
                    | "\\endfirsthead"
                    | "\\endhead"
                    | "\\endfoot"
                    | "\\endlastfoot"
            )
            || t.starts_with("\\caption")
            || t.starts_with("\\label{")
            || t.starts_with("\\cmidrule")
            || t.starts_with("\\multicolumn") && t.contains("Continued")
        {
            continue;
        }
        if !row_accum.is_empty() {
            row_accum.push(' ');
        }
        row_accum.push_str(t);
        if row_accum.contains("\\\\") {
            let clean_row = row_accum
                .split("\\\\")
                .next()
                .unwrap_or("")
                .trim();
            let raw_cells = split_unescaped_amp(clean_row);
            if raw_cells.len() >= 2 {
                let cells: Vec<String> = raw_cells
                    .into_iter()
                    .map(|c| {
                        let unwrapped = unwrap_multicolumn(c.trim());
                        clean_latex_plain(&convert_rich_inline_latex(&unwrapped, bib_map))
                    })
                    .collect();
                rows.push(cells);
            }
            row_accum.clear();
        }
    }

    if rows.is_empty() {
        return None;
    }
    let headers = rows.remove(0);
    Some(Table {
        headers,
        rows,
        caption,
        short_caption,
    })
}

fn extract_tabular_body(s: &str) -> Option<&str> {
    for env in ["tabularx", "xltabular", "longtable", "tabular"] {
        let open = format!("\\begin{{{env}}}");
        let close = format!("\\end{{{env}}}");
        if let Some(pos) = s.find(&open) {
            let mut cur = pos + open.len();
            // Skip `{width}` for tabularx/xltabular and `{colspec}`
            let skip_braces = if env == "tabularx" || env == "xltabular" {
                2
            } else {
                1
            };
            for _ in 0..skip_braces {
                let ws = s[cur..].len() - s[cur..].trim_start().len();
                cur += ws;
                if let Some((_, after)) = read_balanced_braces(s, cur) {
                    cur = after;
                }
            }
            let end = s[cur..].rfind(&close).map(|e| cur + e).unwrap_or(s.len());
            return Some(&s[cur..end]);
        }
    }
    None
}

fn unwrap_multicolumn(cell: &str) -> String {
    if let Some(pos) = cell.find("\\multicolumn{") {
        let mut cur = pos + "\\multicolumn".len();
        for _ in 0..2 {
            if let Some((_, after)) = read_balanced_braces(cell, cur) {
                cur = after;
            } else {
                return cell.to_string();
            }
        }
        if let Some((content, _)) = read_balanced_braces(cell, cur) {
            return content;
        }
    }
    cell.to_string()
}

fn split_unescaped_amp(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '&' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}

/// Converts inline LaTeX (including `\texorpdfstring`, `\MakeUppercase`, `\textcolor`,
/// `\parencites`, `\textcite`, `\code`, accents `\'e`, etc.) into clean Markdown inline syntax.
fn convert_rich_inline_latex(input: &str, bib_map: &HashMap<String, BibEntry>) -> String {
    let mut s = input.to_string();
    // \texorpdfstring{A}{B} -> A
    s = replace_two_arg_keep_first(&s, "\\texorpdfstring");
    // \textcolor{color}{text} -> text
    s = replace_two_arg_keep_second(&s, "\\textcolor");
    // \MakeUppercase{text} -> TEXT
    s = replace_one_arg_transform(&s, "\\MakeUppercase", |inner| inner.to_uppercase());
    // Resolve Harvard citations using parsed `.bib` map
    s = resolve_harvard_citations(&s, bib_map);
    // Strip formatting-only wrappers
    for wrapper in [
        "\\begin{titlepage}",
        "\\end{titlepage}",
        "\\begin{center}",
        "\\end{center}",
        "\\centering",
        "\\clearpage",
        "\\newpage",
        "\\large",
        "\\Large",
        "\\normalsize",
        "\\small",
        "\\footnotesize",
        "\\noindent",
    ] {
        s = s.replace(wrapper, "");
    }
    // Common LaTeX diacritics (e.g., Zan\'e -> Zané)
    s = s
        .replace("\\'e", "é")
        .replace("\\'{e}", "é")
        .replace("\\'a", "á")
        .replace("\\\"u", "ü")
        .replace("\\\"o", "ö")
        .replace("\\`e", "è")
        .replace("\\\\", " ")
        .replace("---", "—")
        .replace("--", "–");

    // Delegate standard inline commands (\textbf, \textit, \code, \texttt, \href, \url, \hyperref, \ref, etc.)
    crate::latex::convert_inline_latex(&s)
}

fn resolve_harvard_citations(input: &str, bib_map: &HashMap<String, BibEntry>) -> String {
    let mut s = input.to_string();
    for (cmd, paren) in [
        ("\\parencites", true),
        ("\\parencite", true),
        ("\\citep", true),
        ("\\autocite", true),
        ("\\textcite", false),
        ("\\citet", false),
        ("\\cite", true),
    ] {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        while let Some(rel) = s[pos..].find(cmd) {
            let start = pos + rel;
            let after_cmd = start + cmd.len();
            let next_byte = s.as_bytes().get(after_cmd).copied();
            if !matches!(next_byte, Some(b'{') | Some(b'[')) {
                out.push_str(&s[pos..after_cmd]);
                pos = after_cmd;
                continue;
            }
            out.push_str(&s[pos..start]);
            // Skip up to two optional `[pre][post]` arguments before `{keys}`
            let mut rest = &s[after_cmd..];
            for _ in 0..2 {
                if rest.starts_with('[') {
                    rest = strip_leading_opt_bracket(rest);
                }
            }
            let brace_pos = s.len() - rest.len();
            if let Some((arg, after)) = read_balanced_braces(&s, brace_pos) {
                let items: Vec<String> = arg
                    .split(',')
                    .map(|k| k.trim())
                    .filter(|k| !k.is_empty())
                    .map(|k| {
                        if let Some(entry) = bib_map.get(k) {
                            entry.harvard_in_text()
                        } else {
                            k.to_string()
                        }
                    })
                    .collect();
                if paren {
                    out.push_str(&format!("({})", items.join("; ")));
                } else {
                    out.push_str(&items.join("; "));
                }
                pos = after;
            } else {
                out.push_str(cmd);
                pos = after_cmd;
            }
        }
        out.push_str(&s[pos..]);
        s = out;
    }
    s
}

fn replace_two_arg_keep_first(input: &str, cmd: &str) -> String {
    let needle = format!("{cmd}{{");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((a1, p1)) = read_balanced_braces(input, start + cmd.len()) {
            let ws = input[p1..].len() - input[p1..].trim_start().len();
            if let Some((_, p2)) = read_balanced_braces(input, p1 + ws) {
                out.push_str(&a1);
                pos = p2;
                continue;
            }
        }
        out.push_str(&needle);
        pos = start + needle.len();
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_two_arg_keep_second(input: &str, cmd: &str) -> String {
    let needle = format!("{cmd}{{");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((_, p1)) = read_balanced_braces(input, start + cmd.len()) {
            let ws = input[p1..].len() - input[p1..].trim_start().len();
            if let Some((a2, p2)) = read_balanced_braces(input, p1 + ws) {
                out.push_str(&a2);
                pos = p2;
                continue;
            }
        }
        out.push_str(&needle);
        pos = start + needle.len();
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_one_arg_transform<F>(input: &str, cmd: &str, f: F) -> String
where
    F: Fn(&str) -> String,
{
    let needle = format!("{cmd}{{");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((inner, after)) = read_balanced_braces(input, start + cmd.len()) {
            out.push_str(&f(&inner));
            pos = after;
        } else {
            out.push_str(&needle);
            pos = start + needle.len();
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn clean_latex_plain(s: &str) -> String {
    let inl = parse_inlines(&crate::latex::convert_inline_latex(s));
    let plain: String = inl.iter().map(Inline::plain_text).collect();
    plain
        .replace(['{', '}'], "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Pure-Rust UTF-8-BOM-safe BibTeX parser (zero panics on unclosed entries or non-ASCII text).
#[must_use]
pub fn parse_bibtex_entries(input: &str) -> Vec<BibEntry> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut entries = Vec::new();
    let bytes = clean.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(at_rel) = clean[pos..].find('@') else {
            break;
        };
        let at = pos + at_rel;
        let mut t_end = at + 1;
        while t_end < bytes.len() && bytes[t_end].is_ascii_alphabetic() {
            t_end += 1;
        }
        let entry_type = clean[at + 1..t_end].to_ascii_lowercase();
        let mut cur = t_end;
        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if cur >= bytes.len() || (bytes[cur] != b'{' && bytes[cur] != b'(') {
            pos = cur.max(at + 1);
            continue;
        }
        let open_ch = bytes[cur] as char;
        let close_ch = if open_ch == '{' { '}' } else { ')' };
        let body_start = cur + 1;
        let mut depth = 1usize;
        let mut body_end = clean.len();
        let mut after_entry = clean.len();
        for (off, ch) in clean[body_start..].char_indices() {
            if ch == open_ch {
                depth += 1;
            } else if ch == close_ch {
                depth -= 1;
                if depth == 0 {
                    body_end = body_start + off;
                    after_entry = body_end + ch.len_utf8();
                    break;
                }
            }
        }
        pos = after_entry;

        if matches!(entry_type.as_str(), "comment" | "preamble" | "string")
            || body_end <= body_start
        {
            continue;
        }
        let body = &clean[body_start..body_end];
        let Some(comma) = body.find(',') else {
            continue;
        };
        let key = body[..comma].trim().to_string();
        if key.is_empty() {
            continue;
        }
        let fields = parse_bib_field_map(&body[comma + 1..]);
        entries.push(BibEntry {
            key,
            entry_type,
            author: fields
                .get("author")
                .or_else(|| fields.get("editor"))
                .cloned()
                .unwrap_or_default(),
            year: fields
                .get("year")
                .or_else(|| fields.get("date"))
                .map(|y| y.chars().take(4).collect())
                .unwrap_or_default(),
            title: fields.get("title").cloned().unwrap_or_default(),
            venue: fields
                .get("journal")
                .or_else(|| fields.get("journaltitle"))
                .or_else(|| fields.get("booktitle"))
                .or_else(|| fields.get("publisher"))
                .cloned()
                .unwrap_or_default(),
            volume: fields.get("volume").cloned().unwrap_or_default(),
            number: fields.get("number").cloned().unwrap_or_default(),
            pages: fields
                .get("pages")
                .map(|p| p.replace("--", "–"))
                .unwrap_or_default(),
            doi: fields.get("doi").cloned().unwrap_or_default(),
            url: fields.get("url").cloned().unwrap_or_default(),
        });
    }
    entries
}

fn parse_bib_field_map(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        while pos < bytes.len()
            && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',')
        {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let k_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'_' | b'-'))
        {
            pos += 1;
        }
        let key = body[k_start..pos].trim().to_ascii_lowercase();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            pos += 1;
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let val = if bytes[pos] == b'{' {
            if let Some((v, nxt)) = read_balanced_braces(body, pos) {
                pos = nxt;
                v
            } else {
                let v = body[pos + 1..].to_string();
                pos = bytes.len();
                v
            }
        } else if bytes[pos] == b'"' {
            let v_start = pos + 1;
            let mut cur = v_start;
            let mut escaped = false;
            let mut v_end = body.len();
            for (off, ch) in body[v_start..].char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    v_end = v_start + off;
                    cur = v_end + 1;
                    break;
                }
            }
            pos = cur.max(v_end);
            body[v_start..v_end].to_string()
        } else {
            let v_start = pos;
            while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b'\n' {
                pos += 1;
            }
            body[v_start..pos].trim().to_string()
        };
        if !key.is_empty() {
            let cleaned = val
                .replace(['{', '}'], "")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            map.insert(key, cleaned);
        }
    }
    map
}

fn split_bib_authors(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(" and ") {
        for sub in part.split(" AND ") {
            let t = sub.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

fn extract_surname(author: &str) -> String {
    let t = author.trim();
    if let Some((last, _)) = t.split_once(',') {
        last.trim().to_string()
    } else {
        t.split_whitespace().last().unwrap_or(t).to_string()
    }
}

fn format_harvard_authors(raw: &str) -> String {
    let authors = split_bib_authors(raw);
    if authors.is_empty() {
        return String::new();
    }
    let formatted: Vec<String> = authors
        .iter()
        .take(8)
        .map(|a| {
            if let Some((last, first)) = a.split_once(',') {
                let inits: String = first
                    .split_whitespace()
                    .filter_map(|w| w.chars().next())
                    .map(|c| format!("{}.", c.to_uppercase()))
                    .collect();
                if inits.is_empty() {
                    last.trim().to_string()
                } else {
                    format!("{}, {inits}", last.trim())
                }
            } else {
                let words: Vec<&str> = a.split_whitespace().collect();
                if words.len() <= 1 {
                    a.trim().to_string()
                } else {
                    let last = words[words.len() - 1];
                    let inits: String = words[..words.len() - 1]
                        .iter()
                        .filter_map(|w| w.chars().next())
                        .map(|c| format!("{}.", c.to_uppercase()))
                        .collect();
                    format!("{last}, {inits}")
                }
            }
        })
        .collect();
    if authors.len() > 8 {
        format!("{}, et al.", formatted.join(", "))
    } else {
        formatted.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::zip::ZipWriter;

    fn make_temp_thesis_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "heyho_overleaf_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(root.join("frontmatter")).unwrap();
        fs::create_dir_all(root.join("chapters")).unwrap();
        fs::create_dir_all(root.join("appendices")).unwrap();
        fs::create_dir_all(root.join("figures")).unwrap();

        let main_tex = r"\documentclass[12pt,a4paper]{report}
\usepackage{booktabs}
\usepackage{pdflscape}
\newcommand{\mycohort}{DDD-Africa}
\addbibresource{references.bib}
\title{A Bioinformatics Workflow for Exome CNV Analysis}
\author{Yonatan Ariel Wolberg}
\begin{document}
\pagenumbering{roman}
\input{frontmatter/titlepage}
\input{frontmatter/abstract}
\tableofcontents
\listoffigures
\listoftables
\clearpage
\pagenumbering{arabic}
\include{chapters/ch1_intro}
\include{chapters/ch2_methods}
\printbibliography[title={Consolidated References}]
\appendix
\input{appendices/appA_gov}
\end{document}
";
        fs::write(root.join("main.tex"), main_tex).unwrap();
        fs::write(
            root.join("frontmatter/titlepage.tex"),
            r"\begin{titlepage}\textbf{\MakeUppercase{A Bioinformatics Workflow}}\end{titlepage}",
        )
        .unwrap();
        fs::write(
            root.join("frontmatter/abstract.tex"),
            r"\chapter*{Abstract} This thesis evaluates \mycohort{} exome CNVs \parencite{Wright2023}.",
        )
        .unwrap();
        fs::write(
            root.join("chapters/ch1_intro.tex"),
            r"\chapter{Introduction}
\label{ch:intro}
\section{Background}
Exome CNV calling uses \code{CNV-Caller-Combiner} with $\frac{1}{2}$ overlap \parencite{Plagnol2012}.
\begin{equation}
F_1 = \frac{2 \cdot \text{TP}}{2 \cdot \text{TP} + \text{FP} + \text{FN}}
\end{equation}
\begin{figure}[htbp]
\centering
\includegraphics[width=0.8\linewidth]{figures/arch.svg}
\caption[Pipeline architecture.]{Full multi-caller Nextflow pipeline architecture.}
\label{fig:arch}
\end{figure}
",
        )
        .unwrap();
        fs::write(
            root.join("chapters/ch2_methods.tex"),
            r"\chapter{Methods}
\begin{landscape}
\begin{table}[htbp]
\caption[Benchmark metrics.]{Full stratified benchmark metrics across callers.}
\begin{tabular}{lcc}
\toprule
Caller & Recall & Precision \\
\midrule
ExomeDepth & 0.91 & 0.88 \\
GATK-gCNV & 0.94 & 0.92 \\
\bottomrule
\end{tabular}
\end{table}
\end{landscape}
",
        )
        .unwrap();
        fs::write(
            root.join("appendices/appA_gov.tex"),
            r"\chapter{Governance}
Ethics clearance protocol M2502103.
",
        )
        .unwrap();
        fs::write(
            root.join("figures/arch.svg"),
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="200" height="100"><rect width="200" height="100" fill="#eee"/></svg>"##,
        )
        .unwrap();
        fs::write(
            root.join("references.bib"),
            r"@article{Wright2023,
  author = {Wright, Caroline F. and Campbell, Patrick and Firth, Helen V.},
  year = {2023},
  title = {{Genomic diagnosis of rare pediatric disease}},
  journal = {New England Journal of Medicine},
  volume = {388},
  pages = {1559--1571},
  doi = {10.1056/NEJMoa2209046}
}
@article{Plagnol2012,
  author = {Plagnol, Vincent and Curtis, James},
  year = {2012},
  title = {{A robust model for read count data in exome sequencing experiments}},
  journal = {Bioinformatics},
  volume = {28},
  number = {21},
  pages = {2747--2754}
}
",
        )
        .unwrap();
        root
    }

    #[test]
    fn overleaf_project_flattens_splits_compiles_full_and_split_docx_and_caps_macros() {
        let root = make_temp_thesis_dir("full");
        let proj = OverleafProject::from_dir(&root).unwrap();

        assert!(proj.flattened_latex.contains("DDD-Africa"));
        assert_eq!(proj.bibliography.len(), 2);
        // Harvard alphabetical sort: Plagnol before Wright
        assert_eq!(proj.bibliography[0].key, "Plagnol2012");
        assert_eq!(proj.bibliography[1].key, "Wright2023");

        let slugs: Vec<&str> = proj.parts.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(
            slugs,
            vec![
                "00_Front_Matter",
                "01_Chapter_1",
                "02_Chapter_2",
                "03_Consolidated_References",
                "04_Appendix_A"
            ]
        );

        // Compile full DOCX + verify every XML part and TC \f F / TC \f T / OMML / landscape
        let full_docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&full_docx).unwrap();
        let zr = ZipReader::from_bytes(&full_docx).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="lowerRoman" w:start="1"/>"#));
        assert!(doc_xml.contains("<w:titlePg/>"));
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="decimal" w:start="1"/>"#));
        assert!(doc_xml.contains(r#"w:orient="landscape""#));
        assert!(doc_xml.contains("<m:oMath"));
        assert!(doc_xml.contains(r"\f F"));
        assert!(doc_xml.contains(r"\f T"));
        assert!(doc_xml.contains("Wright et al., 2023"));
        assert!(doc_xml.contains("Plagnol and Curtis, 2012"));
        assert!(doc_xml.contains("Consolidated References"));

        // Compile split DOCX files
        let split = compile_overleaf_split_docx(&proj, &DocxOptions::default()).unwrap();
        assert_eq!(split.files.len(), 5);
        for (_, bytes) in &split.files {
            crate::validate_xml_archive_bytes(bytes).unwrap();
        }

        // Anti-billion-laughs macro bomb terminates cleanly and respects expansion cap
        let mut bomb_macros = BTreeMap::new();
        bomb_macros.insert("a".into(), "XXXXXXXXXX".into());
        bomb_macros.insert("b".into(), r"\a\a\a\a\a\a\a\a\a\a".into());
        bomb_macros.insert("c".into(), r"\b\b\b\b\b\b\b\b\b\b".into());
        bomb_macros.insert("d".into(), r"\c\c\c\c\c\c\c\c\c\c".into());
        let expanded = expand_macros_bounded(r"\d\d\d\d", &bomb_macros);
        assert!(expanded.len() <= MAX_EXPANDED_BYTES);

        // Cycle guard on \input
        let mut zw = ZipWriter::new();
        zw.add_deflated("main.tex", br"\documentclass{article}\begin{document}\input{a}\end{document}")
            .unwrap();
        zw.add_deflated("a.tex", br"\input{b}").unwrap();
        zw.add_deflated("b.tex", br"\input{a}").unwrap();
        let cyc_zip = zw.finish().unwrap();
        assert!(matches!(
            OverleafProject::from_zip_bytes(&cyc_zip),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn overleaf_pdf_compile_readonly_staging_when_pdflatex_available() {
        if find_tool(&["pdflatex", "/usr/bin/pdflatex", "/usr/local/bin/pdflatex"]).is_none() {
            return;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let src_dir = std::env::temp_dir().join(format!(
            "heyho_overleaf_pdf_src_{}_{}",
            std::process::id(),
            nanos
        ));
        let out_pdf = std::env::temp_dir().join(format!(
            "heyho_overleaf_pdf_out_{}_{}.pdf",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("main.tex"),
            "\\documentclass{article}\n\\begin{document}\nHello Overleaf Read-Only Staging.\n\\end{document}\n",
        )
        .unwrap();

        let report = compile_overleaf_to_pdf(&src_dir, &out_pdf).unwrap();
        assert!(report.bytes_written > 100);
        assert!(report.passes_run >= 3);
        let pdf_bytes = fs::read(&out_pdf).unwrap();
        assert!(pdf_bytes.starts_with(b"%PDF-"));

        // Source directory MUST remain 100% untouched (no .aux/.log/.pdf written into src_dir)
        let mut entries: Vec<String> = fs::read_dir(&src_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        entries.sort();
        assert_eq!(entries, vec!["main.tex".to_string()]);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_file(&out_pdf);
    }

    #[test]
    fn optional_external_overleaf_thesis_readonly_smoke_test() {
        let Ok(dir_str) = std::env::var("HEYHO_SMOKE_THESIS_DIR") else {
            return;
        };
        let root = PathBuf::from(dir_str);
        if !root.is_dir() {
            return;
        }
        let proj = OverleafProject::from_dir(&root).unwrap();
        assert!(!proj.parts.is_empty());
        assert!(proj.parts.iter().any(|p| p.slug == "00_Front_Matter"));
        assert!(proj.parts.iter().any(|p| p.slug == "01_Chapter_1"));
        assert!(proj.parts.iter().any(|p| p.slug.ends_with("_Consolidated_References")));
        assert!(proj.parts.iter().any(|p| p.slug.ends_with("_Appendix_A")));

        let full_docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&full_docx).unwrap();
        let split = compile_overleaf_split_docx(&proj, &DocxOptions::default()).unwrap();
        assert_eq!(split.files.len(), proj.parts.len());
        for (_, bytes) in &split.files {
            crate::validate_xml_archive_bytes(bytes).unwrap();
        }
    }
}
