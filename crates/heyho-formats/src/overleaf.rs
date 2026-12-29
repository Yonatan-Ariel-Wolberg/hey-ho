//! **Typeset Studio** & **Folio Canvas** — Multi-file `.tex` / `.zip` LaTeX project dual-engine compiler.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly read-only on source projects via disposable temp staging (`-no-shell-escape`, symlink-escape filtering, wall-clock timeout); cycle-guarded `\input`/`\include` with depth/file/byte caps; anti-billion-laughs macro expansion caps (`MAX_MACRO_DEPTH = 16`, `MAX_MACRO_EXPANSIONS = 5_000`, `MAX_EXPANDED_BYTES = 8 MiB`)
//! - **Key Public APIs:** `OverleafProject`, `OverleafPart`, `OverleafPartKind`, `BibEntry`, `SplitDocxOutput`, `PdfCompileReport`, `StagedOverleafWorkspace`, `stage_overleaf_readonly_with_overlays`, `compile_overleaf_to_docx`, `write_overleaf_docx`, `compile_overleaf_split_docx`, `write_overleaf_split_docx`, `compile_overleaf_to_pdf`, `compile_overleaf_to_pdf_with_overlays`, `compile_overleaf_to_native_pdf`, `expand_macros_bounded`, `normalize_latex_symbols`, `parse_bibtex_entries`
//!
//! Loads multi-file `.tex` directories, `.zip` LaTeX project archives, OR full `.docx` thesis documents read-only, flattens includes and safe macros (or partitions `.docx` headings into Front Matter / Chapters / Consolidated References / Appendices), supports read-only isolated `--figures-dir` and `--tables-dir` staging overlays, and compiles verified full or per-chapter `.docx` outputs as well as isolated `pdflatex`/`biber` or zero-TeX pure-Rust native `.pdf` builds.

use crate::docx::{derive_short_caption, export_docx_bytes, import_docx_bytes, DocxOptions};
use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TableCellSpan, TocFieldKind, VerticalMerge,
};
use crate::latex::read_balanced_braces;
use crate::markdown::{parse_inlines, render_markdown};
use crate::pdf_native::document_to_native_pdf_bytes;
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
            2 => format!(
                "{} and {}",
                extract_surname(&authors[0]),
                extract_surname(&authors[1])
            ),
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
    pub frontmatter_parts: Vec<OverleafPart>,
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
    Zip { files: BTreeMap<String, Vec<u8>> },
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
                let text = String::from_utf8_lossy(raw)
                    .strip_prefix('\u{FEFF}')
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from_utf8_lossy(raw).into_owned());
                Ok(text)
            }
        }
    }

    fn read_bytes(&self, rel: &str) -> Result<Vec<u8>> {
        let norm = normalize_rel_path(rel)?;
        match self {
            Self::Dir(root) => {
                let path = safe_join(root, &norm)?;
                Ok(fs::read(&path)?)
            }
            Self::Zip { files } => files
                .get(&norm)
                .cloned()
                .ok_or_else(|| HeyHoError::NotFound(format!("ZIP entry '{norm}' not found"))),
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
                let mut out: Vec<String> =
                    files.keys().filter(|k| !k.contains('/')).cloned().collect();
                out.sort();
                out
            }
        }
    }
}

impl OverleafProject {
    /// Loads an Overleaf project strictly READ-ONLY from a directory.
    pub fn from_dir(root: &Path) -> Result<Self> {
        Self::from_dir_with_dpi(root, 300)
    }

    /// Loads an Overleaf project strictly READ-ONLY from a directory with a custom PDF-figure render DPI.
    pub fn from_dir_with_dpi(root: &Path, render_dpi: u32) -> Result<Self> {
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
        Self::load_from_source(&src, Some(canon.clone()), root_name, main_tex, render_dpi)
    }

    /// Loads an Overleaf project starting from a specific `.tex` file (using its parent as project root).
    pub fn from_tex_file(tex_path: &Path) -> Result<Self> {
        Self::from_tex_file_with_dpi(tex_path, 300)
    }

    /// Loads an Overleaf project starting from a `.tex` file with a custom PDF-figure render DPI.
    pub fn from_tex_file_with_dpi(tex_path: &Path, render_dpi: u32) -> Result<Self> {
        if !tex_path.is_file() {
            return Err(HeyHoError::NotFound(format!(
                "LaTeX file not found: {}",
                tex_path.display()
            )));
        }
        let canon_file = fs::canonicalize(tex_path)?;
        let parent = canon_file.parent().ok_or_else(|| {
            HeyHoError::InvalidFormat("LaTeX file has no parent directory".into())
        })?;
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
        Self::load_from_source(
            &src,
            Some(parent.to_path_buf()),
            root_name,
            file_name,
            render_dpi,
        )
    }

    /// Loads an Overleaf project strictly READ-ONLY from a `.zip` file on disk.
    pub fn from_zip_file(zip_path: &Path) -> Result<Self> {
        Self::from_zip_file_with_dpi(zip_path, 300)
    }

    /// Loads an Overleaf project strictly READ-ONLY from a `.zip` file on disk with a custom PDF-figure render DPI.
    pub fn from_zip_file_with_dpi(zip_path: &Path, render_dpi: u32) -> Result<Self> {
        let bytes = fs::read(zip_path)?;
        let mut proj = Self::from_zip_bytes_with_dpi(&bytes, render_dpi)?;
        if let Some(stem) = zip_path.file_stem().and_then(|s| s.to_str()) {
            proj.root_name = stem.to_string();
        }
        Ok(proj)
    }

    /// Loads an Overleaf project from hardened ZIP bytes (blocking Zip-Slip & Zip-Bomb).
    pub fn from_zip_bytes(zip_bytes: &[u8]) -> Result<Self> {
        Self::from_zip_bytes_with_dpi(zip_bytes, 300)
    }

    /// Loads an Overleaf project from hardened ZIP bytes with a custom PDF-figure render DPI.
    pub fn from_zip_bytes_with_dpi(zip_bytes: &[u8], render_dpi: u32) -> Result<Self> {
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
        Self::load_from_source(&src, None, "overleaf_zip".to_string(), main_tex, render_dpi)
    }

    /// Loads a full thesis/book `.docx` strictly READ-ONLY from disk and partitions it into
    /// Front Matter (`00_Front_Matter`), Chapters (`01_Chapter_1`..), Consolidated References,
    /// and Appendices (`Appendix A`..), gracefully falling back to Heading-1 partitions for any
    /// generic `.docx`.
    pub fn from_docx_file(docx_path: &Path) -> Result<Self> {
        if !docx_path.is_file() {
            return Err(HeyHoError::NotFound(format!(
                "DOCX thesis file not found: {}",
                docx_path.display()
            )));
        }
        let bytes = fs::read(docx_path)?;
        let root_name = docx_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("thesis_docx")
            .to_string();
        let mut proj = Self::from_docx_bytes(&bytes, &root_name)?;
        if let Ok(canon) = fs::canonicalize(docx_path) {
            if let Some(parent) = canon.parent() {
                proj.source_dir = Some(parent.to_path_buf());
            }
        }
        Ok(proj)
    }

    /// Loads a full thesis/book `.docx` from bytes and partitions it into logical thesis parts.
    pub fn from_docx_bytes(bytes: &[u8], root_name: &str) -> Result<Self> {
        let imported = import_docx_bytes(bytes)?;
        let title = if imported.title.trim().is_empty() || imported.title == "Imported Document" {
            root_name.to_string()
        } else {
            imported.title.clone()
        };
        let author = imported.author.clone();

        // Normalize adjacent "Table N:" captions onto Table blocks and standalone "Figure N:"
        // caption paragraphs into Block::Image markers so scoped per-chapter LOF/LOT remain intact.
        let normalized_blocks = normalize_docx_captions(imported.blocks);
        let parts = partition_docx_blocks(normalized_blocks, &title, &author);

        let mut full_doc = Document {
            title: title.clone(),
            author: author.clone(),
            date: imported.date.clone(),
            metadata: imported.metadata.clone(),
            blocks: Vec::new(),
        };
        for part in &parts {
            full_doc.blocks.extend(part.document.blocks.clone());
        }
        if full_doc.title.is_empty() {
            full_doc.title = root_name.to_string();
        }
        let source_label = format!("{root_name}.docx");
        Ok(Self {
            root_name: root_name.to_string(),
            source_dir: None,
            main_tex_path: source_label.clone(),
            title,
            author,
            macros: BTreeMap::new(),
            flattened_latex: String::new(),
            included_files: vec![source_label],
            bibliography: Vec::new(),
            parts,
            frontmatter_parts: Vec::new(),
            full_document: full_doc,
        })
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
        render_dpi: u32,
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
            sa.cmp(&sb).then_with(|| a.year.cmp(&b.year)).then_with(|| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            })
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
        let flattened_latex = format!(
            "{expanded_preamble}\n\\begin{{document}}\n{expanded_body}\n\\end{{document}}\n"
        );

        let (title, author) = extract_title_and_author(&expanded_preamble, &expanded_body);

        // Build cross-reference label map from optional `.aux` file + sequential LaTeX counter scan
        let label_map = build_latex_label_map(src, &main_tex_path, &expanded_body);

        // Extract Overleaf page geometry margins and line spacing from preamble
        let layout_meta = extract_overleaf_layout_metadata(&expanded_preamble);

        // Extract logical parts (`00_Front_Matter`, `01_Chapter_1`.., `09_Consolidated_References`, `10_Appendix_A`..)
        let mut parts = partition_overleaf_parts(
            &expanded_body,
            &title,
            &author,
            &bibliography,
            &bib_map,
            &label_map,
        );
        let mut frontmatter_parts = parts
            .iter()
            .find(|p| matches!(p.kind, OverleafPartKind::FrontMatter))
            .map(|fm| {
                partition_frontmatter_subparts(&fm.latex, &title, &author, &bib_map, &label_map)
            })
            .unwrap_or_default();
        for part in &mut parts {
            for (k, v) in &layout_meta {
                part.document.metadata.insert(k.clone(), v.clone());
            }
        }
        for fm_part in &mut frontmatter_parts {
            for (k, v) in &layout_meta {
                fm_part.document.metadata.insert(k.clone(), v.clone());
            }
        }

        // Assemble full unified Document across all parts
        let mut full_doc = Document {
            title: title.clone(),
            author: author.clone(),
            date: String::new(),
            metadata: layout_meta,
            blocks: Vec::new(),
        };
        for part in &parts {
            full_doc.blocks.extend(part.document.blocks.clone());
        }
        if full_doc.title.is_empty() {
            full_doc.title = root_name.clone();
        }

        // Hydrate every figure directly from the read-only source (ZIP or directory), rendering
        // vector PDF figures at `render_dpi` PNG (plus optional native SVG vector upgrade) with
        // multi-page (`page=N`) fidelity and zero placeholders.
        let effective_dpi = render_dpi.clamp(72, 1200);
        hydrate_project_images(
            src,
            &mut parts,
            &mut frontmatter_parts,
            &mut full_doc,
            effective_dpi,
        );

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
            frontmatter_parts,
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
///
/// Each individual split `.docx` file receives its own **scoped** Table of Contents (`TOC \o "1-3"`),
/// List of Figures (`TOC \f F`, using short figure headings), and List of Tables (`TOC \f T`, using
/// short table headings) — emitting BOTH genuine Word OOXML fields (`w:updateFields w:val="true"`)
/// AND immediately visible pre-populated right-aligned dot-leader entries (`w:tabs` with `w:leader="dot"`).
pub fn compile_overleaf_split_docx(
    project: &OverleafProject,
    opts: &DocxOptions,
) -> Result<SplitDocxOutput> {
    compile_overleaf_split_docx_with_frontmatter(project, opts, false)
}

/// Compiles every logical part of an [`OverleafProject`] into individual `.docx` buffers.
/// When `split_frontmatter` is `true`, Front Matter is additionally split into individual
/// replicated `.docx` documents (`00a_Title_Page.docx`, `00b_Declaration.docx`,
/// `00c_Publications_and_Presentations.docx`, `00d_Abstract.docx`, `00e_Acknowledgements.docx`,
/// `00f_Table_of_Contents.docx`, `00g_List_of_Figures.docx`, `00h_List_of_Tables.docx`,
/// `00i_Nomenclature.docx`, etc.) with full-thesis TOC/LOF/LOT indices and zero broken bookmarks.
pub fn compile_overleaf_split_docx_with_frontmatter(
    project: &OverleafProject,
    opts: &DocxOptions,
    split_frontmatter: bool,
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
    let full_index_overrides = crate::docx::serialize_doc_index_overrides(&project.full_document);
    let mut files = Vec::new();

    if split_frontmatter && !project.frontmatter_parts.is_empty() {
        for fm_part in &project.frontmatter_parts {
            let filename = format!("{}.docx", fm_part.slug);
            let mut fm_doc = fm_part.document.clone();
            let has_toc_block = fm_doc
                .blocks
                .iter()
                .any(|b| matches!(b, Block::TocField(_)));
            if has_toc_block {
                for (k, v) in &full_index_overrides {
                    fm_doc.metadata.insert(k.clone(), v.clone());
                }
            }
            let bytes = export_docx_bytes(&fm_doc, &effective_opts)?;
            files.push((filename, bytes));
        }
    }

    for part in &project.parts {
        if split_frontmatter
            && !project.frontmatter_parts.is_empty()
            && matches!(part.kind, OverleafPartKind::FrontMatter)
        {
            continue;
        }
        let filename = format!("{}.docx", part.slug);
        let mut scoped_doc = scope_split_part_document(part);
        if matches!(part.kind, OverleafPartKind::FrontMatter) {
            for key in ["hh_lof_override", "hh_lot_override"] {
                if let Some(v) = full_index_overrides.get(key) {
                    scoped_doc.metadata.insert(key.to_string(), v.clone());
                }
            }
        }
        let bytes = export_docx_bytes(&scoped_doc, &effective_opts)?;
        files.push((filename, bytes));
    }
    Ok(SplitDocxOutput { files })
}

/// Ensures an individual split `.docx` part carries its own scoped TOC, LOF (short figure
/// headings), and LOT (short table headings) without duplicating existing frontmatter fields.
fn scope_split_part_document(part: &OverleafPart) -> Document {
    let mut doc = part.document.clone();
    let has_toc = doc
        .blocks
        .iter()
        .any(|b| matches!(b, Block::TocField(TocFieldKind::TableOfContents)));
    let has_lof = doc
        .blocks
        .iter()
        .any(|b| matches!(b, Block::TocField(TocFieldKind::ListOfFigures)));
    let has_lot = doc
        .blocks
        .iter()
        .any(|b| matches!(b, Block::TocField(TocFieldKind::ListOfTables)));

    let mut missing = Vec::new();
    if !has_toc {
        missing.push(Block::TocField(TocFieldKind::TableOfContents));
    }
    if !has_lof {
        missing.push(Block::TocField(TocFieldKind::ListOfFigures));
    }
    if !has_lot {
        missing.push(Block::TocField(TocFieldKind::ListOfTables));
    }

    if !missing.is_empty() {
        if matches!(part.kind, OverleafPartKind::FrontMatter) {
            if let Some(last_toc_pos) = doc
                .blocks
                .iter()
                .rposition(|b| matches!(b, Block::TocField(_)))
            {
                let insert_at = last_toc_pos + 1;
                for (offset, blk) in missing.into_iter().enumerate() {
                    doc.blocks.insert(insert_at + offset, blk);
                }
            } else {
                doc.blocks.extend(missing);
            }
        } else {
            let insert_at = doc
                .blocks
                .iter()
                .position(|b| !matches!(b, Block::SectionBreak(_)))
                .unwrap_or(doc.blocks.len());
            missing.push(Block::HorizontalRule);
            for (offset, blk) in missing.into_iter().enumerate() {
                doc.blocks.insert(insert_at + offset, blk);
            }
        }
    }

    // Ensure non-frontmatter standalone split files have clean Portrait Arabic numbering at start
    if !matches!(part.kind, OverleafPartKind::FrontMatter)
        && !matches!(doc.blocks.first(), Some(Block::SectionBreak(_)))
    {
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

    doc
}

/// Writes split chapter `.docx` files into `out_dir` (verify-before-overwrite via `safe_join`).
pub fn write_overleaf_split_docx(
    project: &OverleafProject,
    out_dir: &Path,
    opts: &DocxOptions,
) -> Result<Vec<PathBuf>> {
    write_overleaf_split_docx_with_frontmatter(project, out_dir, opts, false)
}

/// Writes split `.docx` files into `out_dir`, optionally splitting Front Matter into individual
/// per-section `.docx` files (`00a_Title_Page.docx` .. `00i_Nomenclature.docx`).
pub fn write_overleaf_split_docx_with_frontmatter(
    project: &OverleafProject,
    out_dir: &Path,
    opts: &DocxOptions,
    split_frontmatter: bool,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir)?;
    let split = compile_overleaf_split_docx_with_frontmatter(project, opts, split_frontmatter)?;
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

/// RAII isolated temporary staging copy of a read-only Overleaf source tree with optional
/// reproduced figure (`--figures-dir`) and table (`--tables-dir`) overlays applied strictly
/// inside the temporary staging directory. Automatically deletes itself on drop.
pub struct StagedOverleafWorkspace {
    pub stage_dir: PathBuf,
    pub overlaid_figures: Vec<String>,
    pub overlaid_tables: Vec<String>,
    _cleanup: TempDirGuard,
}

/// Converts a filesystem-derived relative `Path` (which uses `\` separators on Windows)
/// into a strictly portable `/`-separated relative string safe for [`safe_join`], rejecting
/// `..`, root/drive prefixes, or empty paths fail-closed.
fn to_portable_rel_path(rel: &Path) -> Result<String> {
    let mut segs = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => {
                segs.push(seg.to_string_lossy().into_owned());
            }
            _ => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "non-portable relative path component rejected: '{}'",
                    rel.display()
                )));
            }
        }
    }
    if segs.is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "empty relative path rejected".into(),
        ));
    }
    Ok(segs.join("/"))
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    collect_relative_files_inner(root, dir, out, false)
}

fn collect_relative_files_strict_overlays(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    collect_relative_files_inner(root, dir, out, true)
}

fn collect_relative_files_inner(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    reject_escaping_symlinks: bool,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            let resolved = match fs::canonicalize(&path) {
                Ok(r) => r,
                Err(e) => {
                    if reject_escaping_symlinks {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "dangling or unreadable symlink rejected in overlay directory '{}': {e}",
                            path.display()
                        )));
                    }
                    continue;
                }
            };
            if !resolved.starts_with(root) {
                if reject_escaping_symlinks {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "symlink traversal escape rejected in overlay directory: '{}' -> '{}'",
                        path.display(),
                        resolved.display()
                    )));
                }
                continue;
            }
            if resolved.is_file() {
                if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_path_buf());
                }
            }
            continue;
        }
        if meta.is_dir() {
            collect_relative_files_inner(root, &path, out, reject_escaping_symlinks)?;
        } else if meta.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_path_buf());
            }
        }
    }
    Ok(())
}

fn is_figure_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "pdf" | "png" | "svg" | "jpg" | "jpeg" | "eps" | "webp" | "tif" | "tiff"
    )
}

fn is_allowlisted_zip_dot_entry(rel: &str) -> bool {
    let mut segs = rel.split('/');
    match segs.next() {
        Some(".texmf") => {
            let rest: Vec<&str> = segs.collect();
            !rest.is_empty() && rest.iter().all(|s| !s.is_empty() && !s.starts_with('.'))
        }
        _ => false,
    }
}

/// Scans staged `.tex`/`.ltx` files inside `stage_dir` and collects all safe relative
/// `images/...` paths referenced by `\includegraphics` so `--figures-dir` overlays can mirror
/// matching figures (e.g. `images/wits-logo.png`) cleanly into `stage_dir/images/`.
fn collect_referenced_image_paths(stage_dir: &Path, existing_files: &[PathBuf]) -> Vec<String> {
    let mut refs = Vec::new();
    for rel in existing_files {
        let is_tex = rel
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tex") || e.eq_ignore_ascii_case("ltx"));
        if !is_tex {
            continue;
        }
        let Ok(rel_portable) = to_portable_rel_path(rel) else {
            continue;
        };
        let Ok(path) = safe_join(stage_dir, &rel_portable) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let clean = strip_tex_comment(line);
            let mut pos = 0usize;
            while let Some(found) = clean[pos..].find("\\includegraphics") {
                let start = pos + found + "\\includegraphics".len();
                let after_opt = strip_leading_opt_bracket(&clean[start..]);
                if let Some((arg, consumed)) = read_balanced_braces(after_opt, 0) {
                    if let Ok(norm) = normalize_rel_path(arg.trim()) {
                        if norm.starts_with("images/") && !refs.contains(&norm) {
                            refs.push(norm);
                        }
                    }
                    let offset_in_clean = clean.len() - after_opt.len() + consumed;
                    pos = offset_in_clean.min(clean.len());
                } else {
                    pos = start;
                }
            }
        }
    }
    refs
}

/// Copies a read-only `.tex` directory, `.tex` file's parent project, or `.zip` bundle into
/// a disposable temporary staging directory, and optionally overlays matching reproduced
/// figures (`figures_dir`) and `.tex` tables (`tables_dir`) ONLY into the staging copy.
/// NEVER mutates `source`, `figures_dir`, or `tables_dir`.
pub fn stage_overleaf_readonly_with_overlays(
    source: &Path,
    figures_dir: Option<&Path>,
    tables_dir: Option<&Path>,
) -> Result<StagedOverleafWorkspace> {
    stage_overleaf_readonly_with_overlays_and_texmf(source, figures_dir, tables_dir, None)
}

/// Copies a read-only `.tex` directory, `.tex` file's parent project, or `.zip` bundle into
/// a disposable temporary staging directory, preserving ONLY the allowlisted `.texmf/`
/// directory (while still blocking `.git`, `.heyho-gate.json`, `.env`, `.ssh`, and all other
/// hidden dot-files/dot-dirs for R4-07 security), and optionally overlaying `--figures-dir`,
/// `--tables-dir`, and `--texmf-dir` strictly inside the staging copy.
pub fn stage_overleaf_readonly_with_overlays_and_texmf(
    source: &Path,
    figures_dir: Option<&Path>,
    tables_dir: Option<&Path>,
    texmf_dir: Option<&Path>,
) -> Result<StagedOverleafWorkspace> {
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
    let cleanup = TempDirGuard(stage_dir.clone());

    if source.is_dir() {
        let canon_src = fs::canonicalize(source)?;
        copy_project_readonly(&canon_src, &canon_src, &stage_dir)?;
    } else if source.is_file() {
        let ext = source
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("zip") => {
                let zip_bytes = fs::read(source)?;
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
                    // R4-07 security gate: block ALL hidden dot-entries (`.git`, `.heyho-gate.json`,
                    // `.env`, `.ssh`, etc.) except the explicitly allowlisted `.texmf/` package tree.
                    let has_dot = rel.split('/').any(|seg| seg.starts_with('.'));
                    if has_dot && !is_allowlisted_zip_dot_entry(&rel) {
                        continue;
                    }
                    let dst = safe_join(&stage_dir, &rel)?;
                    atomic_write_bytes(&dst, &data)?;
                }
            }
            Some("tex" | "ltx") => {
                let canon_file = fs::canonicalize(source)?;
                let parent = canon_file.parent().ok_or_else(|| {
                    HeyHoError::InvalidFormat("LaTeX file has no parent directory".into())
                })?;
                copy_project_readonly(parent, parent, &stage_dir)?;
            }
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "Overleaf staging requires a directory, .zip, or .tex file: {}",
                    source.display()
                )));
            }
        }
    } else {
        return Err(HeyHoError::NotFound(format!(
            "Overleaf project root not found: {}",
            source.display()
        )));
    }

    // Optional read-only `--texmf-dir` overlay -> `stage_dir/.texmf/` (strictly blocking symlinks/dotfiles).
    if let Some(txdir) = texmf_dir {
        if !txdir.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "--texmf-dir does not exist or is not a directory: {}",
                txdir.display()
            )));
        }
        let canon_txdir = fs::canonicalize(txdir)?;
        let mut tx_rels = Vec::new();
        collect_relative_files_strict_overlays(&canon_txdir, &canon_txdir, &mut tx_rels)?;
        let tx_stage_dir = stage_dir.join(".texmf");
        fs::create_dir_all(&tx_stage_dir)?;
        for rel in tx_rels {
            let rel_portable = to_portable_rel_path(&rel)?;
            let src_file = safe_join(&canon_txdir, &rel_portable)?;
            let data = fs::read(&src_file)?;
            let dst = safe_join(&tx_stage_dir, &rel_portable)?;
            atomic_write_bytes(&dst, &data)?;
        }
        // Also support passing a parent directory containing a regular `.texmf/` child directory.
        let nested_texmf = canon_txdir.join(".texmf");
        if let Ok(meta) = fs::symlink_metadata(&nested_texmf) {
            if !meta.file_type().is_symlink() && meta.is_dir() {
                let mut nested_rels = Vec::new();
                collect_relative_files_strict_overlays(
                    &nested_texmf,
                    &nested_texmf,
                    &mut nested_rels,
                )?;
                for rel in nested_rels {
                    let rel_portable = to_portable_rel_path(&rel)?;
                    let src_file = safe_join(&nested_texmf, &rel_portable)?;
                    let data = fs::read(&src_file)?;
                    let dst = safe_join(&tx_stage_dir, &rel_portable)?;
                    atomic_write_bytes(&dst, &data)?;
                }
            }
        }
    }

    let canon_stage = fs::canonicalize(&stage_dir).unwrap_or_else(|_| stage_dir.clone());
    let mut existing_files = Vec::new();
    collect_relative_files(&canon_stage, &canon_stage, &mut existing_files)?;
    existing_files.sort();
    let referenced_image_paths = collect_referenced_image_paths(&canon_stage, &existing_files);

    let mut overlaid_figures = Vec::new();
    let mut overlaid_tables = Vec::new();

    // 1. Read-only figures overlay -> stage_dir/figures/ (+ matching stem/filename paths & referenced `images/<fname>` in stage_dir)
    if let Some(fdir) = figures_dir {
        if !fdir.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "--figures-dir does not exist or is not a directory: {}",
                fdir.display()
            )));
        }
        let canon_fdir = fs::canonicalize(fdir)?;
        let mut fig_rels = Vec::new();
        collect_relative_files_strict_overlays(&canon_fdir, &canon_fdir, &mut fig_rels)?;
        fig_rels.sort();
        let fig_stage_dir = stage_dir.join("figures");
        fs::create_dir_all(&fig_stage_dir)?;

        for rel in fig_rels {
            let ext = rel.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !is_figure_extension(ext) {
                continue;
            }
            let Some(fname) = rel.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let fstem = rel.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let rel_portable = to_portable_rel_path(&rel)?;
            let src_file = safe_join(&canon_fdir, &rel_portable)?;
            let data = fs::read(&src_file)?;

            // Always stage into `figures/<filename>`
            let dst_default = safe_join(&fig_stage_dir, fname)?;
            atomic_write_bytes(&dst_default, &data)?;

            // Also update any matching filename OR sibling-stem figure anywhere inside `stage_dir`
            // (e.g. staging `figures/ch4/fig_x.svg` + `fig_x.png` next to `figures/ch4/fig_x.pdf`
            // so DOCX vector/raster embedding resolves sibling formats inside Overleaf ZIPs too).
            let mut matched_paths = Vec::new();
            for existing in &existing_files {
                let ex_fname = existing.file_name().and_then(|n| n.to_str());
                let ex_stem = existing.file_stem().and_then(|s| s.to_str());
                let ex_ext = existing.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ex_fname == Some(fname) {
                    let existing_portable = to_portable_rel_path(existing)?;
                    let dst = safe_join(&stage_dir, &existing_portable)?;
                    if dst != dst_default {
                        atomic_write_bytes(&dst, &data)?;
                    }
                    matched_paths.push(existing_portable);
                } else if !fstem.is_empty() && ex_stem == Some(fstem) && is_figure_extension(ex_ext)
                {
                    let sib_rel = match existing.parent().filter(|p| !p.as_os_str().is_empty()) {
                        Some(parent) => parent.join(fname),
                        None => PathBuf::from(fname),
                    };
                    let sib_portable = to_portable_rel_path(&sib_rel)?;
                    let dst = safe_join(&stage_dir, &sib_portable)?;
                    if dst != dst_default {
                        atomic_write_bytes(&dst, &data)?;
                    }
                    if !matched_paths.contains(&sib_portable) {
                        matched_paths.push(sib_portable);
                    }
                }
            }
            // Mirror any matching figure referenced via `images/<fname>` in staged `.tex` files
            // (e.g. `frontmatter/titlepage.tex` referencing `images/wits-logo.png`), or located
            // under `images/` inside `--figures-dir`, while strictly enforcing `safe_join`.
            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            if rel_norm.starts_with("images/") {
                let img_dst = safe_join(&stage_dir, format!("images/{fname}"))?;
                atomic_write_bytes(&img_dst, &data)?;
                let lbl = format!("images/{fname}");
                if !matched_paths.contains(&lbl) {
                    matched_paths.push(lbl);
                }
            }
            for ref_img in &referenced_image_paths {
                let ref_p = Path::new(ref_img);
                let ref_fname = ref_p.file_name().and_then(|n| n.to_str());
                let ref_stem = ref_p.file_stem().and_then(|s| s.to_str());
                let target_rel = if ref_fname == Some(fname) {
                    Some(ref_img.clone())
                } else if ref_p.extension().is_none() && ref_stem == Some(fstem) && !ext.is_empty()
                {
                    Some(format!("{ref_img}.{ext}"))
                } else {
                    None
                };
                if let Some(trel) = target_rel {
                    let img_dst = safe_join(&stage_dir, &trel)?;
                    atomic_write_bytes(&img_dst, &data)?;
                    if !matched_paths.contains(&trel) {
                        matched_paths.push(trel);
                    }
                }
            }
            if matched_paths.is_empty() {
                overlaid_figures.push(format!("figures/{fname}"));
            } else {
                for m in matched_paths {
                    if !overlaid_figures.contains(&m) {
                        overlaid_figures.push(m);
                    }
                }
            }
        }
    }

    // 2. Read-only tables overlay -> stage_dir/tables/ (+ matching `.tex` filename paths in stage_dir)
    if let Some(tdir) = tables_dir {
        if !tdir.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "--tables-dir does not exist or is not a directory: {}",
                tdir.display()
            )));
        }
        let canon_tdir = fs::canonicalize(tdir)?;
        let mut tbl_rels = Vec::new();
        collect_relative_files_strict_overlays(&canon_tdir, &canon_tdir, &mut tbl_rels)?;
        tbl_rels.sort();
        let tbl_stage_dir = stage_dir.join("tables");
        fs::create_dir_all(&tbl_stage_dir)?;

        for rel in tbl_rels {
            let is_tex = rel
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("tex") || e.eq_ignore_ascii_case("ltx"));
            if !is_tex {
                continue;
            }
            let Some(fname) = rel.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let rel_portable = to_portable_rel_path(&rel)?;
            let src_file = safe_join(&canon_tdir, &rel_portable)?;
            let data = fs::read(&src_file)?;

            let dst_default = safe_join(&tbl_stage_dir, fname)?;
            atomic_write_bytes(&dst_default, &data)?;

            let mut matched_paths = Vec::new();
            for existing in &existing_files {
                if existing
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == fname)
                {
                    let existing_portable = to_portable_rel_path(existing)?;
                    let dst = safe_join(&stage_dir, &existing_portable)?;
                    if dst != dst_default {
                        atomic_write_bytes(&dst, &data)?;
                    }
                    matched_paths.push(existing_portable);
                }
            }
            if matched_paths.is_empty() {
                overlaid_tables.push(format!("tables/{fname}"));
            } else {
                for m in matched_paths {
                    if !overlaid_tables.contains(&m) {
                        overlaid_tables.push(m);
                    }
                }
            }
        }
    }

    Ok(StagedOverleafWorkspace {
        stage_dir,
        overlaid_figures,
        overlaid_tables,
        _cleanup: cleanup,
    })
}

/// Compiles any [`OverleafProject`] (`.tex`, `.zip`, OR `.docx` input) directly to a
/// standards-compliant pure-Rust `%PDF-1.4` file via [`document_to_native_pdf_bytes`]
/// with **0 Type-3 bitmap fonts** and zero TeX binary requirement.
pub fn compile_overleaf_to_native_pdf(
    project: &OverleafProject,
    out_pdf: &Path,
) -> Result<PdfCompileReport> {
    let pdf_bytes = document_to_native_pdf_bytes(&project.full_document)?;
    let report = inspect_pdf_bytes(&pdf_bytes);
    if !report.valid_pdf_header {
        return Err(HeyHoError::IntegrityError(
            "native PDF failed %PDF- signature verification".into(),
        ));
    }
    if report.type3_bitmap_fonts > 0 {
        return Err(HeyHoError::IntegrityError(format!(
            "native PDF unexpectedly emitted {} Type-3 bitmap font(s)",
            report.type3_bitmap_fonts
        )));
    }
    atomic_write_bytes(out_pdf, &pdf_bytes)?;
    Ok(PdfCompileReport {
        pdf_path: out_pdf.to_path_buf(),
        bytes_written: pdf_bytes.len(),
        page_count_estimate: report.page_count_estimate,
        used_biber: false,
        passes_run: 1,
        warnings: Vec::new(),
    })
}

/// Compiles an Overleaf project directory (or `.zip`) to PDF strictly READ-ONLY on `project_root`:
/// 1. Copies `project_root` into a disposable temp staging directory (skipping `.git` and unsafe symlinks).
/// 2. Runs `pdflatex -interaction=nonstopmode -no-shell-escape <main.tex>`.
/// 3. Runs `biber <stem>` if `<stem>.bcf` is emitted and `biber` is locally installed.
/// 4. Runs 2 additional `pdflatex -interaction=nonstopmode -no-shell-escape` passes.
/// 5. Verifies `%PDF-` header validity, atomically writes `out_pdf`, and deletes the staging dir.
pub fn compile_overleaf_to_pdf(project_root: &Path, out_pdf: &Path) -> Result<PdfCompileReport> {
    compile_overleaf_to_pdf_with_overlays(project_root, out_pdf, None, None)
}

/// Builds a kpathsea-compatible `TEXINPUTS`/`INDEXSTYLE` value prepending `.:./.texmf//:`
/// while preserving any existing search path and a trailing path separator for system defaults.
fn build_texmf_search_path(existing: Option<&str>) -> String {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let prefix = format!(".{sep}./.texmf//{sep}");
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(prev) => {
            if prev.ends_with(sep) {
                format!("{prefix}{prev}")
            } else {
                format!("{prefix}{prev}{sep}")
            }
        }
        None => prefix,
    }
}

/// Compiles an Overleaf project directory, `.tex` file, or `.zip` to PDF strictly READ-ONLY,
/// optionally overlaying reproduced figures (`figures_dir`) and `.tex` tables (`tables_dir`)
/// inside the disposable temporary staging directory before running `pdflatex`/`biber`/`makeindex`.
pub fn compile_overleaf_to_pdf_with_overlays(
    project_root: &Path,
    out_pdf: &Path,
    figures_dir: Option<&Path>,
    tables_dir: Option<&Path>,
) -> Result<PdfCompileReport> {
    compile_overleaf_to_pdf_with_overlays_and_texmf(
        project_root,
        out_pdf,
        figures_dir,
        tables_dir,
        None,
    )
}

/// Compiles an Overleaf project directory, `.tex` file, or `.zip` to PDF strictly READ-ONLY,
/// optionally overlaying `figures_dir`, `tables_dir`, and `texmf_dir`, setting `TEXINPUTS`
/// and `INDEXSTYLE` whenever `stage_dir/.texmf` is present, and invoking `biber` and
/// `makeindex` (when `<stem>.nlo` exists) between `pdflatex` passes.
pub fn compile_overleaf_to_pdf_with_overlays_and_texmf(
    project_root: &Path,
    out_pdf: &Path,
    figures_dir: Option<&Path>,
    tables_dir: Option<&Path>,
    texmf_dir: Option<&Path>,
) -> Result<PdfCompileReport> {
    let pdflatex = find_tool(&["pdflatex", "/usr/bin/pdflatex", "/usr/local/bin/pdflatex"])
        .ok_or_else(|| {
            HeyHoError::Other(
                "local `pdflatex` binary not found in PATH for Overleaf PDF compilation".into(),
            )
        })?;

    let staged = stage_overleaf_readonly_with_overlays_and_texmf(
        project_root,
        figures_dir,
        tables_dir,
        texmf_dir,
    )?;
    let stage_dir = &staged.stage_dir;

    let has_texmf = stage_dir.join(".texmf").is_dir();
    let texinputs_val = if has_texmf {
        Some(build_texmf_search_path(
            std::env::var("TEXINPUTS").ok().as_deref(),
        ))
    } else {
        None
    };
    let indexstyle_val = if has_texmf {
        Some(build_texmf_search_path(
            std::env::var("INDEXSTYLE").ok().as_deref(),
        ))
    } else {
        None
    };

    let apply_texmf_env = |cmd: &mut Command| {
        if let Some(ref ti) = texinputs_val {
            cmd.env("TEXINPUTS", ti);
        }
        if let Some(ref is) = indexstyle_val {
            cmd.env("INDEXSTYLE", is);
        }
    };

    let stage_src = ProjectSource::Dir(stage_dir);
    let main_tex = if project_root.is_file()
        && project_root
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tex") || e.eq_ignore_ascii_case("ltx"))
    {
        project_root
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .filter(|n| stage_src.exists(n))
            .unwrap_or(detect_main_tex(&stage_src)?)
    } else {
        detect_main_tex(&stage_src)?
    };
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
        // Always enforce `-no-shell-escape` and wall-clock timeout inside the isolated staging directory.
        cmd.current_dir(stage_dir).args([
            "-interaction=nonstopmode",
            "-no-shell-escape",
            &main_tex,
        ]);
        apply_texmf_env(&mut cmd);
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
            cmd.current_dir(stage_dir).arg(&stem);
            apply_texmf_env(&mut cmd);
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

    // Optional makeindex nomenclature pass when `<stem>.nlo` exists
    let nlo_path = stage_dir.join(format!("{stem}.nlo"));
    if nlo_path.is_file() {
        if let Some(makeindex) = find_tool(&[
            "makeindex",
            "/usr/bin/makeindex",
            "/usr/local/bin/makeindex",
        ]) {
            let ist_style = if stage_dir.join("nomencl.ist").is_file() {
                "nomencl.ist"
            } else if stage_dir.join(".texmf/nomencl.ist").is_file() {
                "./.texmf/nomencl.ist"
            } else {
                "nomencl.ist"
            };
            let mut cmd = Command::new(makeindex);
            cmd.current_dir(stage_dir)
                .arg(format!("{stem}.nlo"))
                .args(["-s", ist_style, "-o"])
                .arg(format!("{stem}.nls"));
            apply_texmf_env(&mut cmd);
            match run_command_with_timeout(&mut cmd, Duration::from_secs(PDF_PASS_TIMEOUT_SECS)) {
                Ok(out) => {
                    if !out.status.success() {
                        warnings.push(format!(
                            "makeindex exited with non-zero status: {}",
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                }
                Err(e) => warnings.push(format!("makeindex execution error: {e}")),
            }
        } else {
            warnings.push("`.nlo` present but local `makeindex` binary not found".into());
        }
    }

    // Pass 2 & Pass 3 (cross-references, TOC/LOF/LOT, nomenclature, bibliography convergence)
    run_pdflatex(2, &mut warnings)?;
    passes_run += 1;
    run_pdflatex(3, &mut warnings)?;
    passes_run += 1;

    // Optional Pass 4 if pdflatex log explicitly requests one more convergence pass
    let log_path = stage_dir.join(format!("{stem}.log"));
    if let Ok(log_txt) = fs::read_to_string(&log_path) {
        if log_txt.contains("Rerun to get ") || log_txt.contains("Please rerun LaTeX") {
            run_pdflatex(4, &mut warnings)?;
            passes_run += 1;
        }
    }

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
        // R4-07 security invariant: skip ALL hidden dot-entries (`.git`, `.heyho-gate.json`,
        // `.heyho.lock`, `.heyho-wal`, `.env`, `.ssh`) and nested `.zip` archives, EXCEPT the
        // explicitly allowlisted root `.texmf/` TeX package directory (never symlinked).
        let is_allowlisted_texmf = dir == root && name == ".texmf";
        if (name.starts_with('.') && !is_allowlisted_texmf) || name.ends_with(".zip") {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            // Never follow symlinked `.texmf` or symlinks escaping source root.
            if is_allowlisted_texmf {
                continue;
            }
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
                let rel_portable = to_portable_rel_path(rel)?;
                let dst = safe_join(stage_root, &rel_portable)?;
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&resolved, &dst)?;
            }
            continue;
        }
        if is_allowlisted_texmf && !meta.is_dir() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| HeyHoError::Other("strip_prefix failed".into()))?;
        let rel_portable = to_portable_rel_path(rel)?;
        let dst = safe_join(stage_root, &rel_portable)?;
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
    let clean = validate_zip_entry_name(trimmed)?;
    // Block hidden dot-segments (`.git`, `.heyho-gate.json`, `.heyho.lock`, `.env`) from LaTeX `\input`/`\include`
    if clean.split('/').any(|seg| seg.starts_with('.')) {
        return Err(HeyHoError::SecurityViolation(format!(
            "hidden or protected dot-path rejected in Overleaf project: '{raw}'"
        )));
    }
    Ok(clean)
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
        if files
            .keys()
            .all(|k| k.starts_with(&prefix) && k.len() > prefix.len())
        {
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
                    let candidate =
                        if target_clean.ends_with(".tex") || target_clean.ends_with(".ltx") {
                            target_clean.to_string()
                        } else {
                            format!("{target_clean}.tex")
                        };
                    let norm = normalize_rel_path(&candidate)?;
                    // Cycle guard: reject any `\input`/`\include` pointing back to an active ancestor file.
                    if active_stack.contains(&norm) {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "cyclic LaTeX \\input/\\include detected: {norm}"
                        )));
                    }
                    // Cumulative file-count and expanded-byte ceilings block recursive include-bomb DoS.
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
    // Triple anti-billion-laughs ceiling: bound nesting passes (`MAX_MACRO_DEPTH`), total macro
    // rewrites (`MAX_MACRO_EXPANSIONS`), and output buffer growth (`MAX_EXPANDED_BYTES`) simultaneously.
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
        if !changed
            || total_expansions >= MAX_MACRO_EXPANSIONS
            || current.len() >= MAX_EXPANDED_BYTES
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

/// Strips a leading `Figure N:` / `Table N.M:` label prefix, returning the caption text
/// only when it matches an explicit caption header (with `:` or `.` after the identifier).
fn parse_caption_paragraph<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let t = text.trim();
    let rest = t.strip_prefix(prefix)?;
    let after_ws = rest.strip_prefix(' ')?;
    let bytes = after_ws.as_bytes();
    let mut i = 0usize;
    let mut has_id_char = false;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'-')) {
        if bytes[i].is_ascii_digit() {
            has_id_char = true;
        }
        i += 1;
    }
    if !has_id_char || i == 0 {
        return None;
    }
    let tail = after_ws[i..].trim_start();
    if let Some(body) = tail.strip_prefix(':') {
        let b = body.trim();
        if !b.is_empty() {
            return Some(b);
        }
    } else if after_ws[..i].ends_with('.') {
        let b = tail.trim();
        if !b.is_empty() && b.len() <= 320 {
            return Some(b);
        }
    }
    None
}

fn normalize_docx_captions(blocks: Vec<Block>) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::with_capacity(blocks.len());
    let mut i = 0usize;
    while i < blocks.len() {
        if let Block::Paragraph(ref inls) = blocks[i] {
            let plain: String = inls.iter().map(Inline::plain_text).collect();
            let trimmed = plain.trim();
            // Attach preceding "Table N: ..." caption directly to the following Table block
            if let Some(cap_body) = parse_caption_paragraph(trimmed, "Table") {
                if let Some(Block::Table(tbl)) = blocks.get(i + 1) {
                    let mut tbl_cloned = tbl.clone();
                    if tbl_cloned.caption.is_none() {
                        tbl_cloned.caption = Some(cap_body.to_string());
                    }
                    if tbl_cloned.short_caption.is_none() {
                        tbl_cloned.short_caption = Some(derive_short_caption(
                            None,
                            tbl_cloned.caption.as_deref(),
                            "Table",
                        ));
                    }
                    out.push(Block::Table(tbl_cloned));
                    i += 2;
                    continue;
                }
            }
            // Attach "Figure N: ..." caption paragraphs ONLY to an immediately preceding imported
            // `Block::Image` — NEVER fabricate empty placeholder `Block::Image` boxes from
            // standalone text lines (e.g. Front Matter List of Figures entries!).
            if let Some(cap_body) = parse_caption_paragraph(trimmed, "Figure") {
                if let Some(Block::Image {
                    alt, short_caption, ..
                }) = out.last_mut()
                {
                    *alt = cap_body.to_string();
                    *short_caption = Some(derive_short_caption(None, Some(cap_body), "Figure"));
                    i += 1;
                    continue;
                }
            }
        }
        let mut blk = blocks[i].clone();
        if let Block::Table(ref mut tbl) = blk {
            if tbl.short_caption.is_none() && tbl.caption.is_some() {
                tbl.short_caption =
                    Some(derive_short_caption(None, tbl.caption.as_deref(), "Table"));
            }
        }
        out.push(blk);
        i += 1;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DocxHeadingClass {
    FrontMatter,
    Chapter(Option<usize>),
    References,
    AppendicesWrapper,
    Appendix(Option<char>),
    Generic,
}

/// Recognizes case-insensitive `^Appendix\s+([A-Z])\b` headings (e.g. `Appendix A: Governance`).
fn parse_appendix_letter_heading(title: &str) -> Option<char> {
    let t = title.trim();
    let lower = t.to_ascii_lowercase();
    let rest = lower.strip_prefix("appendix")?;
    // Require at least one ASCII whitespace after "appendix" (rejecting "appendices").
    let first_ch = rest.chars().next()?;
    if !first_ch.is_whitespace() {
        return None;
    }
    let after_ws = rest.trim_start();
    let mut chars = after_ws.chars();
    let letter = chars.next()?;
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    // Enforce word boundary `\b`: next char (if any) must not be ASCII alphanumeric.
    if chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(letter.to_ascii_uppercase())
}

/// Recognizes top-level wrapper headings such as `Technical Appendices` or `Appendices`.
fn is_appendices_wrapper_heading(title: &str) -> bool {
    let lower = title.trim().to_ascii_lowercase();
    if parse_appendix_letter_heading(title).is_some() {
        return false;
    }
    matches!(
        lower.as_str(),
        "appendices"
            | "technical appendices"
            | "supplementary appendices"
            | "supporting appendices"
    ) || lower.ends_with(" appendices")
}

fn classify_docx_h1(title: &str) -> DocxHeadingClass {
    let t = title.trim();
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "references"
            | "consolidated references"
            | "bibliography"
            | "works cited"
            | "reference list"
    ) || lower.starts_with("consolidated references")
        || lower.starts_with("references")
        || lower.starts_with("bibliography")
    {
        return DocxHeadingClass::References;
    }
    if is_appendices_wrapper_heading(t) {
        return DocxHeadingClass::AppendicesWrapper;
    }
    if let Some(letter) = parse_appendix_letter_heading(t) {
        return DocxHeadingClass::Appendix(Some(letter));
    }
    if lower == "appendix" || lower.starts_with("appendix:") {
        let rest_t = lower
            .strip_prefix("appendix")
            .unwrap_or("")
            .trim()
            .trim_start_matches(':')
            .trim();
        let letter = rest_t
            .chars()
            .next()
            .filter(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_uppercase());
        return DocxHeadingClass::Appendix(letter);
    }
    if let Some(rest) = lower.strip_prefix("chapter") {
        let num_str: String = rest
            .trim()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let num = num_str.parse::<usize>().ok();
        return DocxHeadingClass::Chapter(num);
    }
    if matches!(
        lower.as_str(),
        "abstract"
            | "declaration"
            | "declarations"
            | "dedication"
            | "acknowledgements"
            | "acknowledgments"
            | "table of contents"
            | "contents"
            | "list of figures"
            | "list of tables"
            | "list of abbreviations"
            | "abbreviations"
            | "nomenclature"
            | "nomenclature and abbreviations"
            | "preface"
            | "plagiarism declaration"
            | "publications and presentations"
    ) || lower.starts_with("nomenclature")
    {
        return DocxHeadingClass::FrontMatter;
    }
    // Check numbered heading like "1. Introduction" or "1 Introduction"
    let first_tok = lower.split_whitespace().next().unwrap_or("");
    let digits = first_tok.trim_end_matches(['.', ':']);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = digits.parse::<usize>() {
            if (1..=30).contains(&n) {
                return DocxHeadingClass::Chapter(Some(n));
            }
        }
    }
    DocxHeadingClass::Generic
}

/// Partitions imported `.docx` blocks into Front Matter (`00_Front_Matter`),
/// Chapters (`01_Chapter_1`..), Consolidated References, and Appendices (`Appendix A`..),
/// recognizing both H1 `Appendix A` and H2 `Appendix A/B/C` nested under an H1 `# Technical
/// Appendices` wrapper while retaining clean H1 fallback for arbitrary generic `.docx` files.
fn partition_docx_blocks(
    blocks: Vec<Block>,
    proj_title: &str,
    proj_author: &str,
) -> Vec<OverleafPart> {
    let has_explicit_chapters = blocks.iter().any(|b| match b {
        Block::Heading { level: 1, inlines } => {
            let t: String = inlines.iter().map(Inline::plain_text).collect();
            matches!(classify_docx_h1(&t), DocxHeadingClass::Chapter(_))
        }
        _ => false,
    });
    let has_h2_appendices = blocks.iter().any(|b| match b {
        Block::Heading { level: 2, inlines } => {
            let t: String = inlines.iter().map(Inline::plain_text).collect();
            parse_appendix_letter_heading(&t).is_some()
        }
        _ => false,
    });

    let mut front_blocks: Vec<Block> = Vec::new();
    let mut chapter_groups: Vec<(String, Vec<Block>)> = Vec::new();
    let mut ref_blocks: Option<(String, Vec<Block>)> = None;
    let mut appendix_groups: Vec<(Option<char>, String, Vec<Block>)> = Vec::new();
    let mut wrapper_intro_blocks: Vec<Block> = Vec::new();

    enum CurTarget {
        Front,
        Chapter(usize),
        References,
        AppendixWrapper,
        Appendix(usize),
    }
    let mut cur = CurTarget::Front;
    let mut saw_main = false;
    let mut in_appendix_zone = false;

    for blk in blocks {
        if let Block::Heading {
            level: 1,
            ref inlines,
        } = blk
        {
            let h_text: String = inlines.iter().map(Inline::plain_text).collect();
            let h_clean = h_text.trim().to_string();
            let cls = classify_docx_h1(&h_clean);
            match cls {
                DocxHeadingClass::FrontMatter if !saw_main => {
                    front_blocks.push(blk);
                    cur = CurTarget::Front;
                    continue;
                }
                DocxHeadingClass::References => {
                    saw_main = true;
                    if let Some((_, ref mut rbs)) = ref_blocks {
                        rbs.push(blk);
                    } else {
                        ref_blocks = Some((
                            if h_clean.is_empty() {
                                "Consolidated References".to_string()
                            } else {
                                h_clean
                            },
                            vec![blk],
                        ));
                    }
                    cur = CurTarget::References;
                    continue;
                }
                DocxHeadingClass::AppendicesWrapper => {
                    saw_main = true;
                    in_appendix_zone = true;
                    if has_h2_appendices {
                        wrapper_intro_blocks.clear();
                        cur = CurTarget::AppendixWrapper;
                    } else {
                        appendix_groups.push((None, h_clean, vec![blk]));
                        cur = CurTarget::Appendix(appendix_groups.len() - 1);
                    }
                    continue;
                }
                DocxHeadingClass::Appendix(letter_opt) => {
                    saw_main = true;
                    in_appendix_zone = true;
                    appendix_groups.push((letter_opt, h_clean, vec![blk]));
                    cur = CurTarget::Appendix(appendix_groups.len() - 1);
                    continue;
                }
                DocxHeadingClass::Chapter(_) => {
                    saw_main = true;
                    chapter_groups.push((h_clean, vec![blk]));
                    cur = CurTarget::Chapter(chapter_groups.len() - 1);
                    continue;
                }
                DocxHeadingClass::Generic | DocxHeadingClass::FrontMatter => {
                    if in_appendix_zone {
                        appendix_groups.push((None, h_clean, vec![blk]));
                        cur = CurTarget::Appendix(appendix_groups.len() - 1);
                        continue;
                    } else if !has_explicit_chapters || saw_main {
                        saw_main = true;
                        chapter_groups.push((h_clean, vec![blk]));
                        cur = CurTarget::Chapter(chapter_groups.len() - 1);
                        continue;
                    } else {
                        front_blocks.push(blk);
                        cur = CurTarget::Front;
                        continue;
                    }
                }
            }
        }

        // Recognize H2 `^Appendix\s+[A-Z]\b` (e.g. `## Appendix A: ...` under `# Technical Appendices`).
        if let Block::Heading {
            level: 2,
            ref inlines,
        } = blk
        {
            let h_text: String = inlines.iter().map(Inline::plain_text).collect();
            let h_clean = h_text.trim().to_string();
            if let Some(letter) = parse_appendix_letter_heading(&h_clean) {
                saw_main = true;
                in_appendix_zone = true;
                let mut ablocks = vec![Block::Heading {
                    level: 1,
                    inlines: inlines.clone(),
                }];
                if !wrapper_intro_blocks.is_empty() && appendix_groups.is_empty() {
                    ablocks.extend(std::mem::take(&mut wrapper_intro_blocks));
                }
                appendix_groups.push((Some(letter), h_clean, ablocks));
                cur = CurTarget::Appendix(appendix_groups.len() - 1);
                continue;
            }
        }

        match cur {
            CurTarget::Front => front_blocks.push(blk),
            CurTarget::Chapter(idx) => chapter_groups[idx].1.push(blk),
            CurTarget::References => {
                if let Some((_, ref mut rbs)) = ref_blocks {
                    rbs.push(blk);
                }
            }
            CurTarget::AppendixWrapper => wrapper_intro_blocks.push(blk),
            CurTarget::Appendix(idx) => appendix_groups[idx].2.push(blk),
        }
    }

    if appendix_groups.is_empty() && !wrapper_intro_blocks.is_empty() {
        appendix_groups.push((
            None,
            "Technical Appendices".to_string(),
            wrapper_intro_blocks,
        ));
    }

    let mut parts = Vec::new();

    if !front_blocks.is_empty() {
        let has_break = matches!(front_blocks.first(), Some(Block::SectionBreak(_)));
        if !has_break {
            front_blocks.insert(
                0,
                Block::SectionBreak(SectionDirective {
                    orientation: Some(SectionOrientation::Portrait),
                    page_number: Some(PageNumberFormat::LowerRoman),
                    page_start: Some(1),
                    different_first_page: true,
                }),
            );
        }
        parts.push(OverleafPart {
            slug: "00_Front_Matter".to_string(),
            title: "Front Matter".to_string(),
            kind: OverleafPartKind::FrontMatter,
            source_files: Vec::new(),
            latex: String::new(),
            document: Document {
                title: proj_title.to_string(),
                author: proj_author.to_string(),
                date: String::new(),
                metadata: BTreeMap::new(),
                blocks: front_blocks,
            },
        });
    }

    let mut ch_num = 0usize;
    for (raw_title, mut cblocks) in chapter_groups {
        ch_num += 1;
        if ch_num == 1 && !matches!(cblocks.first(), Some(Block::SectionBreak(_))) {
            cblocks.insert(
                0,
                Block::SectionBreak(SectionDirective {
                    orientation: Some(SectionOrientation::Portrait),
                    page_number: Some(PageNumberFormat::Decimal),
                    page_start: Some(1),
                    different_first_page: false,
                }),
            );
        }
        let title = if raw_title.is_empty() {
            format!("Chapter {ch_num}")
        } else {
            raw_title
        };
        parts.push(OverleafPart {
            slug: format!("{ch_num:02}_Chapter_{ch_num}"),
            title: title.clone(),
            kind: OverleafPartKind::Chapter(ch_num),
            source_files: Vec::new(),
            latex: String::new(),
            document: Document {
                title,
                author: proj_author.to_string(),
                date: String::new(),
                metadata: BTreeMap::new(),
                blocks: cblocks,
            },
        });
    }

    let mut next_idx = ch_num + 1;
    if let Some((ref_title, rblocks)) = ref_blocks {
        parts.push(OverleafPart {
            slug: format!("{next_idx:02}_Consolidated_References"),
            title: ref_title.clone(),
            kind: OverleafPartKind::References,
            source_files: Vec::new(),
            latex: String::new(),
            document: Document {
                title: ref_title,
                author: proj_author.to_string(),
                date: String::new(),
                metadata: BTreeMap::new(),
                blocks: rblocks,
            },
        });
        next_idx += 1;
    }

    for (idx, (letter_opt, raw_title, ablocks)) in appendix_groups.into_iter().enumerate() {
        let letter = letter_opt.unwrap_or_else(|| (b'A' + (idx as u8 % 26)) as char);
        let title = if raw_title.is_empty() {
            format!("Appendix {letter}")
        } else {
            raw_title
        };
        parts.push(OverleafPart {
            slug: format!("{next_idx:02}_Appendix_{letter}"),
            title: title.clone(),
            kind: OverleafPartKind::Appendix(letter),
            source_files: Vec::new(),
            latex: String::new(),
            document: Document {
                title,
                author: proj_author.to_string(),
                date: String::new(),
                metadata: BTreeMap::new(),
                blocks: ablocks,
            },
        });
        next_idx += 1;
    }

    if parts.is_empty() {
        parts.push(OverleafPart {
            slug: "01_Chapter_1".to_string(),
            title: if proj_title.is_empty() {
                "Document".to_string()
            } else {
                proj_title.to_string()
            },
            kind: OverleafPartKind::Chapter(1),
            source_files: Vec::new(),
            latex: String::new(),
            document: Document {
                title: proj_title.to_string(),
                author: proj_author.to_string(),
                date: String::new(),
                metadata: BTreeMap::new(),
                blocks: Vec::new(),
            },
        });
    }

    parts
}

fn is_latex_chapter_line(trimmed: &str, allow_starred: bool) -> bool {
    trimmed.starts_with("\\chapter{")
        || trimmed.starts_with("\\chapter[")
        || (allow_starred && trimmed.starts_with("\\chapter*{"))
}

/// Checks whether the included file starting at `lines[begin_idx]` contains a genuine
/// `\chapter{` / `\chapter[` / `\chapter*{` heading at its own level (so nested table files
/// like `appendices/table_b5_12_suites_comparison.tex` NEVER open spurious appendix parts).
fn included_chunk_contains_chapter(lines: &[&str], begin_idx: usize, allow_starred: bool) -> bool {
    let mut depth = 1usize;
    for raw in &lines[begin_idx + 1..] {
        let t = raw.trim();
        if t.starts_with("%%HEYHO_INCLUDE_BEGIN:") || t.starts_with("%%HEYHO_INPUT_BEGIN:") {
            depth += 1;
            continue;
        }
        if t.starts_with("%%HEYHO_FILE_END:") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
            continue;
        }
        if depth == 1 && is_latex_chapter_line(t, allow_starred) {
            return true;
        }
    }
    false
}

/// Builds a thesis-wide `\label{...}` -> resolved display number map by first reading
/// `\newlabel{key}{{num}{page}...}` from `<stem>.aux` / `main.aux` (when present) and then
/// filling any remaining labels via a deterministic sequential LaTeX counter pass.
fn build_latex_label_map(
    src: &ProjectSource<'_>,
    main_tex_path: &str,
    expanded_body: &str,
) -> HashMap<String, String> {
    let mut labels: HashMap<String, String> = HashMap::new();

    // 1. Parse `.aux` `\newlabel{key}{{num}{page}...}` entries if present (including `\@input{...aux}` chapter aux files!)
    let stem = Path::new(main_tex_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("main");
    let aux_candidates = [format!("{stem}.aux"), "main.aux".to_string()];
    let mut aux_queue: Vec<String> = Vec::new();
    for aux_rel in aux_candidates {
        if src.exists(&aux_rel) {
            aux_queue.push(aux_rel);
            break;
        }
    }
    let mut visited_aux: HashSet<String> = HashSet::new();
    while let Some(aux_rel) = aux_queue.pop() {
        if !visited_aux.insert(aux_rel.clone()) || visited_aux.len() > 64 {
            continue;
        }
        if let Ok(aux_txt) = src.read_text(&aux_rel) {
            for line in aux_txt.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("\\@input{") {
                    if let Some((child_aux, _)) = read_balanced_braces(rest, 0) {
                        let ca = child_aux.trim().to_string();
                        if !ca.is_empty() && !visited_aux.contains(&ca) {
                            aux_queue.push(ca);
                        }
                    }
                    continue;
                }
                if let Some(rest) = t.strip_prefix("\\newlabel{") {
                    if let Some((key, after_key)) = read_balanced_braces(rest, 0) {
                        if let Some((val_group, _)) = read_balanced_braces(rest, after_key) {
                            if let Some((num_str, _)) = read_balanced_braces(&val_group, 0) {
                                let cleaned = clean_latex_plain(&num_str);
                                if !key.is_empty() && !cleaned.is_empty() {
                                    labels.entry(key).or_insert(cleaned);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback sequential counter pass across `expanded_body`
    let mut in_appendix = false;
    let mut in_subequations = false;
    let mut ch_num = 0usize;
    let mut app_num = 0usize;
    let mut sec_num = 0usize;
    let mut subsec_num = 0usize;
    let mut subsub_num = 0usize;
    let mut fig_num = 0isize;
    let mut tbl_num = 0isize;
    let mut eq_num = 0isize;

    enum CounterCtx {
        None,
        Chapter,
        Section,
        Subsection,
        Subsubsection,
        Figure,
        Table,
        Equation,
    }
    let mut ctx = CounterCtx::None;

    let ch_prefix = |in_app: bool, ch: usize, app: usize| -> String {
        if in_app && app > 0 {
            let letter = (b'A' + ((app - 1) as u8 % 26)) as char;
            letter.to_string()
        } else if ch > 0 {
            ch.to_string()
        } else {
            String::new()
        }
    };

    for raw_line in expanded_body.lines() {
        let trimmed = strip_tex_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "\\appendix" || trimmed.starts_with("\\appendix ") {
            in_appendix = true;
            sec_num = 0;
            subsec_num = 0;
            subsub_num = 0;
            continue;
        }
        if let Some((cnt_name, cnt_val)) = parse_setcounter_line(trimmed) {
            match cnt_name.as_str() {
                "figure" => fig_num = cnt_val,
                "table" => tbl_num = cnt_val,
                "equation" => eq_num = cnt_val,
                "chapter" => {
                    let v = cnt_val.max(0) as usize;
                    if in_appendix {
                        app_num = v;
                    } else {
                        ch_num = v;
                    }
                }
                _ => {}
            }
            continue;
        }
        if trimmed.contains("\\end{subequations}") {
            in_subequations = false;
        }
        if trimmed.starts_with("\\chapter{") || trimmed.starts_with("\\chapter[") {
            if in_appendix {
                app_num += 1;
            } else {
                ch_num += 1;
            }
            sec_num = 0;
            subsec_num = 0;
            subsub_num = 0;
            fig_num = 0;
            tbl_num = 0;
            eq_num = 0;
            in_subequations = false;
            ctx = CounterCtx::Chapter;
        } else if trimmed.starts_with("\\section{") || trimmed.starts_with("\\section[") {
            sec_num += 1;
            subsec_num = 0;
            subsub_num = 0;
            ctx = CounterCtx::Section;
        } else if trimmed.starts_with("\\subsection{") || trimmed.starts_with("\\subsection[") {
            subsec_num += 1;
            subsub_num = 0;
            ctx = CounterCtx::Subsection;
        } else if trimmed.starts_with("\\subsubsection{") || trimmed.starts_with("\\subsubsection[")
        {
            subsub_num += 1;
            ctx = CounterCtx::Subsubsection;
        } else if trimmed.starts_with("\\begin{figure") {
            fig_num += 1;
            ctx = CounterCtx::Figure;
        } else if trimmed.starts_with("\\begin{table")
            || trimmed.starts_with("\\begin{sidewaystable")
            || trimmed.starts_with("\\begin{longtable")
            || trimmed.starts_with("\\begin{xltabular")
        {
            tbl_num += 1;
            ctx = CounterCtx::Table;
        } else if trimmed.starts_with("\\begin{subequations}") {
            eq_num += 1;
            in_subequations = true;
            ctx = CounterCtx::Equation;
        } else if !in_subequations
            && (trimmed.starts_with("\\begin{equation}")
                || trimmed.starts_with("\\begin{align}")
                || trimmed.starts_with("\\begin{gather}")
                || trimmed.starts_with("\\begin{multline}")
                || trimmed.starts_with("\\begin{flalign}")
                || trimmed.starts_with("\\begin{eqnarray}")
                || trimmed.starts_with("\\begin{alignat}"))
        {
            eq_num += 1;
            ctx = CounterCtx::Equation;
        }

        // Capture any `\label{...}` on this line
        let mut lpos = 0usize;
        while let Some(rel) = trimmed[lpos..].find("\\label{") {
            let start = lpos + rel;
            if let Some((key, after)) = read_balanced_braces(trimmed, start + "\\label".len()) {
                let k = key.trim().to_string();
                let cp = ch_prefix(in_appendix, ch_num, app_num);
                let num = match ctx {
                    CounterCtx::Chapter if !cp.is_empty() => cp.clone(),
                    CounterCtx::Section => {
                        if cp.is_empty() {
                            format!("{sec_num}")
                        } else {
                            format!("{cp}.{sec_num}")
                        }
                    }
                    CounterCtx::Subsection => {
                        if cp.is_empty() {
                            format!("{sec_num}.{subsec_num}")
                        } else {
                            format!("{cp}.{sec_num}.{subsec_num}")
                        }
                    }
                    CounterCtx::Subsubsection => {
                        if cp.is_empty() {
                            format!("{sec_num}.{subsec_num}.{subsub_num}")
                        } else {
                            format!("{cp}.{sec_num}.{subsec_num}.{subsub_num}")
                        }
                    }
                    CounterCtx::Figure => {
                        if cp.is_empty() {
                            format!("{fig_num}")
                        } else {
                            format!("{cp}.{fig_num}")
                        }
                    }
                    CounterCtx::Table => {
                        if cp.is_empty() {
                            format!("{tbl_num}")
                        } else {
                            format!("{cp}.{tbl_num}")
                        }
                    }
                    CounterCtx::Equation => {
                        if cp.is_empty() {
                            format!("{eq_num}")
                        } else {
                            format!("{cp}.{eq_num}")
                        }
                    }
                    _ => String::new(),
                };
                if !k.is_empty() && !num.is_empty() {
                    labels.entry(k).or_insert(num);
                }
                lpos = after;
            } else {
                lpos = start + "\\label{".len();
            }
        }
    }

    labels
}

/// Extracts all BibTeX keys cited inside a LaTeX chunk (for Divided-Block per-chapter References).
fn extract_cited_bib_keys(tex: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for cmd in [
        "\\parencites",
        "\\parencite",
        "\\citep",
        "\\autocite",
        "\\textcite",
        "\\citet",
        "\\cite",
    ] {
        let mut pos = 0usize;
        while let Some(rel) = tex[pos..].find(cmd) {
            let start = pos + rel;
            let after_cmd = start + cmd.len();
            if !matches!(tex.as_bytes().get(after_cmd), Some(b'{' | b'[')) {
                pos = after_cmd;
                continue;
            }
            let mut rest = &tex[after_cmd..];
            for _ in 0..2 {
                if rest.starts_with('[') {
                    rest = strip_leading_opt_bracket(rest);
                }
            }
            let brace_pos = tex.len() - rest.len();
            if let Some((arg, after)) = read_balanced_braces(tex, brace_pos) {
                for item in arg.split(',') {
                    let k = item.trim();
                    if !k.is_empty() && seen.insert(k.to_ascii_lowercase()) {
                        keys.push(k.to_string());
                    }
                }
                pos = after;
            } else {
                pos = after_cmd;
            }
        }
    }
    keys
}

/// Partitions the flattened LaTeX body into:
/// - `00_Front_Matter` (Roman `i..N`, `<w:titlePg/>`)
/// - `01_Chapter_1` .. `0N_Chapter_N` (Arabic `1..N`, preserving Divided-Block chapter references)
/// - `09_Consolidated_References` (Harvard-ordered `.bib` bibliography, when present)
/// - `10_Appendix_A` .. `12_Appendix_C` (appendices after `\appendix`)
fn partition_overleaf_parts(
    expanded_body: &str,
    proj_title: &str,
    proj_author: &str,
    bibliography: &[BibEntry],
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> Vec<OverleafPart> {
    let mut front_latex = String::new();
    let mut front_files: Vec<String> = Vec::new();
    let mut chapter_chunks: Vec<(String, Vec<String>, String, bool)> = Vec::new();
    let mut appendix_chunks: Vec<(String, Vec<String>, String)> = Vec::new();
    let mut saw_printbib = false;

    // State machine partitions flattened body into Front (Roman + titlePg), Main (Chapters, Arabic),
    // optional Consolidated References, and Appendices (triggered by `\appendix`), keying off
    // genuine `\chapter` boundaries and top-level chapter/appendix includes containing `\chapter`
    // so nested `\input{appendices/table_*.tex}` stays inside its parent appendix.
    enum Zone {
        Front,
        Main,
        Appendix,
    }
    let mut zone = Zone::Front;
    let mut file_stack: Vec<String> = Vec::new();
    let lines: Vec<&str> = expanded_body.lines().collect();

    for (line_idx, &line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("%%HEYHO_INCLUDE_BEGIN:")
            .or_else(|| trimmed.strip_prefix("%%HEYHO_INPUT_BEGIN:"))
        {
            if let Some(fname) = rest.strip_suffix("%%") {
                let is_top_level = file_stack.is_empty();
                let fname_owned = fname.to_string();
                let has_chapter = match zone {
                    Zone::Front => included_chunk_contains_chapter(&lines, line_idx, false),
                    Zone::Main | Zone::Appendix => {
                        included_chunk_contains_chapter(&lines, line_idx, true)
                    }
                };
                file_stack.push(fname_owned.clone());
                match zone {
                    Zone::Front => {
                        if fname.starts_with("chapters/") && is_top_level && has_chapter {
                            zone = Zone::Main;
                            chapter_chunks.push((
                                String::new(),
                                vec![fname_owned],
                                String::new(),
                                false,
                            ));
                        } else if !front_files.contains(&fname_owned) {
                            front_files.push(fname_owned);
                        }
                    }
                    Zone::Main => {
                        if fname.starts_with("chapters/") && is_top_level && has_chapter {
                            chapter_chunks.push((
                                String::new(),
                                vec![fname_owned],
                                String::new(),
                                false,
                            ));
                        } else if let Some(last) = chapter_chunks.last_mut() {
                            if !last.1.contains(&fname_owned) {
                                last.1.push(fname_owned);
                            }
                        }
                    }
                    Zone::Appendix => {
                        if fname.starts_with("appendices/") && is_top_level && has_chapter {
                            appendix_chunks.push((String::new(), vec![fname_owned], String::new()));
                        } else if let Some(last) = appendix_chunks.last_mut() {
                            if !last.1.contains(&fname_owned) {
                                last.1.push(fname_owned);
                            }
                        }
                    }
                }
            }
            continue;
        }
        if trimmed.starts_with("%%HEYHO_FILE_END:") {
            file_stack.pop();
            continue;
        }

        if trimmed == "\\appendix" || trimmed.starts_with("\\appendix ") {
            zone = Zone::Appendix;
            continue;
        }
        if trimmed.starts_with("\\printbibliography") || trimmed.starts_with("\\bibliography{") {
            saw_printbib = true;
            if matches!(zone, Zone::Main) && trimmed.contains("segment=") {
                if let Some(last) = chapter_chunks.last_mut() {
                    last.3 = true;
                }
            }
            continue;
        }
        if trimmed == "\\mainmatter" || trimmed == "\\pagenumbering{arabic}" {
            if matches!(zone, Zone::Front) {
                zone = Zone::Main;
            }
            continue;
        }

        // Handle single-file or non-\include `\chapter{...}`, `\chapter[Short]{...}`, and
        // (outside FrontMatter) `\chapter*{...}` splits!
        let allow_starred_here = !matches!(zone, Zone::Front);
        if is_latex_chapter_line(trimmed, allow_starred_here) {
            let after_cmd = trimmed["\\chapter".len()..]
                .strip_prefix('*')
                .unwrap_or(&trimmed["\\chapter".len()..]);
            let after_opt = strip_leading_opt_bracket(after_cmd);
            let ch_title = read_balanced_braces(after_opt, 0)
                .map(|(t, _)| clean_latex_plain(&t))
                .unwrap_or_default();
            let cur_file_vec = file_stack
                .last()
                .map(|f| vec![f.clone()])
                .unwrap_or_default();
            let chunk_has_chapter = |body: &str| {
                body.contains("\\chapter{")
                    || body.contains("\\chapter[")
                    || body.contains("\\chapter*{")
            };
            match zone {
                Zone::Front => {
                    zone = Zone::Main;
                    chapter_chunks.push((ch_title, cur_file_vec, format!("{line}\n"), false));
                    continue;
                }
                Zone::Main => {
                    // Reuse empty chunk created just before by %%HEYHO_INCLUDE_BEGIN:chapters/...
                    let reuse = chapter_chunks
                        .last()
                        .is_some_and(|(t, _, body, _)| t.is_empty() && !chunk_has_chapter(body));
                    if reuse {
                        if let Some(last) = chapter_chunks.last_mut() {
                            last.0 = ch_title;
                            last.2.push_str(line);
                            last.2.push('\n');
                        }
                    } else {
                        chapter_chunks.push((ch_title, cur_file_vec, format!("{line}\n"), false));
                    }
                    continue;
                }
                Zone::Appendix => {
                    let reuse = appendix_chunks
                        .last()
                        .is_some_and(|(t, _, body)| t.is_empty() && !chunk_has_chapter(body));
                    if reuse {
                        if let Some(last) = appendix_chunks.last_mut() {
                            last.0 = ch_title;
                            last.2.push_str(line);
                            last.2.push('\n');
                        }
                    } else {
                        appendix_chunks.push((ch_title, cur_file_vec, format!("{line}\n")));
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
                    chapter_chunks.push((String::new(), Vec::new(), String::new(), false));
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
        let mut doc = latex_chunk_to_document(
            &front_latex,
            proj_title,
            proj_author,
            bib_map,
            label_map,
            None,
        );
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
    for (raw_title, files, tex, has_chapter_bib) in chapter_chunks {
        if tex.trim().is_empty() {
            continue;
        }
        ch_num += 1;
        let title = if raw_title.is_empty() {
            format!("Chapter {ch_num}")
        } else {
            raw_title
        };
        let ch_prefix = ch_num.to_string();
        let mut doc = latex_chunk_to_document(
            &tex,
            &title,
            proj_author,
            bib_map,
            label_map,
            Some(&ch_prefix),
        );
        // Restore Divided-Block per-chapter References whenever `\printbibliography[segment=...]` occurred
        if has_chapter_bib && !bib_map.is_empty() {
            let cited = extract_cited_bib_keys(&tex);
            let mut ch_entries: Vec<&BibEntry> =
                cited.iter().filter_map(|k| bib_map.get(k)).collect();
            ch_entries.sort_by(|a, b| {
                a.primary_surname()
                    .to_ascii_lowercase()
                    .cmp(&b.primary_surname().to_ascii_lowercase())
                    .then_with(|| a.year.cmp(&b.year))
                    .then_with(|| {
                        a.title
                            .to_ascii_lowercase()
                            .cmp(&b.title.to_ascii_lowercase())
                    })
            });
            if !ch_entries.is_empty() {
                doc.blocks.push(Block::Heading {
                    level: 2,
                    inlines: vec![Inline::Text("References".to_string())],
                });
                for entry in ch_entries {
                    doc.blocks
                        .push(Block::Paragraph(parse_inlines(&entry.harvard_reference())));
                }
            }
        }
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
        let app_prefix = letter.to_string();
        let doc = latex_chunk_to_document(
            &tex,
            &title,
            proj_author,
            bib_map,
            label_map,
            Some(&app_prefix),
        );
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
        let doc = latex_chunk_to_document(
            expanded_body,
            proj_title,
            proj_author,
            bib_map,
            label_map,
            None,
        );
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
    label_map: &HashMap<String, String>,
    chapter_prefix: Option<&str>,
) -> Document {
    let mut blocks: Vec<Block> = Vec::new();
    let nom_entries = collect_nomenclature_entries(tex, bib_map, label_map);
    let lines: Vec<&str> = tex.lines().collect();
    let mut i = 0usize;
    let mut para_buf: Vec<String> = Vec::new();
    let mut local_fig_seq = 0isize;
    let mut local_tbl_seq = 0isize;
    let mut local_eq_seq = 0isize;
    let mut in_landscape = false;

    let flush_para = |buf: &mut Vec<String>, blocks: &mut Vec<Block>| {
        if buf.is_empty() {
            return;
        }
        let joined = buf.join(" ");
        buf.clear();
        let md_inline = convert_rich_inline_latex(&joined, bib_map, label_map);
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

        // Unwrap `\afterpage{...` prefix cleanly (e.g. `\afterpage{\clearpage` before `\begin{landscape}`)
        let trimmed = if let Some(rest) = trimmed.strip_prefix("\\afterpage{") {
            rest.trim().to_string()
        } else {
            trimmed
        };
        if trimmed.is_empty() || trimmed == "}" {
            flush_para(&mut para_buf, &mut blocks);
            i += 1;
            continue;
        }

        // Multi-line or single-line `\begin{tcolorbox}[ ... ]` option block skip
        if let Some(after_begin) = trimmed.strip_prefix("\\begin{tcolorbox}") {
            flush_para(&mut para_buf, &mut blocks);
            if let Some(open_pos) = after_begin.find('[') {
                let mut depth = 0i32;
                let mut scan_line = &after_begin[open_pos..];
                loop {
                    let mut closed_at: Option<usize> = None;
                    for (idx, ch) in scan_line.char_indices() {
                        if ch == '[' {
                            depth += 1;
                        } else if ch == ']' {
                            depth -= 1;
                            if depth == 0 {
                                closed_at = Some(idx + 1);
                                break;
                            }
                        }
                    }
                    if let Some(end_idx) = closed_at {
                        let tail = scan_line[end_idx..].trim();
                        if !tail.is_empty() {
                            para_buf.push(tail.to_string());
                        }
                        break;
                    }
                    i += 1;
                    if i >= lines.len() {
                        break;
                    }
                    scan_line = strip_tex_comment(lines[i]);
                }
            }
            i += 1;
            continue;
        }

        // Nomenclature list emission at `\printnomenclature`
        if trimmed.starts_with("\\printnomenclature") {
            flush_para(&mut para_buf, &mut blocks);
            blocks.push(Block::Heading {
                level: 1,
                inlines: vec![Inline::Text("Nomenclature".to_string())],
            });
            if !nom_entries.is_empty() {
                let rows: Vec<Vec<String>> = nom_entries
                    .iter()
                    .map(|(sym, desc)| vec![sym.clone(), desc.clone()])
                    .collect();
                blocks.push(Block::Table(Table {
                    headers: vec![
                        "Symbol / Abbreviation".to_string(),
                        "Definition".to_string(),
                    ],
                    rows,
                    caption: None,
                    short_caption: None,
                    header_spans: Vec::new(),
                    row_spans: Vec::new(),
                    super_headers: Vec::new(),
                }));
            }
            i += 1;
            continue;
        }

        // Honour `\setcounter{figure|table|equation}{N}` (including `-1` for 0-indexed appendices like C.0)
        if let Some((cnt_name, cnt_val)) = parse_setcounter_line(&trimmed) {
            flush_para(&mut para_buf, &mut blocks);
            match cnt_name.as_str() {
                "figure" => local_fig_seq = cnt_val,
                "table" => local_tbl_seq = cnt_val,
                "equation" => local_eq_seq = cnt_val,
                _ => {}
            }
            i += 1;
            continue;
        }

        // Skip layout/wrapper noise lines (including flushright/flushleft/center/minipage wrappers)
        if matches!(
            trimmed.as_str(),
            "\\clearpage"
                | "\\newpage"
                | "\\cleardoublepage"
                | "\\centering"
                | "\\raggedright"
                | "\\raggedleft"
                | "\\vfill"
                | "\\bigskip"
                | "\\medskip"
                | "\\smallskip"
                | "\\begin{center}"
                | "\\end{center}"
                | "\\begin{flushright}"
                | "\\end{flushright}"
                | "\\begin{flushleft}"
                | "\\end{flushleft}"
                | "\\end{minipage}"
                | "\\begin{titlepage}"
                | "\\end{titlepage}"
                | "\\begin{refsegment}"
                | "\\end{refsegment}"
                | "\\end{tcolorbox}"
                | "\\maketitle"
                | "\\noindent"
                | "\\par"
                | "\\makenomenclature"
        ) || trimmed.starts_with("\\vspace")
            || trimmed.starts_with("\\hspace")
            || trimmed.starts_with("\\hypersetup")
            || trimmed.starts_with("\\pagestyle")
            || trimmed.starts_with("\\setstretch")
            || trimmed.starts_with("\\label{")
            || trimmed.starts_with("\\ifdefined\\texlabdummy")
            || trimmed.starts_with("\\printbibliography")
            || trimmed.starts_with("\\addcontentsline{")
            || trimmed.starts_with("\\renewcommand")
            || trimmed.starts_with("\\setlength")
            || trimmed.starts_with("\\nomenclature")
        {
            flush_para(&mut para_buf, &mut blocks);
            i += 1;
            continue;
        }

        // Strip standalone or prefixed `\begin{minipage}[pos]{width}` wrappers while preserving any
        // prose content on the same line (e.g. `\par\noindent\begin{minipage}{\linewidth}...`).
        if trimmed.contains("\\begin{minipage}") {
            flush_para(&mut para_buf, &mut blocks);
            let cleaned = strip_layout_env_wrappers(&trimmed);
            let ct = cleaned.trim();
            if !ct.is_empty() {
                para_buf.push(ct.to_string());
            }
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

        // Landscape / Portrait orientation breaks (also handles `\end{landscape}}` from `\afterpage{...\end{landscape}}`)
        if trimmed == "\\begin{landscape}" {
            flush_para(&mut para_buf, &mut blocks);
            in_landscape = true;
            blocks.push(Block::SectionBreak(SectionDirective {
                orientation: Some(SectionOrientation::Landscape),
                ..SectionDirective::default()
            }));
            i += 1;
            continue;
        }
        if trimmed == "\\end{landscape}"
            || trimmed
                .strip_prefix("\\end{landscape}")
                .is_some_and(|r| r.trim().chars().all(|c| c == '}'))
        {
            flush_para(&mut para_buf, &mut blocks);
            in_landscape = false;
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
            let mut text = convert_rich_inline_latex(&heading_raw, bib_map, label_map);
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

        // Display math environments: equation(*), align(*), alignat(*), gather(*), flalign(*),
        // multline(*), eqnarray(*), displaymath, subequations, split, aligned, gathered,
        // cases(*), and matrix/pmatrix/bmatrix/Bmatrix/vmatrix/Vmatrix/smallmatrix (also captures
        // mid-line multiline math like `f(x) = \begin{cases}...\end{cases}` so raw `\begin{...}`
        // never leaks into Word prose).
        if trimmed.contains("\\begin{")
            && extract_env_name(&trimmed).is_some_and(is_display_math_env)
            && !(trimmed.starts_with('$') && trimmed.ends_with('$') && !trimmed.starts_with("$$"))
        {
            flush_para(&mut para_buf, &mut blocks);
            let env = extract_env_name(&trimmed).unwrap_or("equation").to_string();
            let begin_tok = format!("\\begin{{{env}}}");
            let end_tok = format!("\\end{{{env}}}");
            let begin_pos = trimmed.find(&begin_tok).unwrap_or(0);
            let prefix_before = trimmed[..begin_pos].trim().trim_start_matches('$').trim();
            let mut after_open = trimmed[begin_pos + begin_tok.len()..].trim().to_string();
            let mut header_arg = String::new();
            if matches!(env.as_str(), "alignat" | "alignat*" | "alignedat")
                && after_open.starts_with('{')
            {
                if let Some((ncols, nxt)) = read_balanced_braces(&after_open, 0) {
                    header_arg = format!("{{{ncols}}}");
                    after_open = after_open[nxt..].trim().to_string();
                }
            }

            let mut raw_math_lines = Vec::new();
            let mut closed_on_first = false;
            if let Some(end_pos) = after_open.find(&end_tok) {
                let before_end = after_open[..end_pos].trim();
                if !before_end.is_empty() {
                    raw_math_lines.push(before_end.to_string());
                }
                closed_on_first = true;
                i += 1;
            } else {
                let cf = after_open.trim();
                if !cf.is_empty() {
                    raw_math_lines.push(cf.to_string());
                }
                i += 1;
            }

            if !closed_on_first {
                let mut env_depth = 1usize;
                while i < lines.len() {
                    let raw_line = strip_tex_comment(lines[i]).trim();
                    if raw_line.contains(&begin_tok) && !raw_line.contains(&end_tok) {
                        env_depth += 1;
                    }
                    if let Some(end_pos) = raw_line.find(&end_tok) {
                        env_depth = env_depth.saturating_sub(1);
                        if env_depth == 0 {
                            let before_end = raw_line[..end_pos].trim();
                            if !before_end.is_empty() {
                                raw_math_lines.push(before_end.to_string());
                            }
                            i += 1;
                            break;
                        }
                    }
                    if !raw_line.is_empty() {
                        raw_math_lines.push(raw_line.to_string());
                    }
                    i += 1;
                }
            }

            if !raw_math_lines.is_empty() {
                let raw_body = raw_math_lines.join("\n");
                let env_block = inject_display_equation_tags(
                    &env,
                    &header_arg,
                    &raw_body,
                    label_map,
                    chapter_prefix,
                    &mut local_eq_seq,
                );
                let expr = if prefix_before.is_empty() {
                    env_block
                } else {
                    format!("{prefix_before} {env_block}")
                };
                blocks.push(Block::MathBlock(expr));
            }
            continue;
        }
        // Display math: \[ ... \] (single-line or multi-line, preserving explicit newlines)
        if trimmed.starts_with("\\[") {
            flush_para(&mut para_buf, &mut blocks);
            let mut math_lines = Vec::new();
            let after_open = trimmed.trim_start_matches("\\[").trim();
            if let Some(end_pos) = after_open.find("\\]") {
                let inner = strip_inline_labels(&after_open[..end_pos]);
                let cleaned = inner.trim();
                if !cleaned.is_empty() {
                    math_lines.push(cleaned.to_string());
                }
                i += 1;
            } else {
                let cleaned_first = strip_inline_labels(after_open);
                if !cleaned_first.trim().is_empty() {
                    math_lines.push(cleaned_first.trim().to_string());
                }
                i += 1;
                while i < lines.len() && !strip_tex_comment(lines[i]).contains("\\]") {
                    let cleaned = strip_inline_labels(strip_tex_comment(lines[i]).trim());
                    if !cleaned.trim().is_empty() {
                        math_lines.push(cleaned.trim().to_string());
                    }
                    i += 1;
                }
                if i < lines.len() {
                    let raw_last = strip_tex_comment(lines[i]).trim();
                    let before_close = raw_last
                        .find("\\]")
                        .map(|p| &raw_last[..p])
                        .unwrap_or(raw_last);
                    let cleaned_last = strip_inline_labels(before_close);
                    if !cleaned_last.trim().is_empty() {
                        math_lines.push(cleaned_last.trim().to_string());
                    }
                    i += 1;
                }
            }
            if !math_lines.is_empty() {
                blocks.push(Block::MathBlock(math_lines.join("\n")));
            }
            continue;
        }
        // Display math: $$ ... $$ (single-line or multi-line, preserving explicit newlines)
        if let Some(after_open) = trimmed.strip_prefix("$$") {
            flush_para(&mut para_buf, &mut blocks);
            let mut math_lines = Vec::new();
            let rest = after_open.trim();
            if let Some(before_close) = rest.strip_suffix("$$") {
                let cleaned = strip_inline_labels(before_close);
                if !cleaned.trim().is_empty() {
                    math_lines.push(cleaned.trim().to_string());
                }
                i += 1;
            } else {
                let cleaned_first = strip_inline_labels(rest);
                if !cleaned_first.trim().is_empty() {
                    math_lines.push(cleaned_first.trim().to_string());
                }
                i += 1;
                while i < lines.len() {
                    let raw_line = strip_tex_comment(lines[i]).trim();
                    if raw_line == "$$" {
                        i += 1;
                        break;
                    }
                    if let Some(before_close) = raw_line.strip_suffix("$$") {
                        let cleaned = strip_inline_labels(before_close);
                        if !cleaned.trim().is_empty() {
                            math_lines.push(cleaned.trim().to_string());
                        }
                        i += 1;
                        break;
                    }
                    let cleaned = strip_inline_labels(raw_line);
                    if !cleaned.trim().is_empty() {
                        math_lines.push(cleaned.trim().to_string());
                    }
                    i += 1;
                }
            }
            if !math_lines.is_empty() {
                blocks.push(Block::MathBlock(math_lines.join("\n")));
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
            let mut env_buf = String::new();
            if trimmed.contains(&end_tok) {
                env_buf.push_str(&trimmed);
                i += 1;
            } else {
                i += 1;
                while i < lines.len() && !lines[i].trim().contains(&end_tok) {
                    env_buf.push_str(strip_tex_comment(lines[i]));
                    env_buf.push('\n');
                    i += 1;
                }
                if i < lines.len() {
                    i += 1;
                }
            }
            let src_path = extract_includegraphics_spec(&env_buf)
                .map(|(p, page, whint)| format_image_src_with_hints(&p, page, whint.as_deref()))
                .unwrap_or_default();
            let (short_cap, full_cap) =
                extract_caption_short_and_full(&env_buf, bib_map, label_map);
            let has_cap = short_cap.is_some() || full_cap.is_some();
            if has_cap {
                local_fig_seq += 1;
            }
            let fig_num_str = extract_inline_label(&env_buf)
                .and_then(|k| label_map.get(&k).cloned())
                .filter(|n| n.contains('.'))
                .or_else(|| {
                    if has_cap {
                        chapter_prefix.map(|p| format!("{p}.{local_fig_seq}"))
                    } else {
                        None
                    }
                });
            let mut derived_short = if short_cap.is_some() || full_cap.is_some() {
                Some(derive_short_caption(
                    short_cap.as_deref(),
                    full_cap.as_deref(),
                    &src_path,
                ))
            } else {
                None
            };
            let mut alt = full_cap
                .or_else(|| derived_short.clone())
                .unwrap_or_else(|| src_path.clone());
            if let Some(num_s) = fig_num_str {
                if let Some(ref mut sc) = derived_short {
                    if !sc.to_ascii_lowercase().starts_with("figure ") {
                        *sc = format!("Figure {num_s}: {sc}");
                    }
                }
                if !alt.is_empty() && !alt.to_ascii_lowercase().starts_with("figure ") {
                    alt = format!("Figure {num_s}: {alt}");
                }
            }
            blocks.push(Block::Image {
                alt,
                src: src_path,
                svg_data: None,
                short_caption: derived_short,
            });
            continue;
        }

        // Standalone \includegraphics outside figure (e.g., titlepage logo)
        if trimmed.contains("\\includegraphics") {
            flush_para(&mut para_buf, &mut blocks);
            if let Some((path, page, whint)) = extract_includegraphics_spec(&trimmed) {
                let src_path = format_image_src_with_hints(&path, page, whint.as_deref());
                blocks.push(Block::Image {
                    alt: path,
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
            || trimmed.contains("\\begin{xltabular}")
            || trimmed.contains("\\begin{longtable}")
            || trimmed.contains("\\begin{tabular}")
        {
            flush_para(&mut para_buf, &mut blocks);
            let is_sideways = trimmed.starts_with("\\begin{sidewaystable");
            let env = extract_env_name(&trimmed).unwrap_or("table");
            let end_tok = format!("\\end{{{env}}}");
            let mut env_buf = String::new();
            env_buf.push_str(&trimmed);
            env_buf.push('\n');
            if !trimmed.contains(&end_tok) {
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
            } else {
                i += 1;
            }
            if let Some((mut tbl, mut extra_notes)) =
                parse_rich_latex_table_with_notes(&env_buf, bib_map, label_map)
            {
                let has_cap = tbl.caption.is_some() || tbl.short_caption.is_some();
                if has_cap {
                    local_tbl_seq += 1;
                }
                if let Some(num_s) = extract_inline_label(&env_buf)
                    .and_then(|k| label_map.get(&k).cloned())
                    .filter(|n| n.contains('.'))
                    .or_else(|| {
                        if has_cap {
                            chapter_prefix.map(|p| format!("{p}.{local_tbl_seq}"))
                        } else {
                            None
                        }
                    })
                {
                    if let Some(ref mut sc) = tbl.short_caption {
                        if !sc.to_ascii_lowercase().starts_with("table ") {
                            *sc = format!("Table {num_s}: {sc}");
                        }
                    }
                    if let Some(ref mut fc) = tbl.caption {
                        if !fc.to_ascii_lowercase().starts_with("table ") {
                            *fc = format!("Table {num_s}: {fc}");
                        }
                    }
                }
                if let Some(note_txt) = extract_table_trailing_note(&env_buf, bib_map, label_map) {
                    extra_notes.push(note_txt);
                }
                let est_cols = tbl
                    .headers
                    .iter()
                    .enumerate()
                    .map(|(ci, _)| tbl.header_spans.get(ci).map_or(1, |s| s.col_span.max(1)))
                    .sum::<usize>()
                    .max(tbl.rows.first().map_or(0, Vec::len));
                let avg_row_chars = if tbl.rows.is_empty() {
                    0
                } else {
                    tbl.rows
                        .iter()
                        .take(8)
                        .map(|r| r.iter().map(String::len).sum::<usize>())
                        .max()
                        .unwrap_or(0)
                };
                let auto_landscape = !in_landscape
                    && (is_sideways || est_cols >= 7 || (est_cols >= 6 && avg_row_chars > 140));
                if auto_landscape {
                    blocks.push(Block::SectionBreak(SectionDirective {
                        orientation: Some(SectionOrientation::Landscape),
                        ..SectionDirective::default()
                    }));
                }
                blocks.push(Block::Table(tbl));
                for note_txt in extra_notes {
                    blocks.push(Block::Paragraph(vec![Inline::Italic(note_txt)]));
                }
                if auto_landscape {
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
                        let md = convert_rich_inline_latex(&cur_item, bib_map, label_map);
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
                let md = convert_rich_inline_latex(&cur_item, bib_map, label_map);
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
                let md = convert_rich_inline_latex(&q.join(" "), bib_map, label_map);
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

fn parse_setcounter_line(trimmed: &str) -> Option<(String, isize)> {
    let rest = trimmed.strip_prefix("\\setcounter")?;
    let (name, after_name) = read_balanced_braces(rest.trim_start(), 0)?;
    let rem = rest.trim_start()[after_name..].trim_start();
    let (val_str, _) = read_balanced_braces(rem, 0)?;
    let val = val_str.trim().parse::<isize>().ok()?;
    Some((name.trim().to_string(), val))
}

fn extract_all_inline_labels(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find("\\label{") {
        let start = pos + rel;
        if let Some((key, after)) = read_balanced_braces(s, start + "\\label".len()) {
            let k = key.trim().to_string();
            if !k.is_empty() {
                out.push(k);
            }
            pos = after;
        } else {
            pos = start + "\\label{".len();
        }
    }
    out
}

fn split_math_top_level_rows_preserving_seps(body: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    let bytes = body.as_bytes();
    let mut env_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let rest = &body[pos..];
        if rest.starts_with("\\begin{") {
            if let Some((_, after)) = read_balanced_braces(body, pos + "\\begin".len()) {
                env_depth += 1;
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\end{") {
            if let Some((_, after)) = read_balanced_braces(body, pos + "\\end".len()) {
                env_depth = env_depth.saturating_sub(1);
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\\\") {
            if env_depth == 0 && brace_depth == 0 {
                let row_end = pos;
                pos += 2;
                if bytes.get(pos) == Some(&b'*') {
                    pos += 1;
                }
                let mut ws = pos;
                while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                    ws += 1;
                }
                if body[ws..].starts_with('[') {
                    let after_opt = strip_leading_opt_bracket(&body[ws..]);
                    pos = body.len() - after_opt.len();
                }
                rows.push((
                    body[start..row_end].to_string(),
                    body[row_end..pos].to_string(),
                ));
                start = pos;
                continue;
            }
            pos += 2;
            continue;
        }
        if bytes[pos] == b'\\' {
            pos += 1;
            if pos < bytes.len() {
                if let Some(ch) = body[pos..].chars().next() {
                    pos += ch.len_utf8();
                }
            }
            continue;
        }
        if bytes[pos] == b'{' {
            brace_depth += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            pos += 1;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        pos += ch.len_utf8();
    }
    rows.push((body[start..].to_string(), String::new()));
    rows
}

fn format_chapter_eq_num(chapter_prefix: Option<&str>, seq: isize) -> String {
    match chapter_prefix {
        Some(p) if !p.is_empty() => format!("{p}.{seq}"),
        _ => seq.to_string(),
    }
}

fn inject_display_equation_tags(
    env: &str,
    header_arg: &str,
    raw_body: &str,
    label_map: &HashMap<String, String>,
    chapter_prefix: Option<&str>,
    local_eq_seq: &mut isize,
) -> String {
    let labels = extract_all_inline_labels(raw_body);
    let clean_body = strip_inline_labels(raw_body).trim().to_string();

    if env == "subequations" {
        *local_eq_seq += 1;
        let fallback = format_chapter_eq_num(chapter_prefix, *local_eq_seq);
        let base_num = labels
            .iter()
            .find_map(|k| label_map.get(k))
            .map(|v| {
                v.trim_end_matches(|c: char| c.is_ascii_lowercase())
                    .to_string()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or(fallback);

        // Locate inner align/gather/flalign/eqnarray/alignat environment and tag each numbered row a, b, c...
        let mut inner_tagged = clean_body.clone();
        for inner_env in ["align", "gather", "flalign", "eqnarray", "alignat"] {
            let open_tok = format!("\\begin{{{inner_env}}}");
            let close_tok = format!("\\end{{{inner_env}}}");
            if let (Some(op), Some(cp)) = (clean_body.find(&open_tok), clean_body.rfind(&close_tok))
            {
                let mut inner_start = op + open_tok.len();
                let mut extra_arg = String::new();
                if inner_env == "alignat" {
                    let rem = clean_body[inner_start..cp].trim_start();
                    let ws = clean_body[inner_start..cp].len() - rem.len();
                    if let Some((ncols, after_n)) = read_balanced_braces(rem, 0) {
                        extra_arg = format!("{{{ncols}}}");
                        inner_start += ws + after_n;
                    }
                }
                let inner_slice = &clean_body[inner_start..cp];
                let row_pairs = split_math_top_level_rows_preserving_seps(inner_slice);
                let mut rebuilt = String::new();
                let mut letter_idx = 0u8;
                for (row, sep) in row_pairs {
                    let rt = row.trim();
                    if rt.is_empty() {
                        rebuilt.push_str(&row);
                        rebuilt.push_str(&sep);
                        continue;
                    }
                    if rt.contains("\\tag") || rt.contains("\\nonumber") || rt.contains("\\notag") {
                        rebuilt.push_str(rt);
                    } else {
                        let ch = (b'a' + (letter_idx % 26)) as char;
                        letter_idx = letter_idx.saturating_add(1);
                        rebuilt.push_str(&format!("{rt} \\tag{{{base_num}{ch}}}"));
                    }
                    rebuilt.push_str(&sep);
                    rebuilt.push('\n');
                }
                inner_tagged = format!(
                    "{}\\begin{{{inner_env}}}{extra_arg}\n{}\n\\end{{{inner_env}}}{}",
                    clean_body[..op].trim(),
                    rebuilt.trim(),
                    clean_body[cp + close_tok.len()..].trim()
                );
                break;
            }
        }
        return format!("\\begin{{subequations}}\n{inner_tagged}\n\\end{{subequations}}");
    }

    if matches!(env, "equation" | "multline") {
        let has_explicit_or_sup = clean_body.contains("\\tag")
            || clean_body.contains("\\nonumber")
            || clean_body.contains("\\notag");
        if !has_explicit_or_sup {
            *local_eq_seq += 1;
            let fallback = format_chapter_eq_num(chapter_prefix, *local_eq_seq);
            let eq_tag = labels
                .iter()
                .find_map(|k| label_map.get(k).cloned())
                .filter(|v| v.contains('.'))
                .or_else(|| labels.iter().find_map(|k| label_map.get(k).cloned()))
                .unwrap_or(fallback);
            return format!(
                "\\begin{{{env}}}{header_arg}\n{clean_body}\n\\tag{{{eq_tag}}}\n\\end{{{env}}}"
            );
        }
    } else if matches!(env, "align" | "gather" | "flalign" | "eqnarray" | "alignat") {
        let row_pairs = split_math_top_level_rows_preserving_seps(raw_body);
        let mut rebuilt = String::new();
        for (row, sep) in row_pairs {
            let row_labels = extract_all_inline_labels(&row);
            let rt = strip_inline_labels(&row).trim().to_string();
            if rt.is_empty() {
                rebuilt.push_str(&sep);
                continue;
            }
            if rt.contains("\\tag") || rt.contains("\\nonumber") || rt.contains("\\notag") {
                rebuilt.push_str(&rt);
            } else {
                *local_eq_seq += 1;
                let fallback = format_chapter_eq_num(chapter_prefix, *local_eq_seq);
                let row_tag = row_labels
                    .iter()
                    .find_map(|k| label_map.get(k).cloned())
                    .filter(|v| v.contains('.'))
                    .or_else(|| row_labels.iter().find_map(|k| label_map.get(k).cloned()))
                    .unwrap_or(fallback);
                rebuilt.push_str(&format!("{rt} \\tag{{{row_tag}}}"));
            }
            rebuilt.push_str(&sep);
            rebuilt.push('\n');
        }
        return format!(
            "\\begin{{{env}}}{header_arg}\n{}\n\\end{{{env}}}",
            rebuilt.trim()
        );
    }

    format!("\\begin{{{env}}}{header_arg}\n{clean_body}\n\\end{{{env}}}")
}

fn is_display_math_env(env: &str) -> bool {
    matches!(
        env,
        "equation"
            | "equation*"
            | "align"
            | "align*"
            | "alignat"
            | "alignat*"
            | "aligned"
            | "alignedat"
            | "gather"
            | "gather*"
            | "gathered"
            | "flalign"
            | "flalign*"
            | "multline"
            | "multline*"
            | "eqnarray"
            | "eqnarray*"
            | "split"
            | "displaymath"
            | "subequations"
            | "cases"
            | "cases*"
            | "dcases"
            | "rcases"
            | "matrix"
            | "pmatrix"
            | "bmatrix"
            | "Bmatrix"
            | "vmatrix"
            | "Vmatrix"
            | "smallmatrix"
    )
}

/// Strips layout-only wrappers (`\begin{flushright}`, `\begin{flushleft}`, `\begin{center}`,
/// `\begin{minipage}[pos]{width}`, `\end{...}`, `\afterpage{`, `\fontsize{a}{b}\selectfont`,
/// `\raggedright`, `\par`, `\vspace{...}`) while leaving prose content intact.
fn strip_layout_env_wrappers(input: &str) -> String {
    let mut s = input.to_string();
    // Strip `\begin{minipage}[opt]{width}`
    while let Some(pos) = s.find("\\begin{minipage}") {
        let mut end = pos + "\\begin{minipage}".len();
        let rest_opt = strip_leading_opt_bracket(&s[end..]);
        end = s.len() - rest_opt.len();
        if let Some((_, after_w)) = read_balanced_braces(&s, end) {
            end = after_w;
        }
        s.replace_range(pos..end, " ");
    }
    // Strip `\fontsize{a}{b}` and `\vspace*{...}` / `\vspace{...}`
    for cmd in [
        "\\fontsize",
        "\\vspace*",
        "\\vspace",
        "\\hspace*",
        "\\hspace",
    ] {
        while let Some(pos) = s.find(cmd) {
            let mut end = pos + cmd.len();
            let n_args = if cmd == "\\fontsize" { 2 } else { 1 };
            for _ in 0..n_args {
                let ws = s[end..].len() - s[end..].trim_start().len();
                if let Some((_, after)) = read_balanced_braces(&s, end + ws) {
                    end = after;
                }
            }
            s.replace_range(pos..end, " ");
        }
    }
    // Replace `\rule[lift]{width}{height}` with a clean typographic signature line
    while let Some(pos) = s.find("\\rule") {
        let after_cmd = &s[pos + "\\rule".len()..];
        if !matches!(after_cmd.as_bytes().first(), Some(b'{' | b'[')) {
            break;
        }
        let rest_opt = strip_leading_opt_bracket(after_cmd);
        let p1 = s.len() - rest_opt.len();
        if let Some((_, a1)) = read_balanced_braces(&s, p1) {
            let ws = s[a1..].len() - s[a1..].trim_start().len();
            if let Some((_, a2)) = read_balanced_braces(&s, a1 + ws) {
                s.replace_range(pos..a2, "________");
                continue;
            }
        }
        break;
    }
    for wrapper in [
        "\\begin{titlepage}",
        "\\end{titlepage}",
        "\\begin{center}",
        "\\end{center}",
        "\\begin{flushright}",
        "\\end{flushright}",
        "\\begin{flushleft}",
        "\\end{flushleft}",
        "\\end{minipage}",
        "\\begin{landscape}",
        "\\end{landscape}}",
        "\\end{landscape}",
        "\\afterpage{",
        "\\centering",
        "\\raggedright",
        "\\raggedleft",
        "\\selectfont",
        "\\clearpage",
        "\\newpage",
        "\\large",
        "\\Large",
        "\\normalsize",
        "\\small",
        "\\footnotesize",
        "\\scriptsize",
        "\\tiny",
        "\\noindent",
    ] {
        s = s.replace(wrapper, "");
    }
    s = replace_macro_boundary(&s, "\\par", " ");
    // Strip `\\[dim]` optional line-break spacing (e.g. `\\[0.6cm]`)
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find("\\\\[") {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        out.push(' ');
        let rest = strip_leading_opt_bracket(&s[start + 2..]);
        pos = s.len() - rest.len();
    }
    out.push_str(&s[pos..]);
    out
}

/// Wraps any bare inline `\begin{<math_env>}...\end{<math_env>}` (outside `$...$`) in `$...$`
/// so downstream Markdown inline parsing converts it to native OOXML `<m:oMath>` instead of
/// leaking raw `\begin{...}` / `\end{...}` into Word prose.
fn wrap_bare_inline_math_envs(input: &str) -> String {
    if !input.contains("\\begin{") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 8);
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("\\begin{") {
        let start = pos + rel;
        let Some(env) = extract_env_name(&input[start..]) else {
            out.push_str(&input[pos..start + 7]);
            pos = start + 7;
            continue;
        };
        if !is_display_math_env(env) {
            out.push_str(&input[pos..start + 7]);
            pos = start + 7;
            continue;
        }
        let end_tok = format!("\\end{{{env}}}");
        let after_begin = start + "\\begin{".len() + env.len() + 1;
        if let Some(end_rel) = input[after_begin..].find(&end_tok) {
            let end_after = after_begin + end_rel + end_tok.len();
            out.push_str(&input[pos..start]);
            out.push('$');
            out.push_str(&input[start..end_after].replace('\n', " "));
            out.push('$');
            pos = end_after;
        } else {
            out.push_str(&input[pos..after_begin]);
            pos = after_begin;
        }
    }
    out.push_str(&input[pos..]);
    out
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

fn format_image_src_with_hints(path: &str, page: Option<usize>, whint: Option<&str>) -> String {
    let mut frags: Vec<String> = Vec::new();
    if let Some(n) = page.filter(|&n| n > 1) {
        frags.push(format!("page={n}"));
    }
    if let Some(w) = whint {
        frags.push(w.to_string());
    }
    if frags.is_empty() {
        path.to_string()
    } else {
        format!("{path}#{}", frags.join("&"))
    }
}

fn parse_includegraphics_width_hint(val: &str) -> Option<String> {
    let v = val.trim();
    for rel_cmd in ["\\textwidth", "\\linewidth", "\\columnwidth"] {
        if let Some(num_s) = v.strip_suffix(rel_cmd) {
            let f = if num_s.trim().is_empty() {
                1.0
            } else {
                num_s.trim().parse::<f64>().ok()?
            };
            if f.is_finite() && (0.05..=1.2).contains(&f) {
                return Some(format!("wfrac={f:.3}"));
            }
        }
    }
    let (num_s, mult_in) = if let Some(n) = v.strip_suffix("cm") {
        (n, 1.0 / 2.54)
    } else if let Some(n) = v.strip_suffix("mm") {
        (n, 1.0 / 25.4)
    } else if let Some(n) = v.strip_suffix("in") {
        (n, 1.0)
    } else {
        (v.strip_suffix("pt")?, 1.0 / 72.27)
    };
    let n = num_s.trim().parse::<f64>().ok()?;
    let inches = n * mult_in;
    if inches.is_finite() && (0.3..=11.0).contains(&inches) {
        return Some(format!("win={inches:.3}"));
    }
    None
}

fn extract_includegraphics_spec(chunk: &str) -> Option<(String, Option<usize>, Option<String>)> {
    let pos = chunk.find("\\includegraphics")?;
    let after = &chunk[pos + "\\includegraphics".len()..];
    let trimmed_after = after.trim_start();
    let mut page_num: Option<usize> = None;
    let mut width_hint: Option<String> = None;
    let after_opt = if let Some(rest) = trimmed_after.strip_prefix('[') {
        let mut depth = 1usize;
        let mut end_idx = None;
        for (idx, ch) in rest.char_indices() {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
                if depth == 0 {
                    end_idx = Some(idx);
                    break;
                }
            }
        }
        if let Some(ei) = end_idx {
            let opt_str = &rest[..ei];
            for item in opt_str.split(',') {
                if let Some((k, v)) = item.split_once('=') {
                    let key = k.trim();
                    if key.eq_ignore_ascii_case("page") {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            if n >= 1 {
                                page_num = Some(n);
                            }
                        }
                    } else if key.eq_ignore_ascii_case("width") {
                        width_hint = parse_includegraphics_width_hint(v);
                    }
                }
            }
            rest[ei + 1..].trim_start()
        } else {
            strip_leading_opt_bracket(after)
        }
    } else {
        trimmed_after
    };
    read_balanced_braces(after_opt, 0).map(|(p, _)| (p.trim().to_string(), page_num, width_hint))
}

/// Partitions a front-matter LaTeX chunk into individually replicated front-matter sections
/// (`00a_Title_Page`, `00b_Declaration`, `00c_Publications_and_Presentations`, `00d_Abstract`,
/// `00e_Acknowledgements`, `00f_Table_of_Contents`, `00g_List_of_Figures`, `00h_List_of_Tables`,
/// `00i_Nomenclature`, etc.) in exact Overleaf document order.
fn partition_frontmatter_subparts(
    front_latex: &str,
    proj_title: &str,
    proj_author: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> Vec<OverleafPart> {
    let mut raw_sections: Vec<(String, String, bool)> = Vec::new();
    let lines: Vec<&str> = front_latex.lines().collect();
    let mut i = 0usize;

    let mut cur_title: Option<String> = None;
    let mut cur_buf = String::new();
    let mut cur_is_titlepage = false;

    let flush_sec = |title: &mut Option<String>,
                     buf: &mut String,
                     is_tp: &mut bool,
                     out: &mut Vec<(String, String, bool)>| {
        if let Some(t) = title.take() {
            if !buf.trim().is_empty() {
                out.push((t, std::mem::take(buf), *is_tp));
            } else {
                buf.clear();
            }
            *is_tp = false;
        }
    };

    while i < lines.len() {
        let raw_line = lines[i];
        let trimmed = strip_tex_comment(raw_line).trim().to_string();

        if trimmed.starts_with("\\begin{titlepage}") {
            flush_sec(
                &mut cur_title,
                &mut cur_buf,
                &mut cur_is_titlepage,
                &mut raw_sections,
            );
            let mut tp_buf = String::new();
            while i < lines.len() {
                tp_buf.push_str(lines[i]);
                tp_buf.push('\n');
                if strip_tex_comment(lines[i])
                    .trim()
                    .contains("\\end{titlepage}")
                {
                    i += 1;
                    break;
                }
                i += 1;
            }
            raw_sections.push(("Title Page".to_string(), tp_buf, true));
            continue;
        }

        if let Some(after_ch) = trimmed.strip_prefix("\\chapter*") {
            let after_opt = strip_leading_opt_bracket(after_ch);
            if let Some((t_raw, _)) = read_balanced_braces(after_opt, 0) {
                flush_sec(
                    &mut cur_title,
                    &mut cur_buf,
                    &mut cur_is_titlepage,
                    &mut raw_sections,
                );
                let clean_t = clean_latex_plain(&t_raw);
                cur_title = Some(if clean_t.is_empty() {
                    "Front Matter Section".to_string()
                } else {
                    clean_t
                });
                cur_buf.push_str(raw_line);
                cur_buf.push('\n');
                i += 1;
                continue;
            }
        }

        if trimmed == "\\tableofcontents" {
            flush_sec(
                &mut cur_title,
                &mut cur_buf,
                &mut cur_is_titlepage,
                &mut raw_sections,
            );
            raw_sections.push((
                "Table of Contents".to_string(),
                "\\tableofcontents\n".to_string(),
                false,
            ));
            i += 1;
            continue;
        }
        if trimmed == "\\listoffigures" {
            flush_sec(
                &mut cur_title,
                &mut cur_buf,
                &mut cur_is_titlepage,
                &mut raw_sections,
            );
            raw_sections.push((
                "List of Figures".to_string(),
                "\\listoffigures\n".to_string(),
                false,
            ));
            i += 1;
            continue;
        }
        if trimmed == "\\listoftables" {
            flush_sec(
                &mut cur_title,
                &mut cur_buf,
                &mut cur_is_titlepage,
                &mut raw_sections,
            );
            raw_sections.push((
                "List of Tables".to_string(),
                "\\listoftables\n".to_string(),
                false,
            ));
            i += 1;
            continue;
        }

        if trimmed.starts_with("\\printnomenclature")
            || (trimmed.starts_with("\\renewcommand{\\nomname}")
                && cur_title.as_deref() != Some("Nomenclature"))
        {
            if cur_title.as_deref() != Some("Nomenclature") {
                flush_sec(
                    &mut cur_title,
                    &mut cur_buf,
                    &mut cur_is_titlepage,
                    &mut raw_sections,
                );
                cur_title = Some("Nomenclature".to_string());
            }
            cur_buf.push_str(raw_line);
            cur_buf.push('\n');
            i += 1;
            continue;
        }

        if cur_title.is_some() {
            cur_buf.push_str(raw_line);
            cur_buf.push('\n');
        }
        i += 1;
    }
    flush_sec(
        &mut cur_title,
        &mut cur_buf,
        &mut cur_is_titlepage,
        &mut raw_sections,
    );

    let mut parts = Vec::new();
    for (idx, (sec_title, sec_tex, is_tp)) in raw_sections.into_iter().enumerate() {
        let mut doc = latex_chunk_to_document(
            &sec_tex,
            if is_tp && !proj_title.is_empty() {
                proj_title
            } else {
                &sec_title
            },
            proj_author,
            bib_map,
            label_map,
            None,
        );
        if doc.blocks.is_empty() {
            continue;
        }
        doc.blocks.insert(
            0,
            Block::SectionBreak(SectionDirective {
                orientation: Some(SectionOrientation::Portrait),
                page_number: Some(if is_tp {
                    PageNumberFormat::None
                } else {
                    PageNumberFormat::LowerRoman
                }),
                page_start: Some(1),
                different_first_page: is_tp,
            }),
        );
        let letter = (b'a' + (idx as u8 % 26)) as char;
        let slug_tail: String = sec_title
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
            .split('_')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("_");
        let slug = format!("00{letter}_{slug_tail}");
        parts.push(OverleafPart {
            slug,
            title: sec_title,
            kind: OverleafPartKind::FrontMatter,
            source_files: Vec::new(),
            latex: sec_tex,
            document: doc,
        });
    }
    parts
}

fn collect_nomenclature_entries(
    tex: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = tex[pos..].find("\\nomenclature") {
        let start = pos + rel + "\\nomenclature".len();
        let after_opt = strip_leading_opt_bracket(&tex[start..]);
        let opt_consumed = tex[start..].len() - after_opt.len();
        if let Some((sym_raw, after_sym)) = read_balanced_braces(after_opt, 0) {
            let rem = after_opt[after_sym..].trim_start();
            let ws = after_opt[after_sym..].len() - rem.len();
            if let Some((desc_raw, after_desc)) = read_balanced_braces(rem, 0) {
                let sym = clean_table_cell_text(&sym_raw, bib_map, label_map);
                let desc = clean_table_cell_text(&desc_raw, bib_map, label_map);
                if !sym.is_empty() && !desc.is_empty() {
                    entries.push((sym, desc));
                }
                pos = start + opt_consumed + after_sym + ws + after_desc;
                continue;
            }
        }
        pos = start;
    }
    entries.sort_by(|a, b| {
        a.0.to_ascii_lowercase()
            .cmp(&b.0.to_ascii_lowercase())
            .then_with(|| a.0.cmp(&b.0))
    });
    entries.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0) && a.1 == b.1);
    entries
}

fn rasterize_pdf_page_to_png(pdf_bytes: &[u8], page_num: usize, dpi: u32) -> Option<Vec<u8>> {
    static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let uid = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("heyho_pdf_img_{}_{uid}", std::process::id()));
    fs::create_dir_all(&tmp_dir).ok()?;
    let _guard = TempDirGuard(tmp_dir.clone());
    let in_pdf = tmp_dir.join("in.pdf");
    let out_png = tmp_dir.join("out.png");
    fs::write(&in_pdf, pdf_bytes).ok()?;

    let page_s = page_num.max(1).to_string();
    let gs_bin = if cfg!(windows) { "gswin64c" } else { "gs" };
    let gs_ok = std::process::Command::new(gs_bin)
        .args([
            "-q",
            "-dNOPAUSE",
            "-dBATCH",
            "-dSAFER",
            "-sDEVICE=png16m",
            &format!("-r{dpi}"),
            &format!("-dFirstPage={page_s}"),
            &format!("-dLastPage={page_s}"),
            &format!("-sOutputFile={}", out_png.display()),
        ])
        .arg(&in_pdf)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if gs_ok {
        if let Ok(bytes) = fs::read(&out_png) {
            if bytes.len() > 64 {
                return Some(bytes);
            }
        }
    }

    let out_prefix = tmp_dir.join("pdftoppm_out");
    let ppm_ok = std::process::Command::new("pdftoppm")
        .args([
            "-png",
            "-r",
            &dpi.to_string(),
            "-f",
            &page_s,
            "-l",
            &page_s,
            "-singlefile",
        ])
        .arg(&in_pdf)
        .arg(&out_prefix)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ppm_ok {
        let ppm_png = tmp_dir.join("pdftoppm_out.png");
        if let Ok(bytes) = fs::read(&ppm_png) {
            if bytes.len() > 64 {
                return Some(bytes);
            }
        }
    }
    None
}

fn convert_pdf_page_to_svg(pdf_bytes: &[u8], page_num: usize) -> Option<String> {
    static NEXT_SVG_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let uid = NEXT_SVG_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!("heyho_pdf_svg_{}_{uid}", std::process::id()));
    fs::create_dir_all(&tmp_dir).ok()?;
    let _guard = TempDirGuard(tmp_dir.clone());
    let in_pdf = tmp_dir.join("in.pdf");
    let out_svg = tmp_dir.join("out.svg");
    fs::write(&in_pdf, pdf_bytes).ok()?;
    let page_s = page_num.max(1).to_string();

    let attempts: &[(&str, Vec<String>)] = &[
        (
            "pdftocairo",
            vec![
                "-svg".into(),
                "-f".into(),
                page_s.clone(),
                "-l".into(),
                page_s.clone(),
                in_pdf.display().to_string(),
                out_svg.display().to_string(),
            ],
        ),
        (
            "pdf2svg",
            vec![
                in_pdf.display().to_string(),
                out_svg.display().to_string(),
                page_s.clone(),
            ],
        ),
        (
            "mutool",
            vec![
                "draw".into(),
                "-F".into(),
                "svg".into(),
                "-o".into(),
                out_svg.display().to_string(),
                in_pdf.display().to_string(),
                page_s,
            ],
        ),
    ];

    for (bin, args) in attempts {
        let ok = std::process::Command::new(bin)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            if let Ok(svg_text) = fs::read_to_string(&out_svg) {
                if svg_text.len() > 64 && svg_text.contains("<svg") {
                    return Some(svg_text);
                }
            }
        }
    }
    None
}

type ImageHydrationEntry = (Option<String>, Option<String>);
type ImageHydrationCache = HashMap<(String, usize), ImageHydrationEntry>;

fn resolve_source_image_asset(
    src: &ProjectSource<'_>,
    raw_src: &str,
    cache: &mut ImageHydrationCache,
    render_dpi: u32,
) -> Option<ImageHydrationEntry> {
    if raw_src.is_empty() || raw_src.starts_with("data:") {
        return None;
    }
    let (base_raw, frag_str) = raw_src
        .split_once('#')
        .map_or((raw_src.trim(), ""), |(p, f)| (p.trim(), f.trim()));
    let mut page_num = 1usize;
    let mut width_param = String::new();
    for tok in frag_str.split('&') {
        if let Some(pg) = tok.strip_prefix("page=") {
            page_num = pg.trim().parse::<usize>().ok().unwrap_or(1).max(1);
        } else if tok.starts_with("wfrac=") || tok.starts_with("win=") {
            width_param = format!(";{tok}");
        }
    }
    let clean = base_raw.trim_start_matches("./");
    let has_ext = Path::new(clean).extension().is_some();
    let mut candidates: Vec<String> = Vec::new();
    if has_ext {
        candidates.push(clean.to_string());
    }
    let stem_no_ext = if has_ext {
        let ext_len = Path::new(clean)
            .extension()
            .and_then(|e| e.to_str())
            .map_or(0, |e| e.len() + 1);
        &clean[..clean.len().saturating_sub(ext_len)]
    } else {
        clean
    };
    for ext in ["pdf", "png", "jpg", "jpeg", "svg"] {
        let cand = format!("{stem_no_ext}.{ext}");
        if !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }

    let chosen = candidates.into_iter().find(|c| src.exists(c))?;
    let cache_key = (chosen.clone(), page_num);
    let base_resolved = if let Some(hit) = cache.get(&cache_key) {
        hit.clone()
    } else {
        let bytes = src.read_bytes(&chosen).ok()?;
        let ext = Path::new(&chosen)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let res = match ext.as_str() {
            "png" => (
                Some(format!(
                    "data:image/png;base64,{}",
                    crate::docx::base64_encode(&bytes)
                )),
                None,
            ),
            "jpg" | "jpeg" => (
                Some(format!(
                    "data:image/jpeg;base64,{}",
                    crate::docx::base64_encode(&bytes)
                )),
                None,
            ),
            "svg" => {
                let svg_str = String::from_utf8_lossy(&bytes).into_owned();
                let sib_png = format!("{stem_no_ext}.png");
                let png_uri = src
                    .read_bytes(&sib_png)
                    .ok()
                    .map(|pb| format!("data:image/png;base64,{}", crate::docx::base64_encode(&pb)));
                (png_uri, Some(svg_str))
            }
            "pdf" => {
                let svg_opt = convert_pdf_page_to_svg(&bytes, page_num);
                if let Some(png_bytes) = rasterize_pdf_page_to_png(&bytes, page_num, render_dpi) {
                    (
                        Some(format!(
                            "data:image/png;base64,{}",
                            crate::docx::base64_encode(&png_bytes)
                        )),
                        svg_opt,
                    )
                } else {
                    let sib_png = format!("{stem_no_ext}.png");
                    let png_uri = src.read_bytes(&sib_png).ok().map(|pb| {
                        format!("data:image/png;base64,{}", crate::docx::base64_encode(&pb))
                    });
                    (png_uri, svg_opt)
                }
            }
            _ => (None, None),
        };
        cache.insert(cache_key, res.clone());
        res
    };

    if width_param.is_empty() {
        Some(base_resolved)
    } else {
        let with_w = base_resolved
            .0
            .map(|uri| uri.replacen(";base64,", &format!("{width_param};base64,"), 1));
        Some((with_w, base_resolved.1))
    }
}

fn hydrate_document_images(
    src: &ProjectSource<'_>,
    doc: &mut Document,
    cache: &mut ImageHydrationCache,
    render_dpi: u32,
) {
    for block in &mut doc.blocks {
        if let Block::Image {
            src: img_src,
            svg_data,
            ..
        } = block
        {
            if svg_data.is_some() || img_src.starts_with("data:") {
                continue;
            }
            if let Some((data_uri, svg_opt)) =
                resolve_source_image_asset(src, img_src, cache, render_dpi)
            {
                if let Some(uri) = data_uri {
                    *img_src = uri;
                }
                if let Some(svg) = svg_opt {
                    *svg_data = Some(svg);
                }
            }
        }
    }
}

fn hydrate_project_images(
    src: &ProjectSource<'_>,
    parts: &mut [OverleafPart],
    frontmatter_parts: &mut [OverleafPart],
    full_doc: &mut Document,
    render_dpi: u32,
) {
    let mut cache: ImageHydrationCache = HashMap::new();
    hydrate_document_images(src, full_doc, &mut cache, render_dpi);
    for part in parts {
        hydrate_document_images(src, &mut part.document, &mut cache, render_dpi);
    }
    for fm_part in frontmatter_parts {
        hydrate_document_images(src, &mut fm_part.document, &mut cache, render_dpi);
    }
}

fn parse_tex_len_dxa(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    let (num_s, mult) = if let Some(v) = s.strip_suffix("cm") {
        (v, 566.929_133_858)
    } else if let Some(v) = s.strip_suffix("mm") {
        (v, 56.692_913_386)
    } else if let Some(v) = s.strip_suffix("in") {
        (v, 1440.0)
    } else {
        let v = s.strip_suffix("pt")?;
        (v, 20.0)
    };
    let n: f64 = num_s.trim().parse().ok()?;
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    Some((n * mult).round().clamp(360.0, 3600.0) as u32)
}

fn extract_overleaf_layout_metadata(preamble: &str) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    let mut top = 1440u32;
    let mut right = 1273u32;
    let mut bottom = 1440u32;
    let mut left = 1273u32;
    let mut found_geo = false;
    for line in preamble.lines() {
        let clean = strip_tex_comment(line);
        let opts_str = if let Some(pos) = clean.find("{geometry}") {
            clean[..pos].rfind('[').and_then(|lb| {
                clean[lb + 1..pos]
                    .find(']')
                    .map(|rb| &clean[lb + 1..lb + 1 + rb])
            })
        } else if let Some(pos) = clean.find("\\geometry{") {
            read_balanced_braces(clean, pos + "\\geometry".len()).map(|(s, _)| {
                // leaked temporary not needed; parse below directly
                let _ = s;
                ""
            })
        } else {
            None
        };
        let geo_owned: Option<String> = if let Some(o) = opts_str {
            if !o.is_empty() {
                Some(o.to_string())
            } else if let Some(pos) = clean.find("\\geometry{") {
                read_balanced_braces(clean, pos + "\\geometry".len()).map(|(s, _)| s)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(opts) = geo_owned {
            for kv in opts.split(',') {
                if let Some((k, v)) = kv.split_once('=') {
                    if let Some(dxa) = parse_tex_len_dxa(v) {
                        match k.trim().to_ascii_lowercase().as_str() {
                            "top" | "tmargin" => {
                                top = dxa;
                                found_geo = true;
                            }
                            "bottom" | "bmargin" => {
                                bottom = dxa;
                                found_geo = true;
                            }
                            "left" | "lmargin" | "inner" => {
                                left = dxa;
                                found_geo = true;
                            }
                            "right" | "rmargin" | "outer" => {
                                right = dxa;
                                found_geo = true;
                            }
                            "margin" => {
                                top = dxa;
                                right = dxa;
                                bottom = dxa;
                                left = dxa;
                                found_geo = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if clean.contains("\\onehalfspacing") {
            meta.insert("overleaf.line_spacing_twips".into(), "360".into());
        } else if clean.contains("\\doublespacing") {
            meta.insert("overleaf.line_spacing_twips".into(), "480".into());
        } else if let Some(pos) = clean.find("\\setstretch{") {
            if let Some((val, _)) = read_balanced_braces(clean, pos + "\\setstretch".len()) {
                if let Ok(mult) = val.trim().parse::<f64>() {
                    if mult.is_finite() && (1.0..=2.5).contains(&mult) {
                        meta.insert(
                            "overleaf.line_spacing_twips".into(),
                            format!("{}", (mult * 240.0).round() as u32),
                        );
                    }
                }
            }
        }
    }
    if found_geo {
        meta.insert(
            "overleaf.margins_dxa".into(),
            format!("{top},{right},{bottom},{left}"),
        );
    }
    meta
}

fn extract_table_trailing_note(
    env_buf: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> Option<String> {
    let mut after_pos: Option<usize> = None;
    for marker in [
        "\\end{tabularx}",
        "\\end{xltabular}",
        "\\end{longtable}",
        "\\end{tabular}",
    ] {
        if let Some(p) = env_buf.rfind(marker) {
            let end_p = p + marker.len();
            after_pos = Some(after_pos.map_or(end_p, |cur| cur.max(end_p)));
        }
    }
    let tail = &env_buf[after_pos?..];
    let inner = if let Some(mp) = tail.find("\\begin{minipage}") {
        let after_m = &tail[mp + "\\begin{minipage}".len()..];
        let after_opt = strip_leading_opt_bracket(after_m);
        let body_start = read_balanced_braces(after_opt, 0)
            .map(|(_, after_b)| &after_opt[after_b..])
            .unwrap_or(after_opt);
        body_start
            .find("\\end{minipage}")
            .map(|e| &body_start[..e])
            .unwrap_or(body_start)
    } else {
        let tp = tail.find("\\begin{tablenotes}")?;
        let after_t = &tail[tp + "\\begin{tablenotes}".len()..];
        after_t
            .find("\\end{tablenotes}")
            .map(|e| &after_t[..e])
            .unwrap_or(after_t)
    };
    let cleaned = clean_table_cell_text(inner, bib_map, label_map);
    let trimmed = cleaned.trim();
    if trimmed.len() >= 12 {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn extract_caption_short_and_full(
    chunk: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> (Option<String>, Option<String>) {
    // Find genuine `\caption` (skipping `\captionsetup`, `\captionof`, etc. where next char is a letter!)
    let mut search_from = 0usize;
    let mut found_pos = None;
    while let Some(rel) = chunk[search_from..].find("\\caption") {
        let abs = search_from + rel;
        let after_idx = abs + "\\caption".len();
        let next_b = chunk.as_bytes().get(after_idx).copied();
        if !matches!(next_b, Some(b) if b.is_ascii_alphabetic()) {
            found_pos = Some(abs);
            break;
        }
        search_from = after_idx;
    }
    let Some(pos) = found_pos else {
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
            short = Some(clean_table_cell_text(raw_short, bib_map, label_map));
            rest = after_lb[e + 1..].trim_start();
        }
    }
    let full =
        read_balanced_braces(rest, 0).map(|(f, _)| clean_table_cell_text(&f, bib_map, label_map));
    (short, full)
}

#[derive(Clone, Debug)]
struct ParsedCell {
    text: String,
    col_span: usize,
    row_span: i32,
}

fn parse_rich_latex_table_with_notes(
    env_buf: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> Option<(Table, Vec<String>)> {
    let (raw_short, caption) = extract_caption_short_and_full(env_buf, bib_map, label_map);
    let short_caption = if raw_short.is_some() || caption.is_some() {
        Some(derive_short_caption(
            raw_short.as_deref(),
            caption.as_deref(),
            "Table",
        ))
    } else {
        None
    };

    // Locate inner tabular/longtable/tabularx/xltabular body (unwrapping \resizebox/\adjustbox)
    let body_slice = extract_tabular_body(env_buf).unwrap_or(env_buf);

    // Track longtable/xltabular repeated head/foot zones so continuation headers are NOT duplicated,
    // while capturing genuine footnote `\multicolumn` rows inside `\endfoot..\endlastfoot` or after `\bottomrule`.
    enum LtZone {
        Normal,
        SkipRepeatedHead,
        SkipFoot,
        LastFoot,
    }
    let mut lt_zone = LtZone::Normal;
    let mut saw_bottomrule = false;
    let mut parsed_rows: Vec<(Vec<String>, Vec<TableCellSpan>)> = Vec::new();
    let mut table_footnotes: Vec<String> = Vec::new();
    let mut pending_vmerge: Vec<usize> = Vec::new();
    let mut header_row_count: Option<usize> = None;
    let mut row_accum = String::new();
    let mut row_accum_highlighted = false;

    let mut push_footnote_row = |raw_fn: &str| {
        let stripped = strip_leading_table_rules(raw_fn, &mut None, 0)
            .trim()
            .trim_end_matches("\\\\")
            .trim();
        if stripped.is_empty() {
            return;
        }
        let lower = stripped.to_ascii_lowercase();
        if lower.contains("continued on next") || lower.contains("continued from previous") {
            return;
        }
        let body = if let Some((_, inner)) = parse_multicolumn_cell(stripped) {
            inner
        } else {
            stripped.to_string()
        };
        let cleaned = clean_table_cell_text(&body, bib_map, label_map);
        let ct = cleaned.trim();
        if !ct.is_empty() && !table_footnotes.iter().any(|existing| existing == ct) {
            table_footnotes.push(ct.to_string());
        }
    };

    for raw_line in body_slice.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        if t == "\\endfirsthead" || t.starts_with("\\endfirsthead") {
            if header_row_count.is_none() && !parsed_rows.is_empty() {
                header_row_count = Some(parsed_rows.len());
            }
            lt_zone = LtZone::SkipRepeatedHead;
            row_accum.clear();
            continue;
        }
        if t == "\\endhead" || t.starts_with("\\endhead") {
            lt_zone = LtZone::SkipFoot;
            row_accum.clear();
            continue;
        }
        if t == "\\endfoot" || t.starts_with("\\endfoot") {
            lt_zone = if body_slice.contains("\\endlastfoot") {
                LtZone::LastFoot
            } else {
                LtZone::Normal
            };
            row_accum.clear();
            continue;
        }
        if t == "\\endlastfoot" || t.starts_with("\\endlastfoot") {
            if !row_accum.trim().is_empty() {
                push_footnote_row(&row_accum);
            }
            lt_zone = LtZone::Normal;
            saw_bottomrule = false;
            row_accum.clear();
            continue;
        }

        match lt_zone {
            LtZone::SkipRepeatedHead => continue,
            LtZone::SkipFoot => {
                if body_slice.contains("\\endlastfoot") || body_slice.contains("\\endfoot") {
                    continue;
                }
                lt_zone = LtZone::Normal;
            }
            LtZone::LastFoot => {
                if matches!(t, "\\toprule" | "\\midrule" | "\\bottomrule" | "\\hline") {
                    continue;
                }
                if !row_accum.is_empty() {
                    row_accum.push(' ');
                }
                row_accum.push_str(t);
                while let Some((row_text, rest)) = split_first_unnested_row_break(&row_accum) {
                    push_footnote_row(row_text);
                    row_accum = strip_leading_opt_bracket(rest).trim().to_string();
                }
                continue;
            }
            LtZone::Normal => {}
        }

        if t == "\\midrule" {
            if header_row_count.is_none() && !parsed_rows.is_empty() {
                header_row_count = Some(parsed_rows.len());
            }
            continue;
        }
        if t == "\\bottomrule" {
            saw_bottomrule = true;
            continue;
        }

        if matches!(t, "\\toprule" | "\\hline")
            || t.starts_with("\\caption")
            || t.starts_with("\\label{")
            || t.starts_with("\\cmidrule")
            || t.starts_with("\\addlinespace")
            || t.starts_with("\\tabcolsep")
            || t.starts_with("\\arraystretch")
            || (t.starts_with("\\multicolumn") && t.to_ascii_lowercase().contains("continued"))
        {
            continue;
        }

        if t.starts_with("\\rowcolor") {
            row_accum_highlighted = true;
        }
        let cleaned_line = strip_leading_table_rules(t, &mut header_row_count, parsed_rows.len());
        if t.starts_with("\\bottomrule") {
            saw_bottomrule = true;
        }
        if cleaned_line.is_empty() {
            continue;
        }

        if !row_accum.is_empty() {
            row_accum.push(' ');
        }
        row_accum.push_str(cleaned_line);

        while let Some((row_text, rest)) = split_first_unnested_row_break(&row_accum) {
            let had_bottom = row_text.trim_start().starts_with("\\bottomrule");
            if had_bottom {
                saw_bottomrule = true;
            }
            let row_highlighted =
                row_accum_highlighted || row_text.trim_start().starts_with("\\rowcolor");
            row_accum_highlighted = false;
            let trimmed_row = strip_leading_table_rules(
                row_text.trim(),
                &mut header_row_count,
                parsed_rows.len(),
            );
            if !trimmed_row.is_empty()
                && !trimmed_row.starts_with("\\caption")
                && !trimmed_row.starts_with("\\label{")
                && !trimmed_row
                    .to_ascii_lowercase()
                    .contains("continued on next")
                && !trimmed_row
                    .to_ascii_lowercase()
                    .contains("continued from previous")
            {
                if saw_bottomrule && trimmed_row.starts_with("\\multicolumn{") {
                    push_footnote_row(trimmed_row);
                } else {
                    push_parsed_table_row(
                        trimmed_row,
                        row_highlighted,
                        bib_map,
                        label_map,
                        &mut parsed_rows,
                        &mut pending_vmerge,
                    );
                }
            }
            let next_rest = strip_leading_opt_bracket(rest).trim().to_string();
            if next_rest.starts_with("\\rowcolor") {
                row_accum_highlighted = true;
            }
            row_accum = next_rest;
        }
    }

    let trailing_highlighted =
        row_accum_highlighted || row_accum.trim_start().starts_with("\\rowcolor");
    let trailing = strip_leading_table_rules(
        row_accum
            .trim()
            .trim_end_matches("\\bottomrule")
            .trim_end_matches("\\hline")
            .trim(),
        &mut header_row_count,
        parsed_rows.len(),
    );
    if !trailing.is_empty() && (trailing.contains('&') || trailing.contains("\\multicolumn")) {
        if saw_bottomrule && trailing.starts_with("\\multicolumn{") {
            push_footnote_row(trailing);
        } else {
            push_parsed_table_row(
                trailing,
                trailing_highlighted,
                bib_map,
                label_map,
                &mut parsed_rows,
                &mut pending_vmerge,
            );
        }
    }

    if parsed_rows.is_empty() {
        return None;
    }

    let hdr_cnt = header_row_count
        .unwrap_or(1)
        .clamp(1, parsed_rows.len().min(3));
    let mut header_block: Vec<(Vec<String>, Vec<TableCellSpan>)> =
        parsed_rows.drain(0..hdr_cnt).collect();
    let (headers, header_spans) = header_block.pop().unwrap_or_default();
    let super_headers = header_block;

    let mut rows = Vec::with_capacity(parsed_rows.len());
    let mut row_spans = Vec::with_capacity(parsed_rows.len());
    for (cells, spans) in parsed_rows {
        rows.push(cells);
        row_spans.push(spans);
    }

    Some((
        Table {
            headers,
            rows,
            caption,
            short_caption,
            header_spans,
            row_spans,
            super_headers,
        },
        table_footnotes,
    ))
}

fn strip_leading_table_rules<'a>(
    mut line: &'a str,
    header_row_count: &mut Option<usize>,
    cur_rows: usize,
) -> &'a str {
    loop {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("\\toprule") {
            line = rest;
        } else if let Some(rest) = t.strip_prefix("\\midrule") {
            if header_row_count.is_none() && cur_rows > 0 {
                *header_row_count = Some(cur_rows);
            }
            line = rest;
        } else if let Some(rest) = t.strip_prefix("\\bottomrule") {
            line = rest;
        } else if let Some(rest) = t.strip_prefix("\\hline") {
            line = rest;
        } else if let Some(rest) = t.strip_prefix("\\rowcolor") {
            let after_opt = strip_leading_opt_bracket(rest);
            if let Some((_, end)) = read_balanced_braces(after_opt.trim_start(), 0) {
                line = &after_opt.trim_start()[end..];
            } else {
                line = rest;
            }
        } else if let Some(rest) = t.strip_prefix("\\cmidrule") {
            let after_paren = if let Some(r) = rest.trim_start().strip_prefix('(') {
                r.find(')').map(|p| &r[p + 1..]).unwrap_or(r)
            } else {
                rest
            };
            if let Some((_, end)) = read_balanced_braces(after_paren.trim_start(), 0) {
                line = &after_paren.trim_start()[end..];
            } else {
                line = rest;
            }
        } else {
            return t;
        }
    }
}

/// Splits the first `\\` row terminator occurring at brace depth 0 (so `\\` inside `\makecell{A \\ B}`
/// is never mistaken for an end-of-row!).
fn split_first_unnested_row_break(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'\\' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    if depth == 0 {
                        let after = if bytes.get(i + 2) == Some(&b'*') {
                            i + 3
                        } else {
                            i + 2
                        };
                        return Some((&s[..i], &s[after..]));
                    }
                    i += 2;
                    continue;
                } else if i + 1 < bytes.len() && (bytes[i + 1] == b'{' || bytes[i + 1] == b'}') {
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn push_parsed_table_row(
    row_str: &str,
    is_highlighted: bool,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
    parsed_rows: &mut Vec<(Vec<String>, Vec<TableCellSpan>)>,
    pending_vmerge: &mut Vec<usize>,
) {
    let raw_cells = split_unescaped_amp(row_str);
    let parsed: Vec<ParsedCell> = raw_cells
        .into_iter()
        .map(|raw| parse_latex_table_cell(raw.trim(), bib_map, label_map))
        .collect();
    let visual_cols: usize = parsed.iter().map(|c| c.col_span.max(1)).sum();
    if visual_cols < 2 && parsed.len() < 2 {
        return;
    }
    if pending_vmerge.len() < visual_cols {
        pending_vmerge.resize(visual_cols, 0);
    }

    let mut texts = Vec::with_capacity(parsed.len());
    let mut spans = Vec::with_capacity(parsed.len());
    let mut grid_col = 0usize;

    for cell in parsed {
        let cs = cell.col_span.max(1);
        if pending_vmerge.len() < grid_col + cs {
            pending_vmerge.resize(grid_col + cs, 0);
        }

        let v_merge = if cell.row_span > 1 {
            let rem = (cell.row_span - 1) as usize;
            for item in &mut pending_vmerge[grid_col..grid_col + cs] {
                *item = rem;
            }
            VerticalMerge::Restart
        } else if cell.row_span < -1 {
            let back = (-cell.row_span - 1) as usize;
            if back <= parsed_rows.len() {
                let top_idx = parsed_rows.len() - back;
                if let Some((top_texts, top_spans)) = parsed_rows.get_mut(top_idx) {
                    if let Some(cell_idx) = grid_col_to_cell_idx(top_spans, grid_col) {
                        if top_texts[cell_idx].trim().is_empty() {
                            top_texts[cell_idx] = cell.text.clone();
                        }
                        top_spans[cell_idx].v_merge = VerticalMerge::Restart;
                    }
                }
                for mid in parsed_rows.iter_mut().skip(top_idx + 1) {
                    if let Some(cell_idx) = grid_col_to_cell_idx(&mid.1, grid_col) {
                        mid.1[cell_idx].v_merge = VerticalMerge::Continue;
                    }
                }
                texts.push(String::new());
                spans.push(TableCellSpan {
                    col_span: cs,
                    v_merge: VerticalMerge::Continue,
                    highlighted: is_highlighted,
                });
                grid_col += cs;
                continue;
            }
            VerticalMerge::None
        } else if pending_vmerge[grid_col] > 0 {
            for item in &mut pending_vmerge[grid_col..grid_col + cs] {
                *item = item.saturating_sub(1);
            }
            VerticalMerge::Continue
        } else {
            VerticalMerge::None
        };

        texts.push(cell.text);
        spans.push(TableCellSpan {
            col_span: cs,
            v_merge,
            highlighted: is_highlighted,
        });
        grid_col += cs;
    }

    parsed_rows.push((texts, spans));
}

fn grid_col_to_cell_idx(spans: &[TableCellSpan], target_grid_col: usize) -> Option<usize> {
    let mut col = 0usize;
    for (idx, sp) in spans.iter().enumerate() {
        let cs = sp.col_span.max(1);
        if target_grid_col >= col && target_grid_col < col + cs {
            return Some(idx);
        }
        col += cs;
    }
    None
}

fn parse_latex_table_cell(
    raw: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> ParsedCell {
    let mut col_span = 1usize;
    let mut row_span = 1i32;
    let mut content = raw.trim().to_string();

    for _ in 0..4 {
        let trimmed = content.trim();
        if let Some((n, inner)) = parse_multicolumn_cell(trimmed) {
            col_span = col_span.max(n.max(1));
            content = inner;
            continue;
        }
        if let Some((n, inner)) = parse_multirow_cell(trimmed) {
            row_span = n;
            content = inner;
            continue;
        }
        if let Some(inner) = unwrap_makecell(trimmed) {
            content = inner;
            continue;
        }
        break;
    }

    let text = clean_table_cell_rich(&content, bib_map, label_map);
    ParsedCell {
        text,
        col_span,
        row_span,
    }
}

fn parse_multicolumn_cell(cell: &str) -> Option<(usize, String)> {
    let pos = cell.find("\\multicolumn{")?;
    let mut cur = pos + "\\multicolumn".len();
    let (n_str, after_n) = read_balanced_braces(cell, cur)?;
    let n = n_str.trim().parse::<usize>().ok()?.max(1);
    cur = after_n;
    let ws1 = cell[cur..].len() - cell[cur..].trim_start().len();
    cur += ws1;
    let (_, after_align) = read_balanced_braces(cell, cur)?;
    cur = after_align;
    let ws2 = cell[cur..].len() - cell[cur..].trim_start().len();
    cur += ws2;
    let (inner, _) = read_balanced_braces(cell, cur)?;
    Some((n, inner))
}

fn parse_multirow_cell(cell: &str) -> Option<(i32, String)> {
    let pos = cell.find("\\multirow")?;
    let after_cmd = &cell[pos + "\\multirow".len()..];
    if !matches!(after_cmd.as_bytes().first(), Some(b'{' | b'[' | b' ')) {
        return None;
    }
    let rest = strip_leading_opt_bracket(after_cmd);
    let (n_str, after_n) = read_balanced_braces(rest, 0)?;
    let n = n_str.trim().parse::<i32>().ok()?;
    let rest2 = strip_leading_opt_bracket(&rest[after_n..]);
    let (_, after_w) = read_balanced_braces(rest2, 0)?;
    let rest3 = strip_leading_opt_bracket(&rest2[after_w..]);
    let (inner, _) = read_balanced_braces(rest3, 0)?;
    Some((n, inner))
}

fn unwrap_makecell(cell: &str) -> Option<String> {
    for cmd in ["\\makecell", "\\thead"] {
        if let Some(pos) = cell.find(cmd) {
            let after = &cell[pos + cmd.len()..];
            let rest = strip_leading_opt_bracket(after);
            if let Some((inner, _)) = read_balanced_braces(rest, 0) {
                return Some(inner.replace("\\\\", " "));
            }
        }
    }
    None
}

fn extract_tabular_body(s: &str) -> Option<&str> {
    for env in ["xltabular", "tabularx", "longtable", "tabular*", "tabular"] {
        let open = format!("\\begin{{{env}}}");
        let close = format!("\\end{{{env}}}");
        if let Some(pos) = s.find(&open) {
            let mut cur = pos + open.len();
            let rest_opt = strip_leading_opt_bracket(&s[cur..]);
            cur = s.len() - rest_opt.len();
            let skip_braces = if matches!(env, "tabularx" | "xltabular" | "tabular*") {
                2
            } else {
                1
            };
            for _ in 0..skip_braces {
                let ws = s[cur..].len() - s[cur..].trim_start().len();
                cur += ws;
                let after_opt = strip_leading_opt_bracket(&s[cur..]);
                cur = s.len() - after_opt.len();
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

fn split_unescaped_amp(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    let mut brace_depth = 0usize;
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
        match ch {
            '{' => {
                brace_depth += 1;
                cur.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                cur.push(ch);
            }
            '&' if brace_depth == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}

/// Normalizes common LaTeX mathematical and typographic symbols (`≤`, `≥`, `±`, `×`, `†`, `‡`, `§`,
/// Greek letters, arrows, superscripts) to clean Unicode with zero raw LaTeX leaks.
#[must_use]
pub fn normalize_latex_symbols(input: &str, aggressive_math: bool) -> String {
    let mut s = input.to_string();

    for wrapper_2 in ["\\resizebox", "\\scalebox"] {
        s = replace_two_arg_keep_second(&s, wrapper_2);
    }
    s = replace_one_arg_transform(&s, "\\fittowidth", |inner| inner.to_string());
    if aggressive_math {
        s = convert_inline_math_to_unicode(&s);
        s = replace_one_arg_transform(&s, "\\textsuperscript", to_unicode_superscript);
        s = replace_one_arg_transform(&s, "\\textsubscript", to_unicode_subscript);
    }
    let unwrap_spaced = |inner: &str| {
        if inner.starts_with(|c: char| c.is_ascii_alphabetic()) {
            format!(" {inner}")
        } else {
            inner.to_string()
        }
    };
    s = replace_one_arg_transform(&s, "\\bar", |x| format!("{}\u{0304}", x.trim()));
    s = replace_one_arg_transform(&s, "\\hat", |x| format!("{}\u{0302}", x.trim()));
    s = replace_one_arg_transform(&s, "\\text", unwrap_spaced);
    s = replace_one_arg_transform(&s, "\\mathrm", unwrap_spaced);
    s = replace_one_arg_transform(&s, "\\mathbf", unwrap_spaced);
    s = replace_one_arg_transform(&s, "\\mathbin", |inner| inner.to_string());

    for (pat, rep) in [
        ("$^{\\dagger}$", "†"),
        ("$^\\dagger$", "†"),
        ("$\\dagger$", "†"),
        ("$^{\\ddagger}$", "‡"),
        ("$^\\ddagger$", "‡"),
        ("$\\ddagger$", "‡"),
        ("$\\le$", "≤"),
        ("$\\leq$", "≤"),
        ("$\\leqslant$", "≤"),
        ("$\\ge$", "≥"),
        ("$\\geq$", "≥"),
        ("$\\geqslant$", "≥"),
        ("$\\pm$", "±"),
        ("$\\times$", "×"),
        ("$\\approx$", "≈"),
        ("$\\neq$", "≠"),
        ("$\\ne$", "≠"),
        ("$\\sim$", "∼"),
        ("$\\infty$", "∞"),
        ("$^{\\S}$", "§"),
        ("$^\\S$", "§"),
        ("$\\S$", "§"),
        ("$^{\\ast}$", "*"),
        ("$^\\ast$", "*"),
        ("$^{\\P}$", "¶"),
        ("$^\\P$", "¶"),
        ("$^\\circ$", "°"),
        ("$^{\\circ}$", "°"),
        ("\\textdaggerdbl", "‡"),
        ("\\textdagger", "†"),
        ("\\textsection", "§"),
        ("\\textpm", "±"),
        ("\\texttimes", "×"),
        ("\\textmu", "μ"),
        ("\\textdegree", "°"),
        ("\\S{}", "§"),
        ("\\S~", "§ "),
        ("\\ldots", "…"),
        ("\\dots", "…"),
        ("\\dagger", "†"),
        ("\\ddagger", "‡"),
    ] {
        s = s.replace(pat, rep);
    }
    s = replace_macro_boundary(&s, "\\S", "§");

    if aggressive_math {
        for (cmd, sym) in [
            ("\\leqslant", "≤"),
            ("\\leq", "≤"),
            ("\\le", "≤"),
            ("\\geqslant", "≥"),
            ("\\geq", "≥"),
            ("\\ge", "≥"),
            ("\\pm", "±"),
            ("\\mp", "∓"),
            ("\\times", "×"),
            ("\\approx", "≈"),
            ("\\neq", "≠"),
            ("\\ne", "≠"),
            ("\\sim", "∼"),
            ("\\infty", "∞"),
            ("\\cdot", "·"),
            ("\\leftrightarrow", "↔"),
            ("\\xrightarrow", "→"),
            ("\\rightarrow", "→"),
            ("\\leftarrow", "←"),
            ("\\uparrow", "↑"),
            ("\\downarrow", "↓"),
            ("\\to", "→"),
            ("\\alpha", "α"),
            ("\\beta", "β"),
            ("\\gamma", "γ"),
            ("\\delta", "δ"),
            ("\\epsilon", "ε"),
            ("\\lambda", "λ"),
            ("\\mu", "μ"),
            ("\\pi", "π"),
            ("\\rho", "ρ"),
            ("\\sigma", "σ"),
            ("\\tau", "τ"),
            ("\\chi", "χ"),
            ("\\omega", "ω"),
            ("\\Delta", "Δ"),
            ("\\Sigma", "Σ"),
            ("\\Omega", "Ω"),
            ("\\circ", "°"),
            ("\\ln", "ln"),
            ("\\log", "log"),
            ("\\P", "¶"),
            ("\\,", " "),
            ("\\;", " "),
            ("\\:", " "),
            ("\\!", ""),
        ] {
            s = replace_macro_boundary(&s, cmd, sym);
        }
    }

    s
}

fn replace_macro_boundary(input: &str, macro_cmd: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while let Some(rel) = input[pos..].find(macro_cmd) {
        let start = pos + rel;
        let end = start + macro_cmd.len();
        let next_is_alpha = bytes.get(end).is_some_and(u8::is_ascii_alphabetic);
        if next_is_alpha {
            out.push_str(&input[pos..end]);
            pos = end;
            continue;
        }
        out.push_str(&input[pos..start]);
        out.push_str(replacement);
        if input[end..].starts_with("{}") {
            pos = end + 2;
        } else {
            pos = end;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn convert_inline_math_to_unicode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Consume `\\` row/line break pairs as a unit so `\\$x$` is NEVER misparsed as escaped `\$`!
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\\') {
            out.push_str("\\\\");
            i += 2;
            continue;
        }
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'$') {
            out.push_str("\\$");
            i += 2;
            continue;
        }
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = None;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'$' {
                    end = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(e) = end {
                let inner = &input[start..e];
                out.push_str(&format_math_fragment_unicode(inner));
                i = e + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn format_math_fragment_unicode(inner: &str) -> String {
    let mut s = inner.replace("\\text{--}", "–").replace("\\text{---}", "—");
    // Unwrap `\frac{a}{b}` / `\dfrac{a}{b}` / `\tfrac{a}{b}` -> `a/b` for crisp table-cell prose
    for frac_cmd in ["\\dfrac", "\\tfrac", "\\frac"] {
        while let Some(pos) = s.find(frac_cmd) {
            let after_cmd = pos + frac_cmd.len();
            if s.as_bytes()
                .get(after_cmd)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                break;
            }
            if let Some((num, p1)) = read_balanced_braces(&s, after_cmd) {
                let rem = s[p1..].trim_start();
                let ws = s[p1..].len() - rem.len();
                if let Some((den, p2)) = read_balanced_braces(rem, 0) {
                    s.replace_range(pos..p1 + ws + p2, &format!("{num}/{den}"));
                    continue;
                }
            }
            break;
        }
    }
    // Replace log/ln operators BEFORE combining accents so `+\ln \bar{w}` becomes `+ln w̄` (never `\lnw̄`)
    s = replace_macro_boundary(&s, "\\ln", "ln ");
    s = replace_macro_boundary(&s, "\\log", "log ");
    // Combining accents and blackboard-bold letters before symbol normalization
    s = replace_one_arg_transform(&s, "\\hat", |x| format!("{}\u{0302}", x.trim()));
    s = replace_one_arg_transform(&s, "\\widehat", |x| format!("{}\u{0302}", x.trim()));
    s = replace_one_arg_transform(&s, "\\bar", |x| format!("{}\u{0304}", x.trim()));
    s = replace_one_arg_transform(&s, "\\overline", |x| format!("{}\u{0304}", x.trim()));
    s = replace_one_arg_transform(&s, "\\tilde", |x| format!("{}\u{0303}", x.trim()));
    s = replace_one_arg_transform(&s, "\\widetilde", |x| format!("{}\u{0303}", x.trim()));
    s = replace_one_arg_transform(&s, "\\mathbb", |x| match x.trim() {
        "I" => "𝕀".to_string(),
        "R" => "ℝ".to_string(),
        "Z" => "ℤ".to_string(),
        "N" => "ℕ".to_string(),
        "E" => "𝔼".to_string(),
        "P" => "ℙ".to_string(),
        other => other.to_string(),
    });
    s = replace_simple_math_symbols(&s);
    for (cmd, sym) in [
        ("\\sum", "∑"),
        ("\\prod", "∏"),
        ("\\ast", "∗"),
        ("\\star", "★"),
        ("\\sqrt", "√"),
    ] {
        s = replace_macro_boundary(&s, cmd, sym);
    }

    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'^' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some((arg, after)) = read_balanced_braces(&s, i + 1) {
                    out.push_str(&to_unicode_superscript(&arg));
                    i = after;
                    continue;
                }
            } else if let Some(ch) = s[i + 1..].chars().next() {
                out.push_str(&to_unicode_superscript(&ch.to_string()));
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        if bytes[i] == b'_' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some((arg, after)) = read_balanced_braces(&s, i + 1) {
                    out.push_str(&to_unicode_subscript(&arg));
                    i = after;
                    continue;
                }
            } else if let Some(ch) = s[i + 1..].chars().next() {
                out.push_str(&to_unicode_subscript(&ch.to_string()));
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        if !matches!(ch, '{' | '}') {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out.replace('\u{E002}', "_")
}

fn to_unicode_superscript(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed == "\\dagger" || trimmed == "†" {
        return "†".to_string();
    }
    if trimmed == "\\ddagger" || trimmed == "‡" {
        return "‡".to_string();
    }
    if trimmed == "\\S" || trimmed == "§" {
        return "§".to_string();
    }
    if trimmed == "\\P" || trimmed == "¶" {
        return "¶".to_string();
    }
    if trimmed == "\\ast" || trimmed == "*" {
        return "*".to_string();
    }
    if trimmed == "\\star" || trimmed == "★" {
        return "★".to_string();
    }
    if trimmed == "\\circ" || trimmed == "°" {
        return "°".to_string();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        match ch {
            '0' => out.push('⁰'),
            '1' => out.push('¹'),
            '2' => out.push('²'),
            '3' => out.push('³'),
            '4' => out.push('⁴'),
            '5' => out.push('⁵'),
            '6' => out.push('⁶'),
            '7' => out.push('⁷'),
            '8' => out.push('⁸'),
            '9' => out.push('⁹'),
            '+' => out.push('⁺'),
            '-' => out.push('⁻'),
            'n' => out.push('ⁿ'),
            'i' => out.push('ⁱ'),
            c => out.push(c),
        }
    }
    out
}

fn unwrap_shortstack_macros(input: &str) -> String {
    let mut s = input.to_string();
    while let Some(pos) = s.find("\\shortstack") {
        let mut cur = pos + "\\shortstack".len();
        if s[cur..].starts_with('[') {
            if let Some(rel_end) = s[cur..].find(']') {
                cur += rel_end + 1;
            }
        }
        let ws = s[cur..].len() - s[cur..].trim_start().len();
        if let Some((inner, end_pos)) = read_balanced_braces(&s, cur + ws) {
            let flat = inner.replace("\\\\", " ");
            s.replace_range(pos..end_pos, flat.trim());
        } else {
            s.replace_range(pos..pos + "\\shortstack".len(), "");
        }
    }
    s
}

fn format_siunitx_num(raw: &str) -> String {
    let t = raw.trim();
    let (sign, digits_part) = if let Some(rest) = t.strip_prefix('-') {
        ("-", rest)
    } else if let Some(rest) = t.strip_prefix('+') {
        ("+", rest)
    } else {
        ("", t)
    };
    if digits_part.len() >= 4 && digits_part.bytes().all(|b| b.is_ascii_digit()) {
        let mut grouped = String::with_capacity(digits_part.len() + digits_part.len() / 3);
        let len = digits_part.len();
        for (idx, ch) in digits_part.chars().enumerate() {
            if idx > 0 && (len - idx) % 3 == 0 {
                grouped.push(',');
            }
            grouped.push(ch);
        }
        return format!("{sign}{grouped}");
    }
    t.to_string()
}

fn replace_latex_tilde(input: &str) -> String {
    if !input.contains('~') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut prev = '\0';
    for ch in input.chars() {
        if ch == '~' && prev != '/' && prev != '\\' {
            out.push(' ');
        } else {
            out.push(ch);
        }
        prev = ch;
    }
    out
}

fn convert_latex_quotes(input: &str) -> String {
    let s = input.replace("``", "“").replace("''", "”");
    // Convert LaTeX single-quote pairs `` `...' `` (e.g. `` `---' ``) to typographic ‘...’
    // BEFORE Markdown inline parsing so a LaTeX opening quote backtick never opens a code span!
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    while let Some(rel) = s[pos..].find('`') {
        let start = pos + rel;
        out.push_str(&s[pos..start]);
        if let Some(end_rel) = s[start + 1..].find('\'') {
            let inner = &s[start + 1..start + 1 + end_rel];
            if !inner.is_empty() && !inner.contains('`') && inner.len() <= 64 {
                out.push('‘');
                out.push_str(inner);
                out.push('’');
                pos = start + 1 + end_rel + 1;
                continue;
            }
        }
        out.push('`');
        pos = start + 1;
    }
    out.push_str(&s[pos..]);
    out
}

fn clean_table_cell_rich(
    raw: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> String {
    let mut s = unwrap_shortstack_macros(raw);
    // Strip `\cellcolor[...]{...}` and `\fontsize{a}{b}\selectfont` declarations cleanly
    while let Some(pos) = s.find("\\cellcolor") {
        let after_cmd = pos + "\\cellcolor".len();
        let after_opt = strip_leading_opt_bracket(&s[after_cmd..]);
        let opt_consumed = s[after_cmd..].len() - after_opt.len();
        if let Some((_, after_arg)) = read_balanced_braces(after_opt, 0) {
            s.replace_range(pos..after_cmd + opt_consumed + after_arg, "");
        } else {
            s.replace_range(pos..after_cmd, "");
        }
    }
    while let Some(pos) = s.find("\\fontsize{") {
        if let Some((_, p1)) = read_balanced_braces(&s, pos + "\\fontsize".len()) {
            let ws = s[p1..].len() - s[p1..].trim_start().len();
            if let Some((_, p2)) = read_balanced_braces(&s, p1 + ws) {
                s.replace_range(pos..p2, "");
                continue;
            }
        }
        break;
    }
    for sz in [
        "\\selectfont",
        "\\tiny",
        "\\scriptsize",
        "\\footnotesize",
        "\\small",
        "\\normalsize",
        "\\large",
        "\\bfseries",
        "\\itshape",
        "\\ttfamily",
        "\\sffamily",
        "\\rmfamily",
    ] {
        s = replace_macro_boundary(&s, sz, "");
    }
    let rich = convert_rich_inline_latex(&s, bib_map, label_map);
    let stripped = strip_markdown_anchor_links(&rich);
    // Preserve structural inline `$...$` equations (e.g. `\frac`, `\sum`, `\sqrt`) verbatim
    // across brace cleanup so `docx.rs::write_table_cell_inlines` emits native `<m:oMath>`.
    let (prot, saved_math) = protect_inline_math_spans(&stripped);
    let mut cleaned = prot.replace(['{', '}'], "").replace("\\$", "$");
    for (idx, span) in saved_math.iter().enumerate() {
        let tok = format!("\u{E000}HHMATH{idx}\u{E001}");
        cleaned = cleaned.replace(&tok, span);
    }
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn clean_table_cell_text(
    raw: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> String {
    let rich = clean_table_cell_rich(raw, bib_map, label_map);
    clean_latex_plain(&rich).replace("\\$", "$")
}

/// Converts LaTeX `\(...\)` inline math delimiters into `$...$` (trimming inner spaces
/// so Markdown inline math parsing recognizes them reliably).
fn convert_paren_inline_math(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("\\(") {
        let start = pos + rel;
        // Skip escaped `\\(`
        let backslashes = input[..start]
            .bytes()
            .rev()
            .take_while(|&b| b == b'\\')
            .count();
        if backslashes % 2 == 1 {
            out.push_str(&input[pos..start + 2]);
            pos = start + 2;
            continue;
        }
        let body_start = start + 2;
        if let Some(end_rel) = input[body_start..].find("\\)") {
            let inner = input[body_start..body_start + end_rel].trim();
            out.push_str(&input[pos..start]);
            if !inner.is_empty() {
                out.push('$');
                out.push_str(inner);
                out.push('$');
            }
            pos = body_start + end_rel + 2;
        } else {
            out.push_str(&input[pos..start + 2]);
            pos = start + 2;
        }
    }
    out.push_str(&input[pos..]);
    out
}

/// Temporarily replaces `$...$` inline math spans with PUA placeholders so prose transforms
/// (like `\\` -> space, `--` -> en-dash, and `\{` unescaping) never corrupt inline LaTeX math.
fn protect_inline_math_spans(input: &str) -> (String, Vec<String>) {
    // Substitute balanced `$...$` inline math with Private-Use-Area sentinels so downstream prose
    // transforms (`--` -> en-dash, `\\` -> space, brace unescaping) never mutate LaTeX formulas.
    let mut out = String::with_capacity(input.len());
    let mut saved: Vec<String> = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if let Some(ch) = input[i + 1..].chars().next() {
                out.push('\\');
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        if bytes[i] == b'$' && bytes.get(i + 1) != Some(&b'$') {
            let start = i + 1;
            let mut j = start;
            let mut end = None;
            while j < bytes.len() {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    if let Some(ch) = input[j + 1..].chars().next() {
                        j += 1 + ch.len_utf8();
                        continue;
                    }
                }
                if bytes[j] == b'$' {
                    end = Some(j);
                    break;
                }
                if let Some(ch) = input[j..].chars().next() {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            if let Some(e) = end {
                let inner = input[start..e].trim();
                if !inner.is_empty() && !inner.contains('\n') {
                    let idx = saved.len();
                    saved.push(format!("${inner}$"));
                    out.push_str(&format!("\u{E000}HHMATH{idx}\u{E001}"));
                    i = e + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, saved)
}

fn to_unicode_subscript(s: &str) -> String {
    let mut out = String::new();
    for ch in s.trim().chars() {
        match ch {
            '0' => out.push('₀'),
            '1' => out.push('₁'),
            '2' => out.push('₂'),
            '3' => out.push('₃'),
            '4' => out.push('₄'),
            '5' => out.push('₅'),
            '6' => out.push('₆'),
            '7' => out.push('₇'),
            '8' => out.push('₈'),
            '9' => out.push('₉'),
            '+' => out.push('₊'),
            '-' => out.push('₋'),
            'a' => out.push('ₐ'),
            'e' => out.push('ₑ'),
            'i' => out.push('ᵢ'),
            'j' => out.push('ⱼ'),
            'n' => out.push('ₙ'),
            'o' => out.push('ₒ'),
            'r' => out.push('ᵣ'),
            's' => out.push('ₛ'),
            't' => out.push('ₜ'),
            'u' => out.push('ᵤ'),
            'v' => out.push('ᵥ'),
            'x' => out.push('ₓ'),
            c => out.push(c),
        }
    }
    out
}

fn is_complex_inline_math(inner: &str) -> bool {
    let normalized = inner.replace("\\text{---}", "—").replace("\\text{--}", "–");
    let inner = normalized.as_str();
    const COMPLEX_CMDS: &[&str] = &[
        "\\frac",
        "\\dfrac",
        "\\tfrac",
        "\\cfrac",
        "\\sqrt",
        "\\sum",
        "\\prod",
        "\\coprod",
        "\\int",
        "\\iint",
        "\\iiint",
        "\\oint",
        "\\lim",
        "\\limsup",
        "\\liminf",
        "\\binom",
        "\\dbinom",
        "\\tbinom",
        "\\begin{",
        "\\overbrace",
        "\\underbrace",
        "\\overline",
        "\\underline",
        "\\widehat",
        "\\widetilde",
        "\\vec",
        "\\bar",
        "\\hat",
        "\\tilde",
        "\\dot",
        "\\ddot",
        "\\stackrel",
        "\\overset",
        "\\underset",
        "\\matrix",
        "\\cases",
        "\\left",
        "\\right",
    ];
    for cmd in COMPLEX_CMDS {
        if let Some(pos) = inner.find(cmd) {
            if cmd.ends_with('{') {
                return true;
            }
            let after = pos + cmd.len();
            if !inner
                .as_bytes()
                .get(after)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                return true;
            }
        }
    }

    // Distinguish genuine inline algebraic equations (`E = mc^2`, `\alpha_i + \beta^2`,
    // `x^2 + y^2 = r^2`) from prose subscript/superscript tokens & numeric statistics
    // (`F_1`, `R^2`, `10^{-5}`, `\pi_{\text{EM}}`, `F_1 = 0.94`, `p < 10^{-5}`, `N = 505`).
    let mut brace_depth = 0usize;
    let bytes = inner.as_bytes();
    let mut prev_non_ws: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'+' | b'-' if brace_depth == 0 => {
                // Skip en-dash (`--`) and em-dash (`---`) ranges inside numeric inline math
                if b == b'-'
                    && (bytes.get(idx + 1) == Some(&b'-') || (idx > 0 && bytes[idx - 1] == b'-'))
                {
                    continue;
                }
                // Leading unary sign (`-0.5`, `+1.2`) or sign after comparator (`= -1.4`, `< -2`, `^ -5`)
                // is numeric notation; binary `+`/`-` between two algebraic terms is an inline equation.
                if let Some(p) = prev_non_ws {
                    if !matches!(
                        p,
                        b'=' | b'<' | b'>' | b'^' | b'_' | b'(' | b'[' | b',' | b'~'
                    ) {
                        return true;
                    }
                }
            }
            b'=' if brace_depth == 0 => {
                // `metric = 0.94` or `p = 10^{-5}` (numeric RHS) -> prose text;
                // `E = mc^2` or `y = mx + b` (symbolic RHS) -> native OMML equation.
                let rhs = inner[idx + 1..].trim();
                let rhs_no_times = rhs
                    .replace("\\times", " ")
                    .replace("\\cdot", " ")
                    .replace("\\%", "%");
                let has_symbolic_var = rhs_no_times.chars().any(|c| c.is_ascii_alphabetic());
                if has_symbolic_var {
                    return true;
                }
            }
            _ => {}
        }
        if !b.is_ascii_whitespace() {
            prev_non_ws = Some(b);
        }
    }
    false
}

fn replace_simple_math_symbols(input: &str) -> String {
    let mut s = input
        .replace("\\text{---}", "—")
        .replace("\\text{--}", "–")
        .replace("---", "—")
        .replace("--", "–");
    s = replace_one_arg_transform(&s, "\\num", format_siunitx_num);
    for wrapper in [
        "\\text",
        "\\textrm",
        "\\textbf",
        "\\textit",
        "\\texttt",
        "\\mathrm",
        "\\mathbf",
        "\\mathit",
        "\\mathsf",
        "\\mathtt",
        "\\mathcal",
        "\\mathbb",
        "\\operatorname",
        "\\mathbin",
        "\\si",
        "\\unit",
    ] {
        s = replace_one_arg_transform(&s, wrapper, |inner| {
            if inner.starts_with(|c: char| c.is_ascii_alphabetic()) {
                format!(" {inner}")
            } else {
                inner.to_string()
            }
        });
    }
    for (cmd, sym) in [
        ("\\leqslant", "≤"),
        ("\\leq", "≤"),
        ("\\le", "≤"),
        ("\\geqslant", "≥"),
        ("\\geq", "≥"),
        ("\\ge", "≥"),
        ("\\pm", "±"),
        ("\\mp", "∓"),
        ("\\times", "×"),
        ("\\approx", "≈"),
        ("\\simeq", "≃"),
        ("\\equiv", "≡"),
        ("\\propto", "∝"),
        ("\\neq", "≠"),
        ("\\ne", "≠"),
        ("\\sim", "∼"),
        ("\\infty", "∞"),
        ("\\cdot", "·"),
        ("\\leftrightarrow", "↔"),
        ("\\xrightarrow", "→"),
        ("\\rightarrow", "→"),
        ("\\leftarrow", "←"),
        ("\\uparrow", "↑"),
        ("\\downarrow", "↓"),
        ("\\Leftrightarrow", "⇔"),
        ("\\Rightarrow", "⇒"),
        ("\\Leftarrow", "⇐"),
        ("\\to", "→"),
        ("\\in", "∈"),
        ("\\notin", "∉"),
        ("\\subseteq", "⊆"),
        ("\\subset", "⊂"),
        ("\\cup", "∪"),
        ("\\cap", "∩"),
        ("\\emptyset", "∅"),
        ("\\forall", "∀"),
        ("\\exists", "∃"),
        ("\\partial", "∂"),
        ("\\nabla", "∇"),
        ("\\land", "∧"),
        ("\\lor", "∨"),
        ("\\neg", "¬"),
        ("\\mid", "|"),
        ("\\ldots", "…"),
        ("\\cdots", "⋯"),
        ("\\dots", "…"),
        ("\\dagger", "†"),
        ("\\ddagger", "‡"),
        ("\\circ", "°"),
        ("\\degree", "°"),
        ("\\prime", "′"),
        ("\\alpha", "α"),
        ("\\beta", "β"),
        ("\\gamma", "γ"),
        ("\\delta", "δ"),
        ("\\varepsilon", "ε"),
        ("\\epsilon", "ε"),
        ("\\zeta", "ζ"),
        ("\\eta", "η"),
        ("\\theta", "θ"),
        ("\\vartheta", "θ"),
        ("\\iota", "ι"),
        ("\\kappa", "κ"),
        ("\\lambda", "λ"),
        ("\\mu", "μ"),
        ("\\nu", "ν"),
        ("\\xi", "ξ"),
        ("\\pi", "π"),
        ("\\rho", "ρ"),
        ("\\sigma", "σ"),
        ("\\tau", "τ"),
        ("\\upsilon", "υ"),
        ("\\varphi", "φ"),
        ("\\phi", "φ"),
        ("\\chi", "χ"),
        ("\\psi", "ψ"),
        ("\\omega", "ω"),
        ("\\Gamma", "Γ"),
        ("\\Delta", "Δ"),
        ("\\Theta", "Θ"),
        ("\\Lambda", "Λ"),
        ("\\Xi", "Ξ"),
        ("\\Pi", "Π"),
        ("\\Sigma", "Σ"),
        ("\\Phi", "Φ"),
        ("\\Psi", "Ψ"),
        ("\\Omega", "Ω"),
        ("\\log", "log"),
        ("\\ln", "ln"),
        ("\\exp", "exp"),
        ("\\min", "min"),
        ("\\max", "max"),
        ("\\arg", "arg"),
        ("\\sin", "sin"),
        ("\\cos", "cos"),
        ("\\tan", "tan"),
        ("\\Pr", "Pr"),
        ("\\qquad", " "),
        ("\\quad", " "),
        ("\\enspace", " "),
    ] {
        s = replace_macro_boundary(&s, cmd, sym);
    }
    s.replace("\\%", "%")
        .replace("\\_", "\u{E002}")
        .replace("\\&", "&")
        .replace("\\#", "#")
        .replace("\\{", "{")
        .replace("\\}", "}")
        .replace("\\,", " ")
        .replace("\\;", " ")
        .replace("\\:", " ")
        .replace("\\!", "")
        .replace("\\ ", " ")
}

/// Converts simple inline math (`$F_1$`, `$R^2$`, `$10^{-5}$`, `$\pi_{\text{EM}}$`, `$p < 0.05$`)
/// to native Calibri prose text with `<sub>`/`<sup>` tags (`<w:vertAlign>` in Word) instead of
/// inline OMML equation boxes. Returns `None` if an unmapped LaTeX macro remains (failing safe
/// back to native `<m:oMath>`).
fn format_simple_inline_math_to_markup(inner: &str) -> Option<String> {
    if is_complex_inline_math(inner) {
        return None;
    }
    let sym = replace_simple_math_symbols(inner);
    // Fail safe to native `<m:oMath>` if any unrecognized `\command` remains
    let sym_bytes = sym.as_bytes();
    for idx in 0..sym_bytes.len().saturating_sub(1) {
        if sym_bytes[idx] == b'\\' && sym_bytes[idx + 1].is_ascii_alphabetic() {
            return None;
        }
    }

    let mut out = String::with_capacity(sym.len() + 16);
    let bytes = sym.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'_' || bytes[i] == b'^' {
            let tag = if bytes[i] == b'_' { "sub" } else { "sup" };
            let (raw_arg, next_i) = if bytes.get(i + 1) == Some(&b'{') {
                if let Some((arg, after)) = read_balanced_braces(&sym, i + 1) {
                    (arg, after)
                } else {
                    out.push(bytes[i] as char);
                    i += 1;
                    continue;
                }
            } else if let Some(ch) = sym[i + 1..].chars().next() {
                (ch.to_string(), i + 1 + ch.len_utf8())
            } else {
                out.push(bytes[i] as char);
                i += 1;
                continue;
            };
            // Nested sub/sup inside a sub/sup argument needs real OMML rather than nested tags
            if raw_arg.contains('_') || raw_arg.contains('^') {
                return None;
            }
            let cleaned_arg = raw_arg
                .trim()
                .replace(['{', '}'], "")
                .replace('-', "−")
                .replace('*', "\\*")
                .replace('$', "\\$");
            if !cleaned_arg.is_empty() {
                out.push_str(&format!("<{tag}>{cleaned_arg}</{tag}>"));
            }
            i = next_i;
            continue;
        }
        let ch = sym[i..].chars().next().unwrap();
        match ch {
            '{' | '}' => {}
            '*' => out.push_str("\\*"),
            '$' => out.push_str("\\$"),
            '~' => out.push(' '),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    let collapsed = out
        .replace('\u{E002}', "_")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // Tighten spaces around `<sub>`/`<sup>` tags (e.g. `F <sub>1</sub>` -> `F<sub>1</sub>`)
    let tightened = collapsed
        .replace(" <sub>", "<sub>")
        .replace(" <sup>", "<sup>");
    if tightened.is_empty() {
        None
    } else {
        Some(tightened)
    }
}

fn restore_inline_math_spans(input: &str, saved: &[String]) -> String {
    let mut s = input.to_string();
    for (idx, span) in saved.iter().enumerate() {
        let tok = format!("\u{E000}HHMATH{idx}\u{E001}");
        let replacement = span
            .strip_prefix('$')
            .and_then(|r| r.strip_suffix('$'))
            .and_then(format_simple_inline_math_to_markup)
            .unwrap_or_else(|| span.clone());
        s = s.replace(&tok, &replacement);
    }
    s
}

fn autoref_prefix_for_label(key: &str, capitalized: bool) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("ch:") || lower.starts_with("chap:") {
        if capitalized {
            "Chapter "
        } else {
            "chapter "
        }
    } else if lower.starts_with("sec:") || lower.starts_with("subsec:") {
        if capitalized {
            "Section "
        } else {
            "section "
        }
    } else if lower.starts_with("tab:") || lower.starts_with("tbl:") {
        if capitalized {
            "Table "
        } else {
            "table "
        }
    } else if lower.starts_with("fig:") {
        if capitalized {
            "Figure "
        } else {
            "figure "
        }
    } else if lower.starts_with("eq:") {
        if capitalized {
            "Equation "
        } else {
            "equation "
        }
    } else if lower.starts_with("app:") {
        if capitalized {
            "Appendix "
        } else {
            "appendix "
        }
    } else if capitalized {
        "Section "
    } else {
        "section "
    }
}

fn humanize_unresolved_label(key: &str) -> String {
    let tail = key.split_once(':').map(|(_, t)| t).unwrap_or(key);
    let words: Vec<String> = tail
        .split(['_', '-'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chs = w.chars();
            match chs.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chs.as_str()),
                None => String::new(),
            }
        })
        .collect();
    if words.is_empty() {
        "Section".to_string()
    } else {
        words.join(" ")
    }
}

/// Resolves `\ref{k}`, `\eqref{k}`, `\autoref{k}`, `\Cref{k}`, `\cref{k}`, `\nameref{k}`,
/// and `\pageref{k}` against `label_map` so raw LaTeX label keys (`ch:obj1`, `tab:...`, `fig:...`)
/// never leak verbatim into Word or PDF prose.
fn resolve_latex_refs_with_map(input: &str, label_map: &HashMap<String, String>) -> String {
    let mut s = input.to_string();
    for (cmd, kind) in [
        ("\\autoref", "auto_cap"),
        ("\\Cref", "auto_cap"),
        ("\\cref", "auto_low"),
        ("\\eqref", "eq"),
        ("\\nameref", "plain"),
        ("\\pageref", "page"),
        ("\\ref", "plain"),
    ] {
        let needle = format!("{cmd}{{");
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        while let Some(rel) = s[pos..].find(&needle) {
            let start = pos + rel;
            out.push_str(&s[pos..start]);
            if let Some((raw_key, after)) = read_balanced_braces(&s, start + cmd.len()) {
                let key = raw_key.trim();
                let resolved_num = label_map
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| humanize_unresolved_label(key));
                let display = match kind {
                    "auto_cap" => format!("{}{resolved_num}", autoref_prefix_for_label(key, true)),
                    "auto_low" => {
                        format!("{}{resolved_num}", autoref_prefix_for_label(key, false))
                    }
                    "eq" => {
                        if resolved_num.starts_with('(') {
                            resolved_num
                        } else {
                            format!("({resolved_num})")
                        }
                    }
                    "page" => format!("p. {resolved_num}"),
                    _ => resolved_num,
                };
                let anchor = key.replace([':', ' '], "_");
                out.push_str(&format!("[{display}](#{anchor})"));
                pos = after;
            } else {
                out.push_str(&needle);
                pos = start + needle.len();
            }
        }
        out.push_str(&s[pos..]);
        s = out;
    }
    s
}

/// Strips redundant LaTeX grouping braces (`{TEXT}` -> `TEXT`) after font/size switches
/// like `{\fontsize{18}{22}\selectfont \textbf{TITLE}}` have been stripped.
fn strip_redundant_grouping_braces(input: &str) -> String {
    let mut s = input.trim().to_string();
    for _ in 0..4 {
        let t = s.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Some((inner, end)) = read_balanced_braces(t, 0) {
                if end == t.len() {
                    s = inner.trim().to_string();
                    continue;
                }
            }
        }
        break;
    }
    s
}

/// Converts inline LaTeX (including `\texorpdfstring`, `\MakeUppercase`, `\textcolor`,
/// `\parencites`, `\textcite`, `\code`, accents `\'e`, and typographic symbols) into clean
/// Markdown inline syntax.
fn convert_rich_inline_latex(
    input: &str,
    bib_map: &HashMap<String, BibEntry>,
    label_map: &HashMap<String, String>,
) -> String {
    let mut s = unwrap_shortstack_macros(input);
    s = normalize_latex_symbols(&s, false);
    s = convert_paren_inline_math(&s);
    let (mut s, mut saved_math) = protect_inline_math_spans(&s);
    // Route any bare math environments (`\begin{aligned}`, `\begin{cases}`, `\begin{matrix}`, etc.)
    // remaining outside `$...$` into protected `$...$` inline math so they become native `<m:oMath>`.
    if s.contains("\\begin{") {
        let wrapped = wrap_bare_inline_math_envs(&s);
        let (s2, extra_math) = protect_inline_math_spans(&wrapped);
        let offset = saved_math.len();
        let mut remapped = s2;
        for (idx, span) in extra_math.into_iter().enumerate() {
            let old_tok = format!("\u{E000}HHMATH{idx}\u{E001}");
            let new_tok = format!("\u{E000}HHMATH{}\u{E001}", offset + idx);
            remapped = remapped.replace(&old_tok, &new_tok);
            saved_math.push(span);
        }
        s = remapped;
    }
    // Convert LaTeX quotes (``...'' and `...') BEFORE Markdown code-span/inline conversion
    // so a LaTeX single opening quote (e.g. `---') never opens a rogue Markdown code backtick!
    s = convert_latex_quotes(&s);
    // \texorpdfstring{A}{B} -> A
    s = replace_two_arg_keep_first(&s, "\\texorpdfstring");
    // \textcolor{color}{text}, \colorbox{color}{text} -> text
    s = replace_two_arg_keep_second(&s, "\\textcolor");
    s = replace_two_arg_keep_second(&s, "\\colorbox");
    // \fcolorbox{border}{bg}{text} -> text
    while let Some(pos) = s.find("\\fcolorbox{") {
        if let Some((_, p1)) = read_balanced_braces(&s, pos + "\\fcolorbox".len()) {
            let ws1 = s[p1..].len() - s[p1..].trim_start().len();
            if let Some((_, p2)) = read_balanced_braces(&s, p1 + ws1) {
                let ws2 = s[p2..].len() - s[p2..].trim_start().len();
                if let Some((txt, p3)) = read_balanced_braces(&s, p2 + ws2) {
                    s.replace_range(pos..p3, &txt);
                    continue;
                }
            }
        }
        break;
    }
    s = unwrap_shortstack_macros(&s);
    // \MakeUppercase{text} -> TEXT
    s = replace_one_arg_transform(&s, "\\MakeUppercase", |inner| inner.to_uppercase());
    // Resolve Harvard citations using parsed `.bib` map
    s = resolve_harvard_citations(&s, bib_map);
    // Resolve cross-references (\ref, \eqref, \autoref, \Cref, \cref, \nameref) against thesis label map
    s = resolve_latex_refs_with_map(&s, label_map);
    // Strip inline LaTeX housekeeping macros (\addcontentsline, \renewcommand, \setlength, \allowbreak)
    for cmd3 in ["\\addcontentsline"] {
        while let Some(pos) = s.find(cmd3) {
            let mut cur = pos + cmd3.len();
            let mut ok = true;
            for _ in 0..3 {
                let ws = s[cur..].len() - s[cur..].trim_start().len();
                if let Some((_, nxt)) = read_balanced_braces(&s, cur + ws) {
                    cur = nxt;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                s.replace_range(pos..cur, "");
            } else {
                s.replace_range(pos..pos + cmd3.len(), "");
            }
        }
    }
    for cmd2 in ["\\renewcommand", "\\setlength", "\\setcounter"] {
        while let Some(pos) = s.find(cmd2) {
            let mut cur = pos + cmd2.len();
            let mut ok = true;
            for _ in 0..2 {
                let ws = s[cur..].len() - s[cur..].trim_start().len();
                if let Some((_, nxt)) = read_balanced_braces(&s, cur + ws) {
                    cur = nxt;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                s.replace_range(pos..cur, "");
            } else {
                s.replace_range(pos..pos + cmd2.len(), "");
            }
        }
    }
    // Strip `\color[model]{name}` or `\color{name}` declarations
    while let Some(pos) = s.find("\\color") {
        let after_cmd = pos + "\\color".len();
        if s.as_bytes()
            .get(after_cmd)
            .is_some_and(u8::is_ascii_alphabetic)
        {
            break;
        }
        let after_opt = strip_leading_opt_bracket(&s[after_cmd..]);
        let opt_consumed = s[after_cmd..].len() - after_opt.len();
        if let Some((_, after_arg)) = read_balanced_braces(after_opt, 0) {
            s.replace_range(pos..after_cmd + opt_consumed + after_arg, "");
        } else {
            s.replace_range(pos..after_cmd, "");
        }
    }
    s = replace_one_arg_transform(&s, "\\mathbin", |inner| inner.to_string());
    for bare_strip in [
        "\\begingroup",
        "\\endgroup",
        "\\hfill",
        "\\allowbreak",
        "\\UrlFont",
    ] {
        s = replace_macro_boundary(&s, bare_strip, "");
    }
    s = replace_macro_boundary(&s, "\\S", "§");
    s = replace_macro_boundary(&s, "\\P", "¶");
    s = replace_macro_boundary(&s, "\\ln", "ln ");
    s = replace_macro_boundary(&s, "\\uparrow", "↑");
    s = replace_macro_boundary(&s, "\\downarrow", "↓");
    s = replace_macro_boundary(&s, "\\xrightarrow", "→");
    s = replace_macro_boundary(&s, "\\nomname", "Nomenclature");
    s = replace_macro_boundary(&s, "\\newline", " ");
    // Unwrap siunitx macros (\num{...} with thousands separator, \si{...}, \unit{...}, \SI{v}{u}, \qty{v}{u})
    s = replace_one_arg_transform(&s, "\\num", format_siunitx_num);
    for u_cmd in ["\\si", "\\unit"] {
        s = replace_one_arg_transform(&s, u_cmd, |inner| inner.trim().to_string());
    }
    for pair_cmd in ["\\SI", "\\qty"] {
        while let Some(pos) = s.find(pair_cmd) {
            let after_cmd = pos + pair_cmd.len();
            if s.as_bytes()
                .get(after_cmd)
                .is_some_and(u8::is_ascii_alphabetic)
            {
                break;
            }
            if let Some((val, p1)) = read_balanced_braces(&s, after_cmd) {
                let ws = s[p1..].len() - s[p1..].trim_start().len();
                if let Some((unit, p2)) = read_balanced_braces(&s, p1 + ws) {
                    s.replace_range(pos..p2, &format!("{} {}", val.trim(), unit.trim()));
                    continue;
                }
            }
            break;
        }
    }
    // Strip formatting-only wrappers (`flushright`, `flushleft`, `center`, `minipage`, `landscape`, `\rule`, etc.)
    s = strip_layout_env_wrappers(&s);
    for decl in [
        "\\bfseries",
        "\\itshape",
        "\\scshape",
        "\\rmfamily",
        "\\sffamily",
        "\\ttfamily",
        "\\Huge",
        "\\huge",
        "\\LARGE",
        "\\qquad",
        "\\quad",
    ] {
        s = replace_macro_boundary(&s, decl, " ");
    }
    s = strip_redundant_grouping_braces(&s);
    // Common LaTeX diacritics (e.g., Zan\'e -> Zané), thin spaces, non-breaking spaces, and control space `\ `
    s = replace_latex_tilde(&decode_latex_accents(&s))
        .replace("\\\\", " ")
        .replace("\\,", " ")
        .replace("\\;", " ")
        .replace("\\:", " ")
        .replace("\\!", "")
        .replace("\\ ", " ")
        .replace("---", "—")
        .replace("--", "–");

    // Delegate standard inline commands (\textbf, \textit, \code, \texttt, \href, \url, \hyperref, etc.)
    let converted = strip_redundant_grouping_braces(&crate::latex::convert_inline_latex(&s));
    let flattened = flatten_markdown_links_inside_emphasis(&converted);
    restore_inline_math_spans(&flattened, &saved_math)
}

/// Decodes common LaTeX / BibTeX diacritic macros (`\'e`, `\"O`, `\c{C}`, `\c{c}`, `\~n`, etc.)
/// into UTF-8 Unicode characters BEFORE grouping braces `{}` are stripped.
fn decode_latex_accents(input: &str) -> String {
    let mut s = input.to_string();
    for (pat, rep) in [
        ("\\'{e}", "é"),
        ("\\'e", "é"),
        ("\\'{E}", "É"),
        ("\\'E", "É"),
        ("\\'{a}", "á"),
        ("\\'a", "á"),
        ("\\'{A}", "Á"),
        ("\\'A", "Á"),
        ("\\'{i}", "í"),
        ("\\'{\\i}", "í"),
        ("\\'i", "í"),
        ("\\'{o}", "ó"),
        ("\\'o", "ó"),
        ("\\'{u}", "ú"),
        ("\\'u", "ú"),
        ("\\'{c}", "ć"),
        ("\\'c", "ć"),
        ("\\`{e}", "è"),
        ("\\`e", "è"),
        ("\\`{a}", "à"),
        ("\\`a", "à"),
        ("\\\"{o}", "ö"),
        ("\\\"o", "ö"),
        ("\\\"{O}", "Ö"),
        ("\\\"O", "Ö"),
        ("\\\"{u}", "ü"),
        ("\\\"u", "ü"),
        ("\\\"{U}", "Ü"),
        ("\\\"U", "Ü"),
        ("\\\"{a}", "ä"),
        ("\\\"a", "ä"),
        ("\\\"{A}", "Ä"),
        ("\\\"A", "Ä"),
        ("\\\"{e}", "ë"),
        ("\\\"e", "ë"),
        ("\\c{C}", "Ç"),
        ("\\c{c}", "ç"),
        ("\\c C", "Ç"),
        ("\\c c", "ç"),
        ("\\~{n}", "ñ"),
        ("\\~n", "ñ"),
        ("\\~{a}", "ã"),
        ("\\~a", "ã"),
        ("\\v{s}", "š"),
        ("\\v{S}", "Š"),
        ("\\v{c}", "č"),
        ("\\v{C}", "Č"),
        ("\\v{z}", "ž"),
        ("\\v{Z}", "Ž"),
        ("\\u{g}", "ğ"),
        ("\\u{G}", "Ğ"),
        ("\\^{e}", "ê"),
        ("\\^e", "ê"),
        ("\\^{o}", "ô"),
        ("\\^o", "ô"),
        ("\\^{a}", "â"),
        ("\\^a", "â"),
        ("\\l{}", "ł"),
        ("\\L{}", "Ł"),
        ("\\o{}", "ø"),
        ("\\O{}", "Ø"),
        ("\\aa{}", "å"),
        ("\\AA{}", "Å"),
        ("\\ss{}", "ß"),
    ] {
        s = s.replace(pat, rep);
    }
    s
}

fn strip_markdown_anchor_links(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut pos = 0usize;
    while let Some(rel) = segment[pos..].find('[') {
        let start = pos + rel;
        out.push_str(&segment[pos..start]);
        if let Some(close_br) = segment[start + 1..].find("](#") {
            let text_end = start + 1 + close_br;
            let url_start = text_end + 2;
            if let Some(close_par) = segment[url_start..].find(')') {
                out.push_str(&segment[start + 1..text_end]);
                pos = url_start + close_par + 1;
                continue;
            }
        }
        out.push('[');
        pos = start + 1;
    }
    out.push_str(&segment[pos..]);
    out
}

fn flatten_emphasis_inner(segment: &str) -> String {
    let no_links = strip_markdown_anchor_links(segment);
    if !no_links.contains('`') {
        return no_links;
    }
    // Strip inline code backticks nested inside `**...**` or `*...*` where `parse_inlines`
    // emits literal inner text (e.g. `\textbf{\code{apptainer}}` -> `**apptainer**`).
    let mut out = String::with_capacity(no_links.len());
    let mut pos = 0usize;
    while let Some(rel) = no_links[pos..].find('`') {
        let start = pos + rel;
        out.push_str(&no_links[pos..start]);
        if let Some(end_rel) = no_links[start + 1..].find('`') {
            out.push_str(&no_links[start + 1..start + 1 + end_rel]);
            pos = start + 1 + end_rel + 1;
        } else {
            out.push('`');
            pos = start + 1;
        }
    }
    out.push_str(&no_links[pos..]);
    out
}

/// Flattens `[display](#anchor)` internal cross-reference links and nested `` `code` `` backticks
/// that sit inside `**...**` or `*...*` Markdown emphasis spans (where `parse_inlines` captures
/// literal inner text) so raw `[3](#ch_x)` or `` `code` `` syntax never leaks into rendered Word prose.
fn flatten_markdown_links_inside_emphasis(input: &str) -> String {
    let mut pass1 = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("**") {
        let start = pos + rel;
        pass1.push_str(&input[pos..start]);
        if let Some(end_rel) = input[start + 2..].find("**") {
            let inner = &input[start + 2..start + 2 + end_rel];
            pass1.push_str("**");
            pass1.push_str(&flatten_emphasis_inner(inner));
            pass1.push_str("**");
            pos = start + 2 + end_rel + 2;
        } else {
            pass1.push_str("**");
            pos = start + 2;
        }
    }
    pass1.push_str(&input[pos..]);

    // Second pass: also flatten `[display](#anchor)` and `` `code` `` inside single-asterisk `*...*` italic spans
    let mut out = String::with_capacity(pass1.len());
    let bytes = pass1.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) != Some(&b'*') && (i == 0 || bytes[i - 1] != b'\\')
        {
            let mut j = i + 1;
            let mut found_end = None;
            while j < bytes.len() {
                if bytes[j] == b'*'
                    && bytes.get(j + 1) != Some(&b'*')
                    && bytes[j - 1] != b'\\'
                    && bytes[j - 1] != b'*'
                {
                    found_end = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end_j) = found_end {
                let inner = &pass1[i + 1..end_j];
                if inner.contains("](#") || inner.contains('`') {
                    out.push('*');
                    out.push_str(&flatten_emphasis_inner(inner));
                    out.push('*');
                    i = end_j + 1;
                    continue;
                }
            }
        }
        let ch = pass1[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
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
    strip_markdown_anchor_links(&plain)
        .replace(['{', '}', '`'], "")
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
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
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
            let cleaned = decode_latex_accents(&val)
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
        zw.add_deflated(
            "main.tex",
            br"\documentclass{article}\begin{document}\input{a}\end{document}",
        )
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
        assert!(proj
            .parts
            .iter()
            .any(|p| p.slug.ends_with("_Consolidated_References")));
        assert!(proj.parts.iter().any(|p| p.slug.ends_with("_Appendix_A")));

        let full_docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&full_docx).unwrap();
        let split = compile_overleaf_split_docx(&proj, &DocxOptions::default()).unwrap();
        assert_eq!(split.files.len(), proj.parts.len());
        for (_, bytes) in &split.files {
            crate::validate_xml_archive_bytes(bytes).unwrap();
        }
    }

    #[test]
    fn split_docx_emits_scoped_toc_lof_lot_with_dot_leaders_and_short_headings() {
        let root = make_temp_thesis_dir("scoped_toc");
        let proj = OverleafProject::from_dir(&root).unwrap();
        let split = compile_overleaf_split_docx(&proj, &DocxOptions::default()).unwrap();
        assert_eq!(split.files.len(), 5);

        let by_name: HashMap<&str, &[u8]> = split
            .files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();

        // EVERY single split .docx MUST contain its own TOC, LOF, LOT OOXML fields + dot leaders!
        for (name, bytes) in &split.files {
            crate::validate_xml_archive_bytes(bytes).unwrap();
            let zr = ZipReader::from_bytes(bytes).unwrap();
            let doc_xml = zr.read_text("word/document.xml").unwrap();
            let settings = zr.read_text("word/settings.xml").unwrap();
            assert!(
                settings.contains(r#"<w:updateFields w:val="true"/>"#),
                "{name} missing w:updateFields"
            );
            assert!(
                doc_xml.contains(r#"TOC \o &quot;1-3&quot;"#),
                "{name} missing TOC field"
            );
            assert!(
                doc_xml.contains("List of Figures"),
                "{name} missing List of Figures"
            );
            assert!(
                doc_xml.contains("List of Tables"),
                "{name} missing List of Tables"
            );
            assert!(
                !doc_xml.contains(r#"TOC \f F"#) && !doc_xml.contains(r#"TOC \f T"#),
                "{name} must not emit Word-resetting TOC \\f F/T"
            );
            assert!(
                doc_xml.contains(r#"w:leader="dot""#),
                "{name} missing right-aligned dot-leader tabs"
            );
        }

        // Chapter 1 split DOCX: scoped to Chapter 1 headings + SHORT figure heading ONLY
        let ch1_xml = ZipReader::from_bytes(by_name["01_Chapter_1.docx"])
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert!(ch1_xml.contains("Introduction"));
        assert!(ch1_xml.contains("Background"));
        assert!(ch1_xml.contains("Figure 1.1: "));
        assert!(ch1_xml.contains("Pipeline architecture."));
        assert!(ch1_xml.contains(r#"PAGEREF _Fig_1 \h"#));
        assert!(ch1_xml.contains("No tables in this section."));
        assert!(!ch1_xml.contains("Benchmark metrics."));
        // Verify LOF pre-populated hyperlink uses ONLY short heading, NEVER full multi-sentence caption
        let lof_section_pos = ch1_xml.find("List of Figures").unwrap();
        let lot_section_pos = ch1_xml.find("List of Tables").unwrap();
        let lof_slice = &ch1_xml[lof_section_pos..lot_section_pos];
        assert!(lof_slice.contains("Figure 1.1: ") && lof_slice.contains("Pipeline architecture."));
        assert!(!lof_slice.contains("Full multi-caller Nextflow pipeline architecture."));

        // Chapter 2 split DOCX: scoped to Chapter 2 headings + SHORT table heading ONLY
        let ch2_xml = ZipReader::from_bytes(by_name["02_Chapter_2.docx"])
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert!(ch2_xml.contains("Methods"));
        assert!(ch2_xml.contains("Table 2.1: "));
        assert!(ch2_xml.contains("Benchmark metrics."));
        assert!(ch2_xml.contains(r#"PAGEREF _Tbl_1 \h"#));
        assert!(ch2_xml.contains("No figures in this section."));
        assert!(!ch2_xml.contains("Pipeline architecture."));
        let ch2_lot_pos = ch2_xml.find("List of Tables").unwrap();
        let ch2_body_pos = ch2_xml[ch2_lot_pos..]
            .find("<w:pBdr>")
            .map(|p| ch2_lot_pos + p)
            .unwrap();
        let lot_slice = &ch2_xml[ch2_lot_pos..ch2_body_pos];
        assert!(lot_slice.contains("Table 2.1: ") && lot_slice.contains("Benchmark metrics."));
        assert!(!lot_slice.contains("Full stratified benchmark metrics across callers."));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn overleaf_table_parser_preserves_multirow_multicolumn_longtable_xltabular_landscape_and_math_symbols(
    ) {
        let mut zw = ZipWriter::new();
        let tex = r"\documentclass[12pt,a4paper]{report}
\usepackage{booktabs}
\usepackage{multirow}
\usepackage{tabularx}
\usepackage{longtable}
\usepackage{xltabular}
\usepackage{pdflscape}
\title{Complex Thesis Tables}
\author{Academic Researcher}
\begin{document}
\chapter{Empirical Benchmarks}
\begin{landscape}
\begin{table}[htbp]
\caption[Stratified caller accuracy.]{Stratified caller accuracy across deletion and duplication classes with significance thresholds.}
\resizebox{\textwidth}{!}{%
\begin{tabularx}{\linewidth}{lcccc}
\toprule
\multirow{2}{*}{Caller} & \multicolumn{2}{c}{Deletions} & \multicolumn{2}{c}{Duplications} \\
\cmidrule(lr){2-3} \cmidrule(lr){4-5}
 & Recall & Precision & Recall & Precision \\
\midrule
\multirow{2}{*}{Ensemble} & 0.94 $\pm$ 0.01 & $\ge$ 0.92 & 0.89 $\times$ 10$^{-1}$ & $\le$ 0.05$^{\dagger}$ \\
 & 0.95 & 0.93 & 0.90$^{\ddagger}$ & \S~4.2 \\
\midrule
\multicolumn{5}{l}{\textit{Note: $\dagger$ p $\le$ 0.01; $\ddagger$ p $\le$ 0.001.}} \\
\bottomrule
\end{tabularx}}
\end{table}
\end{landscape}

\begin{longtable}[c]{lcc}
\caption[Multi-page longtable summary.]{Multi-page longtable summary across cohorts.} \\
\toprule
Cohort & Samples & Coverage \\
\midrule
\endfirsthead
\multicolumn{3}{l}{\textit{Continued from previous page}} \\
\toprule
Cohort & Samples & Coverage \\
\midrule
\endhead
\midrule
\multicolumn{3}{r}{\textit{Continued on next page}} \\
\endfoot
\bottomrule
\endlastfoot
Cohort A & 500 & 85$\times$ \\
Cohort B & 350 & 72$\times$ \\
\end{longtable}

\begin{xltabular}{\linewidth}{lXX}
\caption[Wide xltabular matrix.]{Wide xltabular matrix with descriptive notes.} \\
\toprule
Tool & Paradigm & Threshold \\
\midrule
\endfirsthead
\toprule
Tool & Paradigm & Threshold \\
\midrule
\endhead
\bottomrule
\endlastfoot
ExomeDepth & Beta-Binomial & BF $\ge$ 10 \\
\end{xltabular}
\end{document}
";
        zw.add_deflated("main.tex", tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();

        let proj = OverleafProject::from_zip_bytes(&zip_bytes).unwrap();
        let tables: Vec<&Table> = proj
            .full_document
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Table(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(
            tables.len(),
            3,
            "expected tabularx, longtable, and xltabular"
        );

        // Table 1: super_headers + multirow + multicolumn + clean math symbols
        let t1 = tables[0];
        assert_eq!(t1.super_headers.len(), 1);
        assert_eq!(t1.super_headers[0].1[0].v_merge, VerticalMerge::Restart);
        assert_eq!(t1.super_headers[0].1[1].col_span, 2);
        assert_eq!(t1.super_headers[0].1[2].col_span, 2);
        assert_eq!(t1.header_spans[0].v_merge, VerticalMerge::Continue);
        assert_eq!(t1.row_spans[0][0].v_merge, VerticalMerge::Restart);
        assert_eq!(t1.row_spans[1][0].v_merge, VerticalMerge::Continue);
        assert_eq!(t1.row_spans[2][0].col_span, 5);

        // Table 2 (longtable): continuation header/footer stripped cleanly (only 2 body rows!)
        assert_eq!(tables[1].rows.len(), 2);
        assert_eq!(tables[1].rows[0][2], "85×");

        // Table 3 (xltabular): parsed cleanly with clean ≥ symbol
        assert_eq!(tables[2].rows.len(), 1);
        assert_eq!(tables[2].rows[0][2], "BF ≥ 10");

        // Compile to DOCX and verify OOXML w:gridSpan, w:vMerge, landscape width, zero minification, and clean Unicode symbols
        let docx_bytes = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&docx_bytes).unwrap();
        let zr = ZipReader::from_bytes(&docx_bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();

        assert!(doc_xml.contains(r#"w:orient="landscape""#));
        assert!(doc_xml.contains(r#"<w:tblW w:w="12960" w:type="dxa"/>"#));
        assert!(doc_xml.contains(r#"<w:gridSpan w:val="2"/>"#));
        assert!(doc_xml.contains(r#"<w:gridSpan w:val="5"/>"#));
        assert!(doc_xml.contains(r#"<w:vMerge w:val="restart"/>"#));
        assert!(doc_xml.contains("<w:vMerge/>"));
        assert!(doc_xml.contains(r#"<w:sz w:val="17"/><w:szCs w:val="17"/>"#));
        assert!(doc_xml.contains("0.94 ± 0.01"));
        assert!(doc_xml.contains("≥ 0.92"));
        assert!(doc_xml.contains("0.89 × 10"));
        assert!(doc_xml.contains(r#"w:val="superscript""#));
        assert!(doc_xml.contains("≤ 0.05†"));
        assert!(doc_xml.contains("0.90‡"));
        assert!(doc_xml.contains("§ 4.2"));
        assert!(!doc_xml.contains("\\multirow"));
        assert!(!doc_xml.contains("\\multicolumn"));
        assert!(!doc_xml.contains("\\resizebox"));
        assert!(!doc_xml.contains("Continued from previous page"));
    }

    #[test]
    fn overleaf_preserves_multiline_math_environments_and_bidirectional_docx_roundtrip() {
        let mut zw = ZipWriter::new();
        let tex = r"\documentclass[12pt,a4paper]{article}
\usepackage{amsmath}
\title{Multiline Equation Visual Parity}
\author{Academic Researcher}
\begin{document}
\section{Equations}
Inline formulas $E = mc^2$, $\alpha_i + \beta^2$, $\frac{a}{b}$, and \(x^2 + y^2 = r^2\) stay inline.

\begin{align}
\label{eq:loss}
a &= b + c \tag{4.1} \\
d &= e + f \nonumber \\
g &= h + i \notag
\end{align}

\begin{align*}
f(x) &= \begin{cases} x^2 & x \ge 0 \\ -x & x < 0 \end{cases} \\
g(x) &= \begin{bmatrix} 1 & 2 \\ 3 & 4 \end{bmatrix} \begin{pmatrix} u \\ v \end{pmatrix}
\end{align*}

\begin{gather}
p = q + 1 \\
r = s + 2
\end{gather}

\begin{flalign*}
u &= v & w &= z \\
m &= n & k &= l
\end{flalign*}

\begin{multline}
x_1 + x_2 + x_3 \\
+ x_4 + x_5
\end{multline}

\begin{eqnarray*}
A & = & B + C \\
D & = & E + F
\end{eqnarray*}

\begin{equation}
\label{eq:split}
\begin{split}
S_n &= \sum_{k=1}^{n} k \\
    &= \frac{n(n+1)}{2}
\end{split}
\end{equation}

\begin{equation*}
\begin{aligned}
\mu &= \frac{1}{N} \sum_{i=1}^{N} x_i \\
\sigma^2 &= \frac{1}{N} \sum_{i=1}^{N} (x_i - \mu)^2
\end{aligned}
\end{equation*}

\[
y_1 = \alpha + \beta \\
y_2 = \gamma + \delta
\]
\end{document}
";
        zw.add_deflated("main.tex", tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();

        let proj = OverleafProject::from_zip_bytes(&zip_bytes).unwrap();

        // 1. Verify inline math stayed Inline::Math inside Block::Paragraph
        let inline_maths: Vec<&str> = proj
            .full_document
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Paragraph(inls) => Some(inls),
                _ => None,
            })
            .flat_map(|inls| inls.iter())
            .filter_map(|i| match i {
                Inline::Math(m) => Some(m.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            inline_maths,
            vec![
                "E = mc^2",
                "\\alpha_i + \\beta^2",
                "\\frac{a}{b}",
                "x^2 + y^2 = r^2"
            ]
        );

        // 2. Verify ALL 9 display math blocks preserved environment names AND explicit newlines!
        let math_blocks: Vec<&str> = proj
            .full_document
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::MathBlock(m) => Some(m.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            math_blocks.len(),
            9,
            "expected 9 display math blocks: {math_blocks:?}"
        );
        assert!(
            math_blocks[0].starts_with("\\begin{align}\n")
                && math_blocks[0].ends_with("\n\\end{align}")
        );
        assert!(math_blocks[0].contains("\\tag{4.1}"));
        assert!(math_blocks[0].contains("\\nonumber"));
        assert!(math_blocks[0].contains("\\notag"));
        assert!(!math_blocks[0].contains("\\label{"));
        assert!(
            math_blocks[1].starts_with("\\begin{align*}\n")
                && math_blocks[1].contains("\\begin{cases}")
        );
        assert!(math_blocks[2].starts_with("\\begin{gather}\n"));
        assert!(math_blocks[3].starts_with("\\begin{flalign*}\n"));
        assert!(math_blocks[4].starts_with("\\begin{multline}\n"));
        assert!(math_blocks[5].starts_with("\\begin{eqnarray*}\n"));
        assert!(
            math_blocks[6].starts_with("\\begin{equation}\n")
                && math_blocks[6].contains("\\begin{split}\n")
        );
        assert!(
            math_blocks[7].starts_with("\\begin{equation*}\n")
                && math_blocks[7].contains("\\begin{aligned}\n")
        );
        assert!(
            math_blocks[8].contains('\n'),
            "display \\[...\\] must preserve explicit newlines"
        );

        // 3. Compile LaTeX -> DOCX 1 and validate OOXML structure
        let docx1 = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&docx1).unwrap();
        let xml1 = ZipReader::from_bytes(&docx1)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert_eq!(
            xml1.matches("<m:eqArr>").count(),
            9,
            "all 9 display blocks should emit <m:eqArr>"
        );
        assert!(xml1.matches("<m:aln/>").count() >= 15);
        assert!(xml1.contains("(4.1)"));
        assert!(xml1.contains("(1)"));
        assert!(xml1.contains("(2)"));
        assert!(xml1.contains("(3)"));
        assert!(xml1.contains("(4)"));
        assert!(xml1.contains("<m:m>"));

        // 4. Reverse DOCX 1 -> Document -> LaTeX -> DOCX 2 round-trip!
        let imported1 = crate::docx::import_docx_bytes(&docx1).unwrap();
        assert_eq!(
            imported1.table_count(),
            0,
            "equation layout tables must import back as MathBlock, never as Block::Table"
        );

        let rt_inline_maths: Vec<&str> = imported1
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Paragraph(inls) => Some(inls),
                _ => None,
            })
            .flat_map(|inls| inls.iter())
            .filter_map(|i| match i {
                Inline::Math(m) => Some(m.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            rt_inline_maths.len(),
            4,
            "all 4 inline formulas must stay inline"
        );

        let rt_display_maths: Vec<&str> = imported1
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::MathBlock(m) => Some(m.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            rt_display_maths.len(),
            9,
            "all 9 display formulas must stay Block::MathBlock"
        );
        assert!(rt_display_maths[0].contains("\\tag{4.1}"));
        assert!(rt_display_maths[1].contains("\\begin{cases}"));
        assert!(rt_display_maths[1].contains("\\begin{bmatrix}"));
        assert!(rt_display_maths[1].contains("\\begin{matrix}"));
        assert!(rt_display_maths[6].contains("\\sum_{k=1}^{n}"));
        assert!(rt_display_maths[6].contains("\\frac{n(n+1)}{2}"));

        // Convert imported Document -> Markdown -> standalone LaTeX -> OverleafProject -> DOCX 2!
        let rt_md = render_markdown(&imported1);
        let rt_tex = crate::latex::markdown_to_latex(&rt_md, true);
        let mut zw2 = ZipWriter::new();
        zw2.add_deflated("main.tex", rt_tex.as_bytes()).unwrap();
        let proj2 = OverleafProject::from_zip_bytes(&zw2.finish().unwrap()).unwrap();
        let docx2 = compile_overleaf_to_docx(&proj2, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&docx2).unwrap();
        let xml2 = ZipReader::from_bytes(&docx2)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert_eq!(
            xml2.matches("<m:eqArr>").count(),
            9,
            "DOCX 2 must preserve all 9 multiline <m:eqArr> blocks"
        );
        assert_eq!(
            xml1.matches("<m:aln/>").count(),
            xml2.matches("<m:aln/>").count(),
            "DOCX 2 must preserve exact <m:aln/> alignment marker count"
        );
        assert_eq!(
            xml1.matches("<m:m>").count(),
            xml2.matches("<m:m>").count(),
            "DOCX 2 must preserve every cases/matrix <m:m> block"
        );
        assert!(xml2.contains("(4.1)"));
    }

    #[test]
    fn rt4_thesis_blocks_zip_slip_overlay_symlinks_hostile_docx_dot_leaks_and_macro_bombs() {
        let base = std::env::temp_dir().join(format!(
            "heyho_rt4_thesis_{}_{}",
            std::process::id(),
            STAGE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Zip-Slip `.zip` archive rejected fail-closed
        let mut raw_zip = Vec::new();
        let evil_name = b"../../etc/evil.tex";
        let payload = b"\\documentclass{article}\\begin{document}pwn\\end{document}";
        let crc = heyho_core::crc32::crc32(payload);
        raw_zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x0800u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x5421u16.to_le_bytes());
        raw_zip.extend_from_slice(&crc.to_le_bytes());
        raw_zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(evil_name.len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(evil_name);
        raw_zip.extend_from_slice(payload);
        let cd_off = raw_zip.len() as u32;
        raw_zip.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&20u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x0800u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0x5421u16.to_le_bytes());
        raw_zip.extend_from_slice(&crc.to_le_bytes());
        raw_zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw_zip.extend_from_slice(&(evil_name.len() as u16).to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(&0u32.to_le_bytes());
        raw_zip.extend_from_slice(evil_name);
        let cd_sz = (raw_zip.len() as u32) - cd_off;
        raw_zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        raw_zip.extend_from_slice(&1u16.to_le_bytes());
        raw_zip.extend_from_slice(&1u16.to_le_bytes());
        raw_zip.extend_from_slice(&cd_sz.to_le_bytes());
        raw_zip.extend_from_slice(&cd_off.to_le_bytes());
        raw_zip.extend_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            OverleafProject::from_zip_bytes(&raw_zip),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 2. Protected dot-file `\input{.heyho-gate.json}` & `.git/config` blocked fail-closed
        let proj_dir = base.join("proj");
        fs::create_dir_all(proj_dir.join(".git")).unwrap();
        fs::write(proj_dir.join(".heyho-gate.json"), r#"{"salt":"secret"}"#).unwrap();
        fs::write(proj_dir.join(".git/config"), "[core]\n").unwrap();
        fs::write(
            proj_dir.join("main.tex"),
            "\\documentclass{report}\n\\begin{document}\n\\input{.heyho-gate.json}\n\\end{document}\n",
        )
        .unwrap();
        assert!(matches!(
            OverleafProject::from_dir(&proj_dir),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Replace with clean main.tex to test overlays and dot-file staging exclusion
        fs::write(
            proj_dir.join("main.tex"),
            "\\documentclass{report}\n\\begin{document}\n\\chapter{Intro}\nClean text.\n\\end{document}\n",
        )
        .unwrap();
        let clean_stage = stage_overleaf_readonly_with_overlays(&proj_dir, None, None).unwrap();
        assert!(!clean_stage.stage_dir.join(".heyho-gate.json").exists());
        assert!(!clean_stage.stage_dir.join(".git").exists());
        drop(clean_stage);

        // 3. Symlink escape in `--figures-dir` and `--tables-dir` overlays rejected fail-closed
        #[cfg(unix)]
        {
            let outside = base.join("outside_secret");
            fs::create_dir_all(&outside).unwrap();
            let secret_png = outside.join("secret.png");
            let secret_tex = outside.join("secret.tex");
            fs::write(&secret_png, b"\x89PNG\r\n\x1a\n").unwrap();
            fs::write(&secret_tex, b"secret table").unwrap();

            let figs_dir = base.join("figs");
            fs::create_dir_all(&figs_dir).unwrap();
            std::os::unix::fs::symlink(&secret_png, figs_dir.join("escape.png")).unwrap();
            assert!(matches!(
                stage_overleaf_readonly_with_overlays(&proj_dir, Some(&figs_dir), None),
                Err(HeyHoError::SecurityViolation(_))
            ));

            let tbls_dir = base.join("tbls");
            fs::create_dir_all(&tbls_dir).unwrap();
            std::os::unix::fs::symlink(&secret_tex, tbls_dir.join("escape.tex")).unwrap();
            assert!(matches!(
                stage_overleaf_readonly_with_overlays(&proj_dir, None, Some(&tbls_dir)),
                Err(HeyHoError::SecurityViolation(_))
            ));
        }

        // 4. Hostile `.docx`: unclosed malformed XML O(N^2) bomb + deep nesting bomb + zip-bomb
        let mut zw_mal = ZipWriter::new();
        let bad_xml = format!(
            "<?xml version=\"1.0\"?><w:document><w:body>{}</w:body></w:document>",
            "<w:p>".repeat(5_000)
        );
        zw_mal
            .add_deflated("word/document.xml", bad_xml.as_bytes())
            .unwrap();
        let mal_docx = zw_mal.finish().unwrap();
        let t_mal = std::time::Instant::now();
        assert!(OverleafProject::from_docx_bytes(&mal_docx, "hostile").is_err());
        assert!(
            t_mal.elapsed().as_millis() < 2_000,
            "malformed .docx must fail fast in O(N), took {} ms",
            t_mal.elapsed().as_millis()
        );

        let mut zw_bomb = ZipWriter::new();
        let zeros = vec![b'A'; 16 * 1024];
        zw_bomb.add_deflated("word/document.xml", &zeros).unwrap();
        let mut bomb_docx = zw_bomb.finish().unwrap();
        // Patch Central Directory uncompressed size to 5 MiB (> 200x ratio over ~100-byte payload)
        let cd_off = bomb_docx
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory signature");
        bomb_docx[cd_off + 24..cd_off + 28].copy_from_slice(&(5 * 1024 * 1024u32).to_le_bytes());
        assert!(matches!(
            OverleafProject::from_docx_bytes(&bomb_docx, "bomb"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        // Also verify > 64 MiB single-entry uncompressed size cap fails closed
        bomb_docx[cd_off + 24..cd_off + 28].copy_from_slice(&(70 * 1024 * 1024u32).to_le_bytes());
        assert!(matches!(
            OverleafProject::from_docx_bytes(&bomb_docx, "bomb_64m"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 5. Self-recursive & exponential macro bomb terminates bounded in < 100 ms
        let mut rec_macros = BTreeMap::new();
        rec_macros.insert("loopm".into(), r"\loopm\loopm\loopm\loopm".into());
        let t_mac = std::time::Instant::now();
        let expanded = expand_macros_bounded(r"\loopm", &rec_macros);
        assert!(expanded.len() <= MAX_EXPANDED_BYTES);
        assert!(t_mac.elapsed().as_millis() < 2_000);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn waveo_texmf_allowlist_images_mirror_13part_splits_and_zero_audit_leaks() {
        let base = std::env::temp_dir().join(format!(
            "heyho_waveo_fix_{}_{}",
            std::process::id(),
            STAGE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let proj = base.join("thesis_proj");
        fs::create_dir_all(proj.join(".texmf")).unwrap();
        fs::create_dir_all(proj.join(".git")).unwrap();
        fs::create_dir_all(proj.join(".ssh")).unwrap();
        fs::create_dir_all(proj.join("frontmatter")).unwrap();
        fs::create_dir_all(proj.join("chapters")).unwrap();
        fs::create_dir_all(proj.join("appendices")).unwrap();

        fs::write(proj.join(".texmf/custom.sty"), "% style\n").unwrap();
        fs::write(proj.join(".texmf/.hidden"), "blocked\n").unwrap();
        fs::write(proj.join(".git/config"), "[core]\n").unwrap();
        fs::write(proj.join(".ssh/config"), "Host none\n").unwrap();
        fs::write(proj.join(".env"), "TEST_FLAG=0\n").unwrap();
        fs::write(proj.join(".heyho-gate.json"), "{}\n").unwrap();
        fs::write(
            proj.join("frontmatter/titlepage.tex"),
            "\\begin{titlepage}\\includegraphics[width=0.4\\textwidth]{images/wits-logo.png}\\end{titlepage}\n",
        )
        .unwrap();
        fs::write(
            proj.join("frontmatter/declaration.tex"),
            concat!(
                "\\chapter*{Declaration}\n",
                "I declare this work original.\n",
                "\\begin{flushright}\n",
                "  \\rule{7cm}{0.4pt} \\\\\n",
                "  \\textbf{Candidate Name} \\\\\n",
                "  (Signature) \\\\[0.6cm]\n",
                "  \\rule{2cm}{0.4pt}\\ day of\\ \\rule{3.5cm}{0.4pt}\\ 2027\n",
                "\\end{flushright}\n",
            ),
        )
        .unwrap();
        fs::write(
            proj.join("chapters/ch1.tex"),
            concat!(
                "\\chapter{Introduction}\n",
                "Inline matrix \\begin{pmatrix} 1 & 2 \\\\ 3 & 4 \\end{pmatrix} and cases:\n",
                "\\begin{cases} x & x \\ge 0 \\\\ -x & x < 0 \\end{cases}\n",
                "\\begin{equation}\nF_1 = \\frac{2 \\cdot TP}{2 \\cdot TP + FP + FN}\n\\end{equation}\n",
                "\\afterpage{\\clearpage\n\\begin{landscape}\n",
                "\\begin{table}[htbp]\n\\caption[Metrics]{Metrics.}\\begin{tabular}{lc}\\toprule A & B \\\\\\midrule 1 & 2 \\\\\\bottomrule\\end{tabular}\n",
                "\\par\\noindent\\begin{minipage}{\\linewidth}\\scriptsize Note.\\end{minipage}\n",
                "\\end{table}\n\\end{landscape}}\n",
            ),
        )
        .unwrap();
        fs::write(
            proj.join("appendices/app_a.tex"),
            "\\chapter{Governance}\nEthics clearance.\n",
        )
        .unwrap();
        fs::write(
            proj.join("appendices/app_b.tex"),
            "\\chapter{Specifications}\nSpecs.\n",
        )
        .unwrap();
        fs::write(
            proj.join("appendices/app_c.tex"),
            "\\chapter{Supplementary Benchmarks}\n\\input{appendices/table_b5_extra.tex}\n\\input{appendices/table_b6_extra.tex}\n",
        )
        .unwrap();
        fs::write(
            proj.join("appendices/table_b5_extra.tex"),
            "\\begin{table}[htbp]\\begin{tabular}{lc}\\toprule K & V \\\\\\midrule A & 1 \\\\\\bottomrule\\end{tabular}\\end{table}\n",
        )
        .unwrap();
        fs::write(
            proj.join("appendices/table_b6_extra.tex"),
            "\\begin{table}[htbp]\\begin{tabular}{lc}\\toprule K & V \\\\\\midrule B & 2 \\\\\\bottomrule\\end{tabular}\\end{table}\n",
        )
        .unwrap();
        fs::write(
            proj.join("main.tex"),
            concat!(
                "\\documentclass{report}\n\\begin{document}\n",
                "\\input{frontmatter/titlepage}\n",
                "\\input{frontmatter/declaration}\n",
                "\\pagenumbering{arabic}\n",
                "\\include{chapters/ch1}\n",
                "\\printbibliography\n",
                "\\appendix\n",
                "\\input{appendices/app_a}\n",
                "\\input{appendices/app_b}\n",
                "\\input{appendices/app_c}\n",
                "\\end{document}\n",
            ),
        )
        .unwrap();

        let figs = base.join("figs");
        fs::create_dir_all(&figs).unwrap();
        let real_png = crate::pdf_native::svg_to_png_bytes(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><rect width="32" height="32" fill="#0072b2"/></svg>"##,
            72,
        )
        .unwrap();
        fs::write(figs.join("wits-logo.png"), &real_png).unwrap();

        // 1. Staging preserves ONLY `.texmf/custom.sty` while blocking `.git`, `.ssh`, `.env`,
        // `.heyho-gate.json`, `.texmf/.hidden`, AND mirrors `images/wits-logo.png`!
        let staged =
            stage_overleaf_readonly_with_overlays_and_texmf(&proj, Some(&figs), None, None)
                .unwrap();
        assert!(staged.stage_dir.join(".texmf/custom.sty").is_file());
        assert!(!staged.stage_dir.join(".texmf/.hidden").exists());
        assert!(!staged.stage_dir.join(".git").exists());
        assert!(!staged.stage_dir.join(".ssh").exists());
        assert!(!staged.stage_dir.join(".env").exists());
        assert!(!staged.stage_dir.join(".heyho-gate.json").exists());
        assert!(staged.stage_dir.join("images/wits-logo.png").is_file());

        // Verify TEXINPUTS / INDEXSTYLE search-path builder preserves trailing separator and existing path
        let ti_none = build_texmf_search_path(None);
        assert!(ti_none.starts_with(".:./.texmf//:") || ti_none.starts_with(".;./.texmf//;"));
        let ti_prev = build_texmf_search_path(Some("/custom/tex"));
        assert!(ti_prev.contains("/custom/tex"));
        assert!(ti_prev.ends_with(':') || ti_prev.ends_with(';'));

        // 2. Partitioning keeps nested `appendices/table_b5_extra.tex` & `table_b6_extra.tex`
        // inside Appendix C (NO spurious Appendix D / E)!
        let loaded = OverleafProject::from_dir(&staged.stage_dir).unwrap();
        let slugs: Vec<&str> = loaded.parts.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(
            slugs,
            vec![
                "00_Front_Matter",
                "01_Chapter_1",
                "02_Consolidated_References",
                "03_Appendix_A",
                "04_Appendix_B",
                "05_Appendix_C",
            ]
        );

        // 3. Full DOCX passes audit with ZERO LATEX_LEAK errors, ZERO placeholder images, and ZERO warnings!
        let full_docx = compile_overleaf_to_docx(&loaded, &DocxOptions::default()).unwrap();
        drop(staged);
        let rep = crate::audit::audit_docx(&full_docx, None);
        assert!(rep.passed, "audit issues: {:?}", rep.issues);
        assert!(
            rep.issues.is_empty(),
            "expected 0 errors and 0 warnings, got: {:?}",
            rep.issues
        );

        // 4. DOCX with H1 `# Technical Appendices` + H2 `Appendix A/B/C` splits into exact 13 parts!
        let mut md_thesis = String::from(
            "# Declaration\n\nDecl.\n\n# Abstract\n\nAbs.\n\n# Nomenclature and Abbreviations\n\nNom.\n\n",
        );
        for c in 1..=8 {
            md_thesis.push_str(&format!("# Chapter {c}: Title {c}\n\nBody {c}.\n\n"));
        }
        md_thesis.push_str("# Consolidated References\n\nRef 1.\n\n");
        md_thesis.push_str("# Technical Appendices\n\n");
        md_thesis.push_str("## Appendix A: Governance\n\nGov.\n\n");
        md_thesis.push_str("## Appendix B: Specifications\n\nSpec.\n\n");
        md_thesis.push_str("## Appendix C: Supplementary Benchmarks\n\nBench.\n\n");
        let thesis_docx =
            crate::docx::markdown_to_docx_bytes(&md_thesis, &DocxOptions::default()).unwrap();
        let docx_proj = OverleafProject::from_docx_bytes(&thesis_docx, "Full_Thesis").unwrap();
        let docx_slugs: Vec<&str> = docx_proj.parts.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(
            docx_slugs,
            vec![
                "00_Front_Matter",
                "01_Chapter_1",
                "02_Chapter_2",
                "03_Chapter_3",
                "04_Chapter_4",
                "05_Chapter_5",
                "06_Chapter_6",
                "07_Chapter_7",
                "08_Chapter_8",
                "09_Consolidated_References",
                "10_Appendix_A",
                "11_Appendix_B",
                "12_Appendix_C",
            ]
        );

        // Generic DOCX without thesis structure retains clean H1 fallback.
        let generic_docx = crate::docx::markdown_to_docx_bytes(
            "# Overview\n\nText A.\n\n# Methods\n\nText B.\n",
            &DocxOptions::default(),
        )
        .unwrap();
        let gen_proj = OverleafProject::from_docx_bytes(&generic_docx, "Generic").unwrap();
        let gen_slugs: Vec<&str> = gen_proj.parts.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(gen_slugs, vec!["01_Chapter_1", "02_Chapter_2"]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prose_subscripts_and_superscripts_emit_native_vertalign_not_inline_omml_equations() {
        let mut zw = ZipWriter::new();
        let tex = r"\documentclass[12pt,a4paper]{report}
\title{Subscript and Superscript Parity}
\author{Academic Researcher}
\begin{document}
\chapter{Results}
Prose metrics $F_1 = 0.94$, $R^2 = 0.96$, $p < 10^{-5}$, $\pi_{\text{EM}}$, H\textsubscript{2}O, and Brand\textsuperscript{TM} stay native Word text runs, whereas $\frac{a}{b}$ and display math stay OMML:
\begin{equation}
E = m c^2
\end{equation}
\end{document}
";
        zw.add_deflated("main.tex", tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();
        let proj = OverleafProject::from_zip_bytes(&zip_bytes).unwrap();
        let docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&docx).unwrap();
        let zr = ZipReader::from_bytes(&docx).unwrap();
        let xml = zr.read_text("word/document.xml").unwrap();

        // Simple inline sub/sup + \textsubscript/\textsuperscript emit native Word <w:vertAlign>
        assert!(xml.contains(r#"<w:vertAlign w:val="subscript"/>"#));
        assert!(xml.contains(r#"<w:vertAlign w:val="superscript"/>"#));
        assert!(xml.contains(">1</w:t>"));
        assert!(xml.contains(">2</w:t>"));
        assert!(xml.contains(">−5</w:t>"));
        assert!(xml.contains(">EM</w:t>"));
        assert!(xml.contains(">TM</w:t>"));

        // Exactly ONE inline <m:oMath> (for \frac{a}{b}) + ONE display <m:oMathPara> (for E = mc^2)
        let omath_para = xml.matches("</m:oMathPara>").count();
        let omath_all = xml.matches("<m:oMath>").count() + xml.matches("<m:oMath ").count();
        assert_eq!(omath_para, 1, "expected 1 display equation");
        assert_eq!(
            omath_all - omath_para,
            1,
            "only stacked \\frac should be inline OMML; simple sub/sup must be vertAlign runs"
        );

        // Round-trip DOCX import preserves native Inline::Subscript and Inline::Superscript
        let roundtrip = crate::docx::import_docx_bytes(&docx).unwrap();
        let has_sub = roundtrip.blocks.iter().any(|b| match b {
            Block::Paragraph(inls) => inls.iter().any(|i| matches!(i, Inline::Subscript(_))),
            _ => false,
        });
        let has_sup = roundtrip.blocks.iter().any(|b| match b {
            Block::Paragraph(inls) => inls.iter().any(|i| matches!(i, Inline::Superscript(_))),
            _ => false,
        });
        assert!(has_sub, "DOCX round-trip must preserve Inline::Subscript");
        assert!(has_sup, "DOCX round-trip must preserve Inline::Superscript");
    }

    #[test]
    fn granular_frontmatter_split_zero_leaks_and_zip_image_hydration() {
        let mut zw = heyho_core::zip::ZipWriter::new();
        // Minimal valid 1x1 PNG (69 bytes, real PNG signature + IHDR + IDAT + IEND)
        let png_1x1: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        zw.add_stored("images/logo.png", png_1x1).unwrap();
        zw.add_stored(
            "references.bib",
            br#"@article{ozden2022,
  author = {{\"O}zden, F. and {\c{C}}i{\c{c}}ek, A.E.},
  year = {2022},
  title = {Deep CNV calling},
  journal = {Genome Research}
}
"#,
        )
        .unwrap();
        let main_tex = concat!(
            "\\documentclass[11pt,a4paper]{report}\n",
            "\\addbibresource{references.bib}\n",
            "\\begin{document}\n",
            "\\begin{titlepage}\n",
            "\\includegraphics[width=0.4\\textwidth]{images/logo.png}\n",
            "\\textbf{\\MakeUppercase{Doctoral Thesis Title}}\n",
            "\\end{titlepage}\n",
            "\\pagenumbering{roman}\n",
            "\\chapter*{Declaration}\n",
            "\\addcontentsline{toc}{chapter}{Declaration}\n",
            "\\begin{tcolorbox}[\n",
            "  colback=blue!4!white,\n",
            "  colframe=NavyBlue,\n",
            "  boxrule=0.8pt\n",
            "]\n",
            "Declaration body citing \\parencite{ozden2022}.\n",
            "\\end{tcolorbox}\n",
            "\\chapter*{Abstract}\n",
            "\\addcontentsline{toc}{chapter}{Abstract}\n",
            "\\textbf{Derived from Chapter~\\ref{ch:intro}:} Range $0.6931\\text{--}0.7346$ MCC in $15.38$\\,h.\n",
            "\\tableofcontents\n",
            "\\listoffigures\n",
            "\\listoftables\n",
            "\\renewcommand{\\nomname}{Nomenclature}\n",
            "\\printnomenclature\n",
            "\\nomenclature{CNV}{Copy Number Variation}\n",
            "\\nomenclature{ES}{Exome Sequencing}\n",
            "\\pagenumbering{arabic}\n",
            "\\chapter{Introduction}\\label{ch:intro}\n",
            "\\begin{figure}\\includegraphics{images/logo.png}\\caption[Logo short]{Logo full.}\\label{fig:logo}\\end{figure}\n",
            "\\begin{table}\\caption[Summary short]{Summary full.}\\label{tab:sum}\n",
            "\\begin{tabular}{ll}\\toprule Metric & Value \\\\\\midrule $\\hat{p} \\in [0,1]$ & $\\num{90}$ \\newline samples \\\\\\bottomrule\\end{tabular}\n",
            "\\end{table}\n",
            "\\printbibliography[title={Consolidated References}]\n",
            "\\appendix\n",
            "\\chapter{Governance}\\label{app:gov}\n",
            "Ethics text.\n",
            "\\end{document}\n",
        );
        zw.add_stored("main.tex", main_tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();

        let proj = OverleafProject::from_zip_bytes(&zip_bytes).unwrap();
        let full_docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        let full_zr = ZipReader::from_bytes(&full_docx).unwrap();
        let full_xml = full_zr.read_text("word/document.xml").unwrap();

        // Zero raw TeX / tcolorbox / nomenclature / bold-link / BibTeX accent leaks
        assert!(
            !full_xml.contains("colback="),
            "tcolorbox options must not leak"
        );
        assert!(
            !full_xml.contains("\\addcontentsline"),
            "addcontentsline must not leak"
        );
        assert!(
            !full_xml.contains("\\nomenclature"),
            "raw nomenclature macro must not leak"
        );
        assert!(
            !full_xml.contains("\\newline"),
            "raw newline macro must not leak"
        );
        assert!(
            !full_xml.contains("\\,"),
            "raw thin space macro must not leak"
        );
        assert!(
            !full_xml.contains("\\num"),
            "raw siunitx num macro must not leak"
        );
        assert!(
            !full_xml.contains("](#ch_intro)"),
            "markdown link inside bold must not leak"
        );
        assert!(
            full_xml.contains("0.6931–0.7346"),
            "numeric range must convert to en-dash prose"
        );
        assert!(
            full_xml.contains("Copy Number Variation"),
            "nomenclature table must be emitted"
        );
        assert!(full_xml.contains("Özden"), "BibTeX umlaut must decode");
        assert!(full_xml.contains("Çiçek"), "BibTeX cedilla must decode");
        assert!(
            full_zr
                .get("word/media/image1.png")
                .is_some_and(|e| e.data.len() == png_1x1.len()),
            "ZIP PNG must be hydrated directly instead of placeholder SVG"
        );

        // Granular per-front-matter split emits individual front-matter DOCXs + full-thesis LOF/LOT
        let split =
            compile_overleaf_split_docx_with_frontmatter(&proj, &DocxOptions::default(), true)
                .unwrap();
        let names: Vec<&str> = split.files.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"00a_Title_Page.docx"), "got {names:?}");
        assert!(names.contains(&"00b_Declaration.docx"), "got {names:?}");
        assert!(names.contains(&"00c_Abstract.docx"), "got {names:?}");
        assert!(
            names.contains(&"00d_Table_of_Contents.docx"),
            "got {names:?}"
        );
        assert!(names.contains(&"00e_List_of_Figures.docx"), "got {names:?}");
        assert!(names.contains(&"00f_List_of_Tables.docx"), "got {names:?}");
        assert!(names.contains(&"00g_Nomenclature.docx"), "got {names:?}");
        assert!(names.contains(&"01_Chapter_1.docx"), "got {names:?}");
        assert!(
            names.contains(&"02_Consolidated_References.docx"),
            "got {names:?}"
        );
        assert!(names.contains(&"03_Appendix_A.docx"), "got {names:?}");

        let lof_bytes = &split
            .files
            .iter()
            .find(|(n, _)| n == "00e_List_of_Figures.docx")
            .unwrap()
            .1;
        let lof_xml = ZipReader::from_bytes(lof_bytes)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert!(
            lof_xml.contains("Logo short"),
            "standalone LOF must contain thesis figures"
        );
        assert!(
            !lof_xml.contains("PAGEREF"),
            "standalone LOF must not emit broken cross-file PAGEREF"
        );

        let lot_bytes = &split
            .files
            .iter()
            .find(|(n, _)| n == "00f_List_of_Tables.docx")
            .unwrap()
            .1;
        let lot_xml = ZipReader::from_bytes(lot_bytes)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert!(
            lot_xml.contains("Summary short"),
            "standalone LOT must contain thesis tables"
        );
        assert!(
            !lot_xml.contains("PAGEREF"),
            "standalone LOT must not emit broken cross-file PAGEREF"
        );
    }

    #[test]
    fn lossless_equations_negative_setcounter_rowcolor_siunitx_and_table_footnotes() {
        let png_1x1: &[u8] = &[
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78,
            0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d,
            0xb0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
        ];
        let mut zw = heyho_core::zip::ZipWriter::new();
        zw.add_stored("images/logo.png", png_1x1).unwrap();
        let main_tex = concat!(
            "\\documentclass[11pt,a4paper]{report}\n",
            "\\begin{document}\n",
            "\\chapter{Methods}\\label{ch:meth}\n",
            "See Table~\\ref{tab:a0}, Figure~\\ref{fig:a0}, $+\\ln \\bar{w} = +1.881$, and Eq.~\\eqref{eq:sub}.\n",
            "\\begin{equation}\n",
            "w_{\\text{fold}} = \\text{scale\\textunderscore{}pos\\textunderscore{}weight} = \\frac{N_{\\text{neg}}}{N_{\\text{pos}}}\n",
            "\\label{eq:fold}\n",
            "\\end{equation}\n",
            "\\begin{subequations}\n",
            "\\label{eq:sub}\n",
            "\\begin{align}\n",
            "\\text{Recall} &= \\frac{\\text{TP}}{\\text{TP}+\\text{FN}} \\\\[0.35em]\n",
            "N_{\\text{events}} &= \\left\\lceil \\frac{\\bigl(a+b\\bigr)^2}{c} \\right\\rceil = \\mathbf{66\\text{ truth events}}\n",
            "\\end{align}\n",
            "\\end{subequations}\n",
            "\\begin{equation*}\n",
            "\\text{QUAL} = \\begin{cases} \\text{missing (VCF \\enquote{\\code{.}})}, & x < 0 \\\\ 1, & x \\ge 0 \\end{cases}\n",
            "\\end{equation*}\n",
            "\\appendix\n",
            "\\chapter{Supplementary Benchmarks}\\label{app:bench}\n",
            "\\setcounter{figure}{-1}\n",
            "\\setcounter{table}{-1}\n",
            "\\begin{table}\\caption[Master overview]{Master table.}\\label{tab:a0}\n",
            "\\begin{tabular}{lll}\n",
            "\\toprule\n",
            "\\shortstack[l]{\\textbf{Cohort}\\\\$\\bar{w}=148.08$\\\\$+\\ln \\bar{w}=+4.998$} & FP & Note \\\\\n",
            "\\midrule\n",
            "\\rowcolor{processfill} \\textbf{Combo~108} & \\num{8667} & $^{\\S}$Caller sets \\textbf{\\code{apptainer}} \\\\\n",
            "\\bottomrule\n",
            "\\multicolumn{3}{p{\\dimexpr\\textwidth-2\\tabcolsep\\relax}}{\\scriptsize $^{\\ddagger}$`---' span is \\textbf{15.38~h} (\\code{wchar}) across \\num{183485} calls.} \\\\\n",
            "\\end{tabular}\n",
            "\\end{table}\n",
            "\\begin{figure}\\includegraphics{images/logo.png}\\caption[Master fig]{Master figure.}\\label{fig:a0}\\end{figure}\n",
            "\\end{document}\n",
        );
        zw.add_stored("main.tex", main_tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();

        let proj = OverleafProject::from_zip_bytes_with_dpi(&zip_bytes, 600).unwrap();
        let docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        let xml = ZipReader::from_bytes(&docx)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();

        // Chapter-scoped equation tags including subequations (1.1), (1.2a), (1.2b)
        assert!(xml.contains("(1.1)"), "missing (1.1) eq tag");
        assert!(xml.contains("(1.2a)"), "missing (1.2a) subeq tag");
        assert!(xml.contains("(1.2b)"), "missing (1.2b) subeq tag");
        assert!(
            xml.contains("scale_pos_weight"),
            "textunderscore must decode"
        );
        assert!(xml.contains("66"), "mathbf digits missing");
        assert!(
            xml.contains("truth events"),
            "nested \\text inside \\mathbf must decode"
        );
        for leaked in [
            "textunderscore",
            "enquote",
            "\\code",
            "bigl",
            "bigr",
            "lceil",
            "rceil",
            "\\SCaller",
            "\\lnw",
            "**15.38",
            "15.38~h",
            "`wchar`",
            "`apptainer`",
        ] {
            assert!(!xml.contains(leaked), "leaked token `{leaked}` in DOCX XML");
        }

        // Negative \setcounter{-1} -> Table A.0, Figure A.0 + resolved cross-refs
        assert!(xml.contains("Table A.0"), "missing Table A.0");
        assert!(xml.contains("Figure A.0"), "missing Figure A.0");
        // \rowcolor row preserved + #E8F5E9 shading + bold cell + siunitx thousands separator + table footnote extracted
        assert!(
            xml.contains("Combo 108"),
            "\\rowcolor row must be preserved"
        );
        assert!(
            xml.contains(r#"w:fill="E8F5E9""#),
            "\\rowcolor row must emit #E8F5E9 processfill shading"
        );
        assert!(
            xml.contains(r#"<w:b/>"#),
            "table body bold cells must emit <w:b/>"
        );
        assert!(
            xml.contains("8,667"),
            "\\num{{8667}} must format with thousands comma"
        );
        assert!(
            xml.contains("183,485"),
            "\\num{{183485}} must format with thousands comma"
        );
        assert!(xml.contains("§Caller sets"), "$^{{\\S}}$ must convert to §");
        assert!(
            xml.contains("15.38 h"),
            "footnote bold/tilde must clean properly"
        );
    }

    #[test]
    fn table_cells_preserve_structural_inline_omml_while_keeping_simple_subscripts_native() {
        let tex = r"\documentclass{article}
\begin{document}
\begin{table}
\caption{Feature Formulas}
\begin{tabular}{ll}
\toprule
Feature & Formula \\
\midrule
Mean Qual & $\frac{1}{k}\sum_{c\in\text{Supported}} \text{QUAL}_{\text{norm},c}$ \\
GC Fraction & $\text{GC} = \frac{G+C}{A+T+G+C}$ \\
Metric & $F_2$ at $p < 10^{-5}$ \\
\bottomrule
\end{tabular}
\end{table}
\end{document}";
        let mut zw = heyho_core::zip::ZipWriter::new();
        zw.add_stored("main.tex", tex.as_bytes()).unwrap();
        let zip_bytes = zw.finish().unwrap();
        let proj = OverleafProject::from_zip_bytes_with_dpi(&zip_bytes, 300).unwrap();
        let docx = compile_overleaf_to_docx(&proj, &DocxOptions::default()).unwrap();
        let xml = ZipReader::from_bytes(&docx)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert!(
            xml.contains("<m:f>"),
            "table cell structural \\frac must emit native OMML <m:f>"
        );
        assert!(
            xml.contains("<m:nary>"),
            "table cell structural \\sum must emit native OMML <m:nary>"
        );
        assert!(
            xml.contains(r#"w:val="subscript""#),
            "simple $F_2$ in table cell must remain native Word subscript"
        );
        assert!(
            xml.contains(r#"w:val="superscript""#),
            "simple $10^{{-5}}$ in table cell must remain native Word superscript"
        );
    }
}
