//! **QuillBinder ↔ Typeset Studio** — Lossless Bidirectional `.scriv` ↔ Overleaf `.zip` Structural Mapper.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict `safe_join` and
//!   `validate_zip_entry_name` containment; fail-closed XXE/DTD rejection; bounded binder depth (<=64);
//!   Trash exclusion; non-compiled `Research/LaTeX-Build/` isolation so LaTeX preambles never pollute Draft prose.
//!
//! Maps Scrivener 2/3 binder hierarchies cleanly to modular Overleaf LaTeX `.zip` layouts
//! (`main.tex`, `frontmatter/`, `chapters/`, `appendices/`, `figures/`, `tables/`, `references.bib`,
//! `unused/`, `research/`, `.scriv_metadata.json`) and back without losing chapters, scenes,
//! synopses, notes, labels, statuses, preambles, or non-compiled research assets.

use crate::find_matching_xml_close;
use crate::latex::{latex_escape, latex_to_markdown, markdown_to_latex};
use crate::scrivener::{markdown_to_rtf, rtf_bytes_to_markdown};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, atomic_write_bytes, safe_join};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::xml::{extract_attr, xml_escape, xml_unescape};
use heyho_core::zip::{reject_xml_dtd_and_entities, validate_zip_entry_name, ZipReader, ZipWriter};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

const MAX_BINDER_DEPTH: usize = 64;
const META_SIDECAR_NAME: &str = ".scriv_metadata.json";

/// Structural mapping profile governing how Scrivener scenes map to LaTeX subdivisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrivOverleafMode {
    /// Auto-detect `Academic` vs `Fiction` from binder structure, citations, equations, and headings.
    Auto,
    /// Folders -> `\chapter{}`; nested Text documents -> `\section{}` / `\subsection{}` / `\subsubsection{}`.
    Academic,
    /// Folders -> `\chapter{}`; nested Text documents -> scenes separated by `\scenebreak` (no numbered sections).
    Fiction,
}

impl ScrivOverleafMode {
    /// Parses `"auto"`, `"academic"`, or `"fiction"` (case-insensitive).
    #[must_use]
    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "academic" | "thesis" | "paper" => Some(Self::Academic),
            "fiction" | "novel" | "book" => Some(Self::Fiction),
            _ => None,
        }
    }

    /// Canonical lowercase label for CLI/JSON reporting.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Academic => "academic",
            Self::Fiction => "fiction",
        }
    }
}

/// One recursive node in a Scrivener 2/3 binder tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrivBinderNode {
    pub uuid: String,
    pub item_type: String,
    pub title: String,
    pub include_in_compile: bool,
    pub synopsis: String,
    pub notes: String,
    pub label: String,
    pub status: String,
    pub target_words: usize,
    pub markdown: String,
    pub raw_rel_path: Option<String>,
    pub raw_bytes: Option<Vec<u8>>,
    pub children: Vec<ScrivBinderNode>,
}

/// Full hierarchical representation of a Scrivener `.scriv` project.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrivBinderTree {
    pub title: String,
    pub draft: Vec<ScrivBinderNode>,
    pub research: Vec<ScrivBinderNode>,
    pub trash: Vec<ScrivBinderNode>,
    pub latex_build_files: Vec<(String, Vec<u8>)>,
    pub research_binary_files: Vec<(String, Vec<u8>)>,
}

/// Summary report emitted after `.scriv` <-> Overleaf `.zip` structural conversion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrivOverleafReport {
    pub direction: String,
    pub resolved_mode: ScrivOverleafMode,
    pub project_title: String,
    pub chapters: usize,
    pub scenes: usize,
    pub frontmatter_items: usize,
    pub appendix_items: usize,
    pub research_assets: usize,
    pub latex_build_files: usize,
    pub excluded_items: usize,
    pub metadata_preserved: bool,
    pub files_written: Vec<String>,
}

impl ScrivOverleafReport {
    /// Serializes this conversion report to a [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("direction".into(), JsonValue::String(self.direction.clone()));
        m.insert(
            "mode".into(),
            JsonValue::String(self.resolved_mode.as_str().into()),
        );
        m.insert(
            "project_title".into(),
            JsonValue::String(self.project_title.clone()),
        );
        m.insert("chapters".into(), JsonValue::Number(self.chapters as f64));
        m.insert("scenes".into(), JsonValue::Number(self.scenes as f64));
        m.insert(
            "frontmatter_items".into(),
            JsonValue::Number(self.frontmatter_items as f64),
        );
        m.insert(
            "appendix_items".into(),
            JsonValue::Number(self.appendix_items as f64),
        );
        m.insert(
            "research_assets".into(),
            JsonValue::Number(self.research_assets as f64),
        );
        m.insert(
            "latex_build_files".into(),
            JsonValue::Number(self.latex_build_files as f64),
        );
        m.insert(
            "excluded_items".into(),
            JsonValue::Number(self.excluded_items as f64),
        );
        m.insert(
            "metadata_preserved".into(),
            JsonValue::Bool(self.metadata_preserved),
        );
        m.insert(
            "files_written".into(),
            JsonValue::Array(
                self.files_written
                    .iter()
                    .map(|f| JsonValue::String(f.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug, Default)]
struct StoredNodeMeta {
    uuid: String,
    title: String,
    item_type: String,
    include_in_compile: bool,
    synopsis: String,
    notes: String,
    label: String,
    status: String,
    target_words: usize,
}

fn slugify(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

fn make_deterministic_uuid(counter: &mut usize) -> String {
    *counter += 1;
    let n = *counter;
    format!("{n:08X}-5C12-4000-8000-{n:012X}")
}

fn is_frontmatter_name(title: &str) -> bool {
    let low = title.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "front matter"
            | "frontmatter"
            | "preliminaries"
            | "title page"
            | "abstract"
            | "acknowledgements"
            | "acknowledgments"
            | "dedication"
            | "preface"
            | "declaration"
            | "nomenclature"
            | "abbreviations"
    ) || low.starts_with("front matter")
        || low.starts_with("frontmatter")
}

fn is_appendix_name(title: &str) -> bool {
    let low = title.trim().to_ascii_lowercase();
    low == "appendix"
        || low == "appendices"
        || low == "back matter"
        || low == "backmatter"
        || low.starts_with("appendix ")
        || low.starts_with("appendices")
        || low.starts_with("supplementary")
}

fn is_latex_build_path(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or(&low);
    matches!(base, "preamble.tex" | "latexmkrc" | ".latexmkrc" | "makefile")
        || low.ends_with(".cls")
        || low.ends_with(".sty")
        || low.ends_with(".bst")
        || low.ends_with(".csl")
        || low.ends_with(".def")
        || low.ends_with(".clo")
        || low.starts_with("texmf/")
}

fn is_figure_asset(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.ends_with(".png")
        || low.ends_with(".jpg")
        || low.ends_with(".jpeg")
        || low.ends_with(".svg")
        || low.ends_with(".eps")
        || (low.ends_with(".pdf") && (low.contains("fig") || low.starts_with("images/")))
}

fn is_table_asset(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.ends_with(".csv")
        || low.ends_with(".tsv")
        || (low.starts_with("tables/") && low.ends_with(".tex"))
}

fn is_bib_asset(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.ends_with(".bib") || low.ends_with(".ris")
}

fn extract_tag_text(slice: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = slice.find(&open)?;
    let gt = slice[start..].find('>')?;
    let body_start = start + gt + 1;
    let end = slice[body_start..].find(&close)?;
    Some(xml_unescape(slice[body_start..body_start + end].trim()))
}

fn parse_binder_children(
    xml: &str,
    prefix_low: &str,
    lookup: &HashMap<String, &[u8]>,
    depth: usize,
) -> Result<Vec<ScrivBinderNode>> {
    if depth > MAX_BINDER_DEPTH {
        return Err(HeyHoError::InvalidFormat(format!(
            "Scrivener binder nesting exceeds maximum supported depth ({MAX_BINDER_DEPTH})"
        )));
    }
    let mut nodes = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<BinderItem ") {
        let start = pos + rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt_rel + 1;
        let open_tag = &xml[start..open_end];
        let is_self_closing = open_tag.ends_with("/>");
        let item_type = extract_attr(open_tag, "Type").unwrap_or_else(|| "Text".into());
        let uuid = extract_attr(open_tag, "UUID")
            .or_else(|| extract_attr(open_tag, "ID"))
            .unwrap_or_default();

        let (inner, next_pos) = if is_self_closing {
            ("", open_end)
        } else if let Some((close_start, close_end)) =
            find_matching_xml_close(xml, "BinderItem", open_end)
        {
            (&xml[open_end..close_start], close_end)
        } else {
            (&xml[open_end..], xml.len())
        };
        pos = next_pos;

        if uuid.is_empty() {
            continue;
        }

        // Split own metadata header from `<Children>` so child titles never shadow parent titles.
        let (header_slice, children_slice) = if let Some(c_rel) = inner.find("<Children>") {
            let c_start = c_rel + "<Children>".len();
            let c_end = find_matching_xml_close(inner, "Children", c_start)
                .map(|(cs, _)| cs)
                .unwrap_or(inner.len());
            (&inner[..c_rel], Some(&inner[c_start..c_end]))
        } else {
            (inner, None)
        };

        let title = extract_tag_text(header_slice, "Title").unwrap_or_else(|| uuid.clone());
        let include_in_compile = extract_tag_text(header_slice, "IncludeInCompile")
            .map(|v| !v.eq_ignore_ascii_case("no") && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        let label = extract_tag_text(header_slice, "Label")
            .or_else(|| extract_tag_text(header_slice, "LabelID"))
            .unwrap_or_default();
        let status = extract_tag_text(header_slice, "Status")
            .or_else(|| extract_tag_text(header_slice, "StatusID"))
            .unwrap_or_default();
        let target_words = extract_tag_text(header_slice, "Target")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);

        let uuid_low = uuid.to_ascii_lowercase();
        let key_v3 = format!("{prefix_low}files/data/{uuid_low}/content.rtf");
        let key_v3_txt = format!("{prefix_low}files/data/{uuid_low}/content.txt");
        let key_v2 = format!("{prefix_low}files/docs/{uuid_low}.rtf");
        let key_v2_txt = format!("{prefix_low}files/docs/{uuid_low}.txt");
        let markdown = if let Some(raw) = lookup.get(&key_v3).or_else(|| lookup.get(&key_v2)) {
            rtf_bytes_to_markdown(raw)
        } else if let Some(raw) = lookup.get(&key_v3_txt).or_else(|| lookup.get(&key_v2_txt)) {
            String::from_utf8_lossy(raw).trim().to_string()
        } else {
            String::new()
        };

        let syn_v3 = format!("{prefix_low}files/data/{uuid_low}/synopsis.txt");
        let syn_v2 = format!("{prefix_low}files/docs/{uuid_low}_synopsis.txt");
        let synopsis = lookup
            .get(&syn_v3)
            .or_else(|| lookup.get(&syn_v2))
            .map(|raw| String::from_utf8_lossy(raw).trim().to_string())
            .or_else(|| extract_tag_text(header_slice, "Synopsis"))
            .unwrap_or_default();

        let notes_v3 = format!("{prefix_low}files/data/{uuid_low}/notes.rtf");
        let notes_v3_txt = format!("{prefix_low}files/data/{uuid_low}/notes.txt");
        let notes_v2 = format!("{prefix_low}files/docs/{uuid_low}_notes.rtf");
        let notes = if let Some(raw) = lookup.get(&notes_v3).or_else(|| lookup.get(&notes_v2)) {
            rtf_bytes_to_markdown(raw)
        } else if let Some(raw) = lookup.get(&notes_v3_txt) {
            String::from_utf8_lossy(raw).trim().to_string()
        } else {
            extract_tag_text(header_slice, "Notes").unwrap_or_default()
        };

        let children = if let Some(c_xml) = children_slice {
            parse_binder_children(c_xml, prefix_low, lookup, depth + 1)?
        } else {
            Vec::new()
        };

        nodes.push(ScrivBinderNode {
            uuid,
            item_type,
            title,
            include_in_compile,
            synopsis,
            notes,
            label,
            status,
            target_words,
            markdown,
            raw_rel_path: None,
            raw_bytes: None,
            children,
        });
    }
    Ok(nodes)
}

/// Parses a full nested [`ScrivBinderTree`] from an in-memory list of `(relative_path, bytes)`.
pub fn parse_scriv_tree_from_files(files: &[(String, Vec<u8>)]) -> Result<ScrivBinderTree> {
    let mut normalized: Vec<(String, &[u8])> = Vec::with_capacity(files.len());
    for (raw_path, data) in files {
        let cleaned = raw_path.replace('\\', "/");
        if cleaned.is_empty() || cleaned.ends_with('/') {
            continue;
        }
        validate_zip_entry_name(&cleaned)?;
        let mut trimmed = cleaned.as_str();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("__macosx/") || low.contains("/__macosx/") {
            continue;
        }
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        if base.starts_with("._") {
            continue;
        }
        normalized.push((trimmed.to_string(), data.as_slice()));
    }

    let mut scrivx_candidates: Vec<(usize, &str, &[u8])> = normalized
        .iter()
        .filter(|(p, _)| p.to_ascii_lowercase().ends_with(".scrivx"))
        .map(|(p, d)| (p.matches('/').count(), p.as_str(), *d))
        .collect();
    scrivx_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    let (_, sx_path, sx_bytes) = scrivx_candidates.first().copied().ok_or_else(|| {
        HeyHoError::NotFound("no .scrivx manifest found in Scrivener project".into())
    })?;
    let prefix = match sx_path.rfind('/') {
        Some(idx) => &sx_path[..=idx],
        None => "",
    };
    let prefix_low = prefix.to_ascii_lowercase();
    let ctx = sx_path.rsplit('/').next().unwrap_or("project.scrivx");
    reject_xml_dtd_and_entities(sx_bytes, ctx)?;
    let xml = String::from_utf8(sx_bytes.to_vec())
        .map_err(|_| HeyHoError::InvalidFormat(format!("'{ctx}' is not valid UTF-8")))?;

    let lookup: HashMap<String, &[u8]> = normalized
        .iter()
        .map(|(p, d)| (p.to_ascii_lowercase(), *d))
        .collect();

    let binder_xml = if let Some(b_rel) = xml.find("<Binder>") {
        let b_start = b_rel + "<Binder>".len();
        let b_end = find_matching_xml_close(&xml, "Binder", b_start)
            .map(|(cs, _)| cs)
            .unwrap_or(xml.len());
        &xml[b_start..b_end]
    } else {
        xml.as_str()
    };

    let top_nodes = parse_binder_children(binder_xml, &prefix_low, &lookup, 0)?;

    let mut tree = ScrivBinderTree {
        title: Path::new(ctx)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Manuscript")
            .to_string(),
        ..ScrivBinderTree::default()
    };

    for node in top_nodes {
        match node.item_type.as_str() {
            "DraftFolder" => {
                if !node.title.is_empty()
                    && !node.title.eq_ignore_ascii_case("draft")
                    && !node.title.eq_ignore_ascii_case("manuscript")
                {
                    tree.title = node.title.clone();
                }
                tree.draft.extend(node.children);
            }
            "ResearchFolder" => tree.research.extend(node.children),
            "TrashFolder" => tree.trash.extend(node.children),
            _ => tree.draft.push(node),
        }
    }

    // Recover preserved sidecar LaTeX-Build and Research binary assets from `Files/LaTeX-Build/` & `Files/Research/`
    let build_prefix = format!("{prefix_low}files/latex-build/");
    let res_prefix = format!("{prefix_low}files/research/");
    for (path, data) in &normalized {
        let low = path.to_ascii_lowercase();
        if low.starts_with(&build_prefix) {
            let rel = path[build_prefix.len()..].to_string();
            if !rel.is_empty() {
                tree.latex_build_files.push((rel, data.to_vec()));
            }
        } else if low.starts_with(&res_prefix) {
            let rel = path[res_prefix.len()..].to_string();
            if !rel.is_empty() {
                tree.research_binary_files.push((rel, data.to_vec()));
            }
        }
    }

    Ok(tree)
}

fn collect_dir_files_recursive(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(HeyHoError::SecurityViolation(format!(
                "refusing symlink inside package directory: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_dir_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| HeyHoError::InvalidFormat("failed to compute relative path".into()))?
                .to_string_lossy()
                .replace('\\', "/");
            validate_zip_entry_name(&rel)?;
            out.push((rel, fs::read(&path)?));
        }
    }
    Ok(())
}

/// Loads a [`ScrivBinderTree`] from a `.scriv` directory, a direct `.scrivx` file, or a `.scriv.zip` archive.
pub fn load_scriv_tree(scriv_path: &Path) -> Result<ScrivBinderTree> {
    if scriv_path.is_file() {
        let ext = scriv_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "zip" {
            let raw = fs::read(scriv_path)?;
            let zr = ZipReader::from_bytes(&raw)?;
            let mut files = Vec::with_capacity(zr.entries().len());
            for e in zr.entries() {
                validate_zip_entry_name(&e.name)?;
                if !e.name.ends_with('/') {
                    files.push((e.name.clone(), e.data.clone()));
                }
            }
            return parse_scriv_tree_from_files(&files);
        }
        if ext == "scrivx" {
            if let Some(parent) = scriv_path.parent() {
                if parent.join("Files").is_dir() {
                    let mut files = Vec::new();
                    collect_dir_files_recursive(parent, parent, &mut files)?;
                    return parse_scriv_tree_from_files(&files);
                }
            }
            let fname = scriv_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("project.scrivx")
                .to_string();
            let raw = fs::read(scriv_path)?;
            return parse_scriv_tree_from_files(&[(fname, raw)]);
        }
    }
    if scriv_path.is_dir() {
        let mut files = Vec::new();
        collect_dir_files_recursive(scriv_path, scriv_path, &mut files)?;
        return parse_scriv_tree_from_files(&files);
    }
    Err(HeyHoError::NotFound(format!(
        "Scrivener source not found: {}",
        scriv_path.display()
    )))
}

fn detect_scriv_mode(tree: &ScrivBinderTree) -> ScrivOverleafMode {
    let mut academic_signals = 0usize;
    let mut fiction_signals = 0usize;

    fn walk(nodes: &[ScrivBinderNode], acad: &mut usize, fict: &mut usize) {
        for n in nodes {
            if is_frontmatter_name(&n.title) || is_appendix_name(&n.title) {
                *acad += 3;
            }
            let low_t = n.title.to_ascii_lowercase();
            if low_t.contains("methods")
                || low_t.contains("results")
                || low_t.contains("discussion")
                || low_t.contains("literature")
                || low_t.contains("references")
            {
                *acad += 2;
            }
            if low_t.contains("scene") || low_t.contains("prologue") || low_t.contains("epilogue") {
                *fict += 2;
            }
            if n.markdown.contains("[@")
                || n.markdown.contains("\\cite")
                || n.markdown.contains("$$")
                || n.markdown.contains("\\begin{equation")
                || n.markdown.contains("\\begin{table")
            {
                *acad += 3;
            }
            if n.markdown.contains('"') || n.markdown.contains('\u{201C}') {
                *fict += 1;
            }
            walk(&n.children, acad, fict);
        }
    }

    walk(&tree.draft, &mut academic_signals, &mut fiction_signals);
    if !tree.latex_build_files.is_empty()
        || tree
            .research_binary_files
            .iter()
            .any(|(p, _)| is_bib_asset(p) || is_table_asset(p))
    {
        academic_signals += 3;
    }

    if fiction_signals > academic_signals {
        ScrivOverleafMode::Fiction
    } else {
        ScrivOverleafMode::Academic
    }
}

fn push_meta_entry(
    meta_entries: &mut Vec<JsonValue>,
    node: &ScrivBinderNode,
    parent_uuid: &str,
    rel_path: &str,
    zone: &str,
) {
    let mut obj = BTreeMap::new();
    obj.insert("uuid".into(), JsonValue::String(node.uuid.clone()));
    obj.insert("parent_uuid".into(), JsonValue::String(parent_uuid.into()));
    obj.insert("path".into(), JsonValue::String(rel_path.into()));
    obj.insert("zone".into(), JsonValue::String(zone.into()));
    obj.insert("title".into(), JsonValue::String(node.title.clone()));
    obj.insert("type".into(), JsonValue::String(node.item_type.clone()));
    obj.insert(
        "include_in_compile".into(),
        JsonValue::Bool(node.include_in_compile),
    );
    obj.insert("synopsis".into(), JsonValue::String(node.synopsis.clone()));
    obj.insert("notes".into(), JsonValue::String(node.notes.clone()));
    obj.insert("label".into(), JsonValue::String(node.label.clone()));
    obj.insert("status".into(), JsonValue::String(node.status.clone()));
    obj.insert(
        "target_words".into(),
        JsonValue::Number(node.target_words as f64),
    );
    meta_entries.push(JsonValue::Object(obj));
}

fn render_node_body_latex(md: &str) -> String {
    let trimmed = md.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    markdown_to_latex(trimmed, false).trim().to_string()
}

#[allow(clippy::too_many_arguments)]
fn emit_nested_children_tex(
    nodes: &[ScrivBinderNode],
    parent_uuid: &str,
    parent_dir: &str,
    depth: usize,
    mode: ScrivOverleafMode,
    zone: &str,
    parent_inputs: &mut Vec<String>,
    zip_files: &mut BTreeMap<String, Vec<u8>>,
    meta_entries: &mut Vec<JsonValue>,
    report: &mut ScrivOverleafReport,
) {
    let mut scene_idx = 0usize;
    let mut active_emitted = 0usize;
    for node in nodes {
        scene_idx += 1;
        let prefix = if mode == ScrivOverleafMode::Fiction {
            format!("scene{scene_idx:02}")
        } else {
            format!("sec{scene_idx:02}")
        };
        let slug = slugify(&node.title, &prefix);
        if !node.include_in_compile {
            let rel = format!("unused/{prefix}_{slug}.tex");
            let tex = format!(
                "% @scriv-uuid: {}\n% @scriv-title: {}\n% [Excluded from Compile]\n{}\n",
                node.uuid,
                node.title.replace('\n', " "),
                render_node_body_latex(&node.markdown)
            );
            zip_files.insert(rel.clone(), tex.into_bytes());
            parent_inputs.push(format!("% \\input{{{rel}}} % [Excluded from Compile]"));
            push_meta_entry(meta_entries, node, parent_uuid, &rel, "unused");
            report.excluded_items += 1;
            continue;
        }

        let rel = format!("{parent_dir}/{prefix}_{slug}.tex");
        let mut tex = String::new();
        tex.push_str(&format!("% @scriv-uuid: {}\n", node.uuid));
        if mode == ScrivOverleafMode::Fiction {
            tex.push_str(&format!(
                "% @scriv-scene: {}\n",
                node.title.replace('\n', " ")
            ));
        } else {
            let cmd = match depth {
                0 | 1 => "section",
                2 => "subsection",
                _ => "subsubsection",
            };
            tex.push_str(&format!("\\{cmd}{{{}}}\n\n", latex_escape(&node.title)));
        }
        let body = render_node_body_latex(&node.markdown);
        if !body.is_empty() {
            tex.push_str(&body);
            tex.push('\n');
        }

        if !node.children.is_empty() {
            let sub_dir = format!("{parent_dir}/{prefix}_{slug}");
            let mut sub_inputs = Vec::new();
            emit_nested_children_tex(
                &node.children,
                &node.uuid,
                &sub_dir,
                depth + 1,
                mode,
                zone,
                &mut sub_inputs,
                zip_files,
                meta_entries,
                report,
            );
            if !sub_inputs.is_empty() {
                tex.push('\n');
                tex.push_str(&sub_inputs.join("\n"));
                tex.push('\n');
            }
        }

        zip_files.insert(rel.clone(), tex.into_bytes());
        if mode == ScrivOverleafMode::Fiction && active_emitted > 0 {
            parent_inputs.push("\\scenebreak".into());
        }
        let input_no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
        parent_inputs.push(format!("\\input{{{input_no_ext}}}"));
        push_meta_entry(meta_entries, node, parent_uuid, &rel, zone);
        report.scenes += 1;
        active_emitted += 1;
    }
}

/// Converts a parsed [`ScrivBinderTree`] into a lossless Overleaf `.zip` archive in memory.
pub fn scriv_tree_to_overleaf_zip_bytes(
    tree: &ScrivBinderTree,
    requested_mode: ScrivOverleafMode,
) -> Result<(Vec<u8>, ScrivOverleafReport)> {
    let mode = match requested_mode {
        ScrivOverleafMode::Auto => detect_scriv_mode(tree),
        explicit => explicit,
    };

    let mut report = ScrivOverleafReport {
        direction: "scriv_to_overleaf".into(),
        resolved_mode: mode,
        project_title: if tree.title.is_empty() {
            "Manuscript".into()
        } else {
            tree.title.clone()
        },
        chapters: 0,
        scenes: 0,
        frontmatter_items: 0,
        appendix_items: 0,
        research_assets: 0,
        latex_build_files: 0,
        excluded_items: 0,
        metadata_preserved: true,
        files_written: Vec::new(),
    };

    let mut zip_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut meta_entries: Vec<JsonValue> = Vec::new();
    let mut frontmatter_inputs: Vec<String> = Vec::new();
    let mut chapter_inputs: Vec<String> = Vec::new();
    let mut appendix_inputs: Vec<String> = Vec::new();

    // 1. Restore preserved LaTeX build files (preamble.tex, .cls, .sty, latexmkrc) if present
    let mut has_custom_preamble = false;
    let mut has_custom_main = false;
    for (rel, data) in &tree.latex_build_files {
        validate_zip_entry_name(rel)?;
        let low = rel.to_ascii_lowercase();
        if low == "preamble.tex" {
            has_custom_preamble = true;
        }
        if low == "main.tex" {
            has_custom_main = true;
        }
        zip_files.insert(rel.clone(), data.clone());
        report.latex_build_files += 1;
    }

    // 2. Emit DraftFolder hierarchy into frontmatter/, chapters/, appendices/, unused/
    let mut ch_idx = 0usize;
    let mut fm_idx = 0usize;
    let mut app_idx = 0usize;

    for node in &tree.draft {
        if !node.include_in_compile {
            let slug = slugify(&node.title, "excluded");
            let rel = format!("unused/item_{slug}.tex");
            let tex = format!(
                "% @scriv-uuid: {}\n% @scriv-title: {}\n% [Excluded from Compile]\n{}\n",
                node.uuid,
                node.title.replace('\n', " "),
                render_node_body_latex(&node.markdown)
            );
            zip_files.insert(rel.clone(), tex.into_bytes());
            chapter_inputs.push(format!("% \\input{{{rel}}} % [Excluded from Compile]"));
            push_meta_entry(&mut meta_entries, node, "DRAFT-FOLDER", &rel, "unused");
            report.excluded_items += 1;
            continue;
        }

        if is_frontmatter_name(&node.title) {
            if !node.children.is_empty() {
                push_meta_entry(
                    &mut meta_entries,
                    node,
                    "DRAFT-FOLDER",
                    "frontmatter",
                    "frontmatter_folder",
                );
                for child in &node.children {
                    fm_idx += 1;
                    let slug = slugify(&child.title, &format!("front{fm_idx:02}"));
                    let rel = format!("frontmatter/{fm_idx:02}_{slug}.tex");
                    let tex = format!(
                        "% @scriv-uuid: {}\n\\chapter*{{{}}}\n\\addcontentsline{{toc}}{{chapter}}{{{}}}\n\n{}\n",
                        child.uuid,
                        latex_escape(&child.title),
                        latex_escape(&child.title),
                        render_node_body_latex(&child.markdown)
                    );
                    zip_files.insert(rel.clone(), tex.into_bytes());
                    let no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
                    frontmatter_inputs.push(format!("\\input{{{no_ext}}}"));
                    push_meta_entry(&mut meta_entries, child, &node.uuid, &rel, "frontmatter");
                    report.frontmatter_items += 1;
                }
            } else {
                fm_idx += 1;
                let slug = slugify(&node.title, &format!("front{fm_idx:02}"));
                let rel = format!("frontmatter/{fm_idx:02}_{slug}.tex");
                let tex = format!(
                    "% @scriv-uuid: {}\n\\chapter*{{{}}}\n\\addcontentsline{{toc}}{{chapter}}{{{}}}\n\n{}\n",
                    node.uuid,
                    latex_escape(&node.title),
                    latex_escape(&node.title),
                    render_node_body_latex(&node.markdown)
                );
                zip_files.insert(rel.clone(), tex.into_bytes());
                let no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
                frontmatter_inputs.push(format!("\\input{{{no_ext}}}"));
                push_meta_entry(
                    &mut meta_entries,
                    node,
                    "DRAFT-FOLDER",
                    &rel,
                    "frontmatter",
                );
                report.frontmatter_items += 1;
            }
            continue;
        }

        if is_appendix_name(&node.title) {
            if !node.children.is_empty() {
                push_meta_entry(
                    &mut meta_entries,
                    node,
                    "DRAFT-FOLDER",
                    "appendices",
                    "appendix_folder",
                );
                for child in &node.children {
                    app_idx += 1;
                    let slug = slugify(&child.title, &format!("app{app_idx:02}"));
                    let rel = format!("appendices/app{app_idx:02}_{slug}.tex");
                    let mut tex = format!(
                        "% @scriv-uuid: {}\n\\chapter{{{}}}\n\n{}",
                        child.uuid,
                        latex_escape(&child.title),
                        render_node_body_latex(&child.markdown)
                    );
                    if !child.children.is_empty() {
                        let sub_dir = format!("appendices/app{app_idx:02}_{slug}");
                        let mut sub_inputs = Vec::new();
                        emit_nested_children_tex(
                            &child.children,
                            &child.uuid,
                            &sub_dir,
                            1,
                            mode,
                            "appendix",
                            &mut sub_inputs,
                            &mut zip_files,
                            &mut meta_entries,
                            &mut report,
                        );
                        if !sub_inputs.is_empty() {
                            tex.push_str("\n\n");
                            tex.push_str(&sub_inputs.join("\n"));
                        }
                    }
                    tex.push('\n');
                    zip_files.insert(rel.clone(), tex.into_bytes());
                    let no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
                    appendix_inputs.push(format!("\\input{{{no_ext}}}"));
                    push_meta_entry(&mut meta_entries, child, &node.uuid, &rel, "appendix");
                    report.appendix_items += 1;
                }
            } else {
                app_idx += 1;
                let slug = slugify(&node.title, &format!("app{app_idx:02}"));
                let rel = format!("appendices/app{app_idx:02}_{slug}.tex");
                let tex = format!(
                    "% @scriv-uuid: {}\n\\chapter{{{}}}\n\n{}\n",
                    node.uuid,
                    latex_escape(&node.title),
                    render_node_body_latex(&node.markdown)
                );
                zip_files.insert(rel.clone(), tex.into_bytes());
                let no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
                appendix_inputs.push(format!("\\input{{{no_ext}}}"));
                push_meta_entry(&mut meta_entries, node, "DRAFT-FOLDER", &rel, "appendix");
                report.appendix_items += 1;
            }
            continue;
        }

        // Regular Chapter (Folder or top-level Text item)
        ch_idx += 1;
        let slug = slugify(&node.title, &format!("ch{ch_idx:02}"));
        let rel = format!("chapters/ch{ch_idx:02}_{slug}.tex");
        let mut tex = format!(
            "% @scriv-uuid: {}\n\\chapter{{{}}}\n",
            node.uuid,
            latex_escape(&node.title)
        );
        let body = render_node_body_latex(&node.markdown);
        if !body.is_empty() {
            tex.push('\n');
            tex.push_str(&body);
            tex.push('\n');
        }
        if !node.children.is_empty() {
            let sub_dir = format!("chapters/ch{ch_idx:02}_{slug}");
            let mut sub_inputs = Vec::new();
            emit_nested_children_tex(
                &node.children,
                &node.uuid,
                &sub_dir,
                1,
                mode,
                "scene",
                &mut sub_inputs,
                &mut zip_files,
                &mut meta_entries,
                &mut report,
            );
            if !sub_inputs.is_empty() {
                tex.push('\n');
                tex.push_str(&sub_inputs.join("\n"));
                tex.push('\n');
            }
        }
        zip_files.insert(rel.clone(), tex.into_bytes());
        let no_ext = rel.strip_suffix(".tex").unwrap_or(&rel);
        chapter_inputs.push(format!("\\include{{{no_ext}}}"));
        push_meta_entry(&mut meta_entries, node, "DRAFT-FOLDER", &rel, "chapter");
        report.chapters += 1;
    }

    // 3. Research binary assets & notes (kept out of compiled Draft spine)
    let mut has_bib = false;
    for (rel, data) in &tree.research_binary_files {
        validate_zip_entry_name(rel)?;
        if is_bib_asset(rel) {
            has_bib = true;
        }
        zip_files.insert(rel.clone(), data.clone());
        report.research_assets += 1;
    }

    let mut res_note_idx = 0usize;
    let mut collect_research = |nodes: &[ScrivBinderNode]| {
        fn rec(
            nodes: &[ScrivBinderNode],
            idx: &mut usize,
            zip_files: &mut BTreeMap<String, Vec<u8>>,
            meta_entries: &mut Vec<JsonValue>,
            has_bib: &mut bool,
            report: &mut ScrivOverleafReport,
        ) {
            for n in nodes {
                if n.title.eq_ignore_ascii_case("LaTeX-Build") {
                    continue;
                }
                if !n.markdown.trim().is_empty() {
                    *idx += 1;
                    let low_t = n.title.to_ascii_lowercase();
                    if low_t.ends_with(".bib") || n.markdown.trim_start().starts_with('@') {
                        let rel = if low_t.ends_with(".bib") {
                            n.title.clone()
                        } else {
                            "references.bib".to_string()
                        };
                        zip_files.insert(rel.clone(), n.markdown.as_bytes().to_vec());
                        *has_bib = true;
                        push_meta_entry(meta_entries, n, "RESEARCH-FOLDER", &rel, "bibliography");
                    } else {
                        let slug = slugify(&n.title, &format!("note{:02}", *idx));
                        let rel = format!("research/{:02}_{slug}.md", *idx);
                        zip_files.insert(rel.clone(), n.markdown.as_bytes().to_vec());
                        push_meta_entry(meta_entries, n, "RESEARCH-FOLDER", &rel, "research");
                    }
                    report.research_assets += 1;
                }
                rec(
                    &n.children,
                    idx,
                    zip_files,
                    meta_entries,
                    has_bib,
                    report,
                );
            }
        }
        rec(
            nodes,
            &mut res_note_idx,
            &mut zip_files,
            &mut meta_entries,
            &mut has_bib,
            &mut report,
        );
    };
    collect_research(&tree.research);

    // 4. Generate preamble.tex & main.tex when not restored from Research/LaTeX-Build
    if !has_custom_preamble {
        let mut preamble = String::from(
            "% Generated by Hey-Ho QuillBinder <-> Overleaf Structural Mapper\n\
\\usepackage[utf8]{inputenc}\n\
\\usepackage[T1]{fontenc}\n\
\\usepackage{graphicx}\n\
\\usepackage{booktabs}\n\
\\usepackage{amsmath,amssymb}\n\
\\usepackage{pdflscape}\n\
\\usepackage{hyperref}\n\
\\graphicspath{{figures/}}\n",
        );
        if mode == ScrivOverleafMode::Fiction {
            preamble.push_str(
                "\\newcommand{\\scenebreak}{\\par\\bigskip\\centerline{* * *}\\bigskip\\par}\n",
            );
        }
        if has_bib {
            preamble.push_str("\\usepackage[backend=biber]{biblatex}\n\\addbibresource{references.bib}\n");
        }
        zip_files.insert("preamble.tex".into(), preamble.into_bytes());
        report.latex_build_files += 1;
    }

    if !has_custom_main {
        let mut main_tex = format!(
            "% Generated by Hey-Ho QuillBinder <-> Overleaf Structural Mapper (mode={})\n\
\\documentclass[12pt,oneside]{{book}}\n\
\\input{{preamble}}\n\
\\title{{{}}}\n\
\\begin{{document}}\n\n",
            mode.as_str(),
            latex_escape(&report.project_title)
        );
        main_tex.push_str("\\frontmatter\n\\maketitle\n\\tableofcontents\n");
        for fm in &frontmatter_inputs {
            main_tex.push_str(fm);
            main_tex.push('\n');
        }
        main_tex.push_str("\n\\mainmatter\n");
        for ch in &chapter_inputs {
            main_tex.push_str(ch);
            main_tex.push('\n');
        }
        if !appendix_inputs.is_empty() {
            main_tex.push_str("\n\\appendix\n");
            for ap in &appendix_inputs {
                main_tex.push_str(ap);
                main_tex.push('\n');
            }
        }
        if has_bib {
            main_tex.push_str("\n\\backmatter\n\\printbibliography\n");
        }
        main_tex.push_str("\n\\end{document}\n");
        zip_files.insert("main.tex".into(), main_tex.into_bytes());
    }

    // 5. Write lossless `.scriv_metadata.json` sidecar
    let mut meta_root = BTreeMap::new();
    meta_root.insert("schema".into(), JsonValue::String("scriv-overleaf/v1".into()));
    meta_root.insert(
        "project_title".into(),
        JsonValue::String(report.project_title.clone()),
    );
    meta_root.insert("mode".into(), JsonValue::String(mode.as_str().into()));
    meta_root.insert("nodes".into(), JsonValue::Array(meta_entries));
    let meta_json = JsonValue::Object(meta_root).to_pretty_string();
    zip_files.insert(META_SIDECAR_NAME.into(), meta_json.into_bytes());

    let mut zw = ZipWriter::new();
    for (name, data) in &zip_files {
        zw.add_deflated(name, data)?;
        report.files_written.push(name.clone());
    }
    let bytes = zw.finish()?;
    Ok((bytes, report))
}

/// Converts an in-memory Scrivener bundle `(relative_path, bytes)` into Overleaf `.zip` bytes.
pub fn scriv_files_to_overleaf_zip_bytes(
    files: &[(String, Vec<u8>)],
    mode: ScrivOverleafMode,
) -> Result<(Vec<u8>, ScrivOverleafReport)> {
    let tree = parse_scriv_tree_from_files(files)?;
    scriv_tree_to_overleaf_zip_bytes(&tree, mode)
}

/// Converts a `.scriv` directory, `.scrivx` file, or `.scriv.zip` archive into an Overleaf `.zip` on disk.
pub fn scriv_to_overleaf_zip(
    scriv_path: &Path,
    out_zip_path: &Path,
    mode: ScrivOverleafMode,
) -> Result<ScrivOverleafReport> {
    let tree = load_scriv_tree(scriv_path)?;
    let (bytes, report) = scriv_tree_to_overleaf_zip_bytes(&tree, mode)?;
    atomic_write_bytes(out_zip_path, &bytes)?;
    Ok(report)
}

fn extract_latex_brace_arg(s: &str, cmd: &str) -> Option<String> {
    let idx = s.find(cmd)?;
    let mut rest = &s[idx + cmd.len()..];
    rest = rest.trim_start();
    if rest.starts_with('[') {
        let close_br = rest.find(']')?;
        rest = rest[close_br + 1..].trim_start();
    }
    if !rest.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut out = String::new();
    for (i, ch) in rest.char_indices() {
        if ch == '{' {
            depth += 1;
            if depth > 1 {
                out.push(ch);
            }
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(out.trim().to_string());
            }
            out.push(ch);
        } else if i > 0 {
            out.push(ch);
        }
    }
    None
}

fn resolve_tex_rel_path(raw: &str, base_dir: &str, lookup: &HashMap<String, String>) -> Option<String> {
    let cleaned_owned = raw.trim().replace('\\', "/");
    let mut cleaned = cleaned_owned.as_str();
    while let Some(rest) = cleaned.strip_prefix("./") {
        cleaned = rest;
    }
    let mut candidates = Vec::new();
    if !base_dir.is_empty() {
        candidates.push(format!("{base_dir}/{cleaned}"));
        if !cleaned.ends_with(".tex") {
            candidates.push(format!("{base_dir}/{cleaned}.tex"));
        }
    }
    candidates.push(cleaned.to_string());
    if !cleaned.ends_with(".tex") {
        candidates.push(format!("{cleaned}.tex"));
    }
    for cand in candidates {
        if let Some(actual) = lookup.get(&cand.to_ascii_lowercase()) {
            return Some(actual.clone());
        }
    }
    None
}

fn parse_sidecar_meta(
    raw: &[u8],
) -> (
    Option<String>,
    Option<ScrivOverleafMode>,
    HashMap<String, StoredNodeMeta>,
) {
    let mut by_path = HashMap::new();
    let Ok(text) = std::str::from_utf8(raw) else {
        return (None, None, by_path);
    };
    let Ok(val) = parse_json(text) else {
        return (None, None, by_path);
    };
    let title = val
        .get("project_title")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let mode = val
        .get("mode")
        .and_then(JsonValue::as_str)
        .and_then(ScrivOverleafMode::from_str_opt);
    if let Some(nodes) = val.get("nodes").and_then(JsonValue::as_array) {
        for item in nodes {
            let path = item
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if path.is_empty() {
                continue;
            }
            by_path.insert(
                path,
                StoredNodeMeta {
                    uuid: item
                        .get("uuid")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    title: item
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    item_type: item
                        .get("type")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("Text")
                        .to_string(),
                    include_in_compile: item
                        .get("include_in_compile")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true),
                    synopsis: item
                        .get("synopsis")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    notes: item
                        .get("notes")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    label: item
                        .get("label")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    target_words: item
                        .get("target_words")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0) as usize,
                },
            );
        }
    }
    (title, mode, by_path)
}

fn extract_comment_tag(tex: &str, key: &str) -> Option<String> {
    let prefix = format!("% @{key}:");
    for line in tex.lines().take(8) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let v = rest.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn strip_heading_and_inputs_for_prose(tex: &str) -> String {
    let mut kept = Vec::new();
    for line in tex.lines() {
        let t = line.trim();
        if t.starts_with("% @scriv-")
            || t.starts_with("\\chapter{")
            || t.starts_with("\\chapter*{")
            || t.starts_with("\\addcontentsline{")
            || t.starts_with("\\section{")
            || t.starts_with("\\subsection{")
            || t.starts_with("\\subsubsection{")
            || t.starts_with("\\input{")
            || t.starts_with("\\include{")
            || t == "\\scenebreak"
            || t.starts_with("% \\input{unused/")
        {
            continue;
        }
        kept.push(line);
    }
    latex_to_markdown(&kept.join("\n")).trim().to_string()
}

fn build_node_from_tex_file(
    rel_path: &str,
    default_type: &str,
    include_in_compile: bool,
    files_map: &HashMap<String, Vec<u8>>,
    path_lookup: &HashMap<String, String>,
    meta_map: &HashMap<String, StoredNodeMeta>,
    visited: &mut HashSet<String>,
    uuid_counter: &mut usize,
    scenes_count: &mut usize,
    excluded_count: &mut usize,
) -> ScrivBinderNode {
    let low_key = rel_path.to_ascii_lowercase();
    visited.insert(low_key.clone());
    let tex = files_map
        .get(rel_path)
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_default();
    let stored = meta_map.get(&low_key);
    let uuid = stored
        .filter(|m| !m.uuid.is_empty())
        .map(|m| m.uuid.clone())
        .or_else(|| extract_comment_tag(&tex, "scriv-uuid"))
        .unwrap_or_else(|| make_deterministic_uuid(uuid_counter));

    let title = stored
        .filter(|m| !m.title.is_empty())
        .map(|m| m.title.clone())
        .or_else(|| extract_comment_tag(&tex, "scriv-scene"))
        .or_else(|| extract_comment_tag(&tex, "scriv-title"))
        .or_else(|| extract_latex_brace_arg(&tex, "\\chapter*"))
        .or_else(|| extract_latex_brace_arg(&tex, "\\chapter"))
        .or_else(|| extract_latex_brace_arg(&tex, "\\section"))
        .or_else(|| extract_latex_brace_arg(&tex, "\\subsection"))
        .unwrap_or_else(|| {
            Path::new(rel_path)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Section")
                .replace('_', " ")
        });

    let base_dir = rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut children = Vec::new();
    for line in tex.lines() {
        let trimmed = line.trim();
        let (is_excluded_ref, target_opt) = if trimmed.starts_with("% \\input{") {
            (true, extract_latex_brace_arg(trimmed, "\\input"))
        } else if !trimmed.starts_with('%') && trimmed.contains("\\input{") {
            (false, extract_latex_brace_arg(trimmed, "\\input"))
        } else if !trimmed.starts_with('%') && trimmed.contains("\\include{") {
            (false, extract_latex_brace_arg(trimmed, "\\include"))
        } else {
            (false, None)
        };
        if let Some(target) = target_opt {
            if let Some(child_rel) = resolve_tex_rel_path(&target, base_dir, path_lookup) {
                if !visited.contains(&child_rel.to_ascii_lowercase())
                    && !is_latex_build_path(&child_rel)
                    && !is_table_asset(&child_rel)
                {
                    let child = build_node_from_tex_file(
                        &child_rel,
                        "Text",
                        !is_excluded_ref,
                        files_map,
                        path_lookup,
                        meta_map,
                        visited,
                        uuid_counter,
                        scenes_count,
                        excluded_count,
                    );
                    if !child.include_in_compile {
                        *excluded_count += 1;
                    } else {
                        *scenes_count += 1;
                    }
                    children.push(child);
                }
            }
        }
    }

    let item_type = if !children.is_empty() {
        "Folder".to_string()
    } else {
        stored
            .filter(|m| !m.item_type.is_empty())
            .map(|m| m.item_type.clone())
            .unwrap_or_else(|| default_type.to_string())
    };
    let eff_include = stored
        .map(|m| m.include_in_compile)
        .unwrap_or(include_in_compile);

    ScrivBinderNode {
        uuid,
        item_type,
        title,
        include_in_compile: eff_include,
        synopsis: stored.map(|m| m.synopsis.clone()).unwrap_or_default(),
        notes: stored.map(|m| m.notes.clone()).unwrap_or_default(),
        label: stored.map(|m| m.label.clone()).unwrap_or_default(),
        status: stored.map(|m| m.status.clone()).unwrap_or_default(),
        target_words: stored.map(|m| m.target_words).unwrap_or(0),
        markdown: strip_heading_and_inputs_for_prose(&tex),
        raw_rel_path: None,
        raw_bytes: None,
        children,
    }
}

fn write_scriv_node_recursive(
    node: &ScrivBinderNode,
    scriv_dir: &Path,
    indent: usize,
    xml_out: &mut String,
    written: &mut Vec<String>,
) -> Result<()> {
    let pad = " ".repeat(indent);
    if !node.markdown.trim().is_empty() || node.item_type == "Text" {
        let rtf = markdown_to_rtf(&node.markdown);
        let rel = format!("Files/Data/{}/content.rtf", node.uuid);
        let target = safe_join(scriv_dir, &rel)?;
        atomic_write(&target, &rtf)?;
        written.push(rel);
    }
    if !node.synopsis.trim().is_empty() {
        let rel = format!("Files/Data/{}/synopsis.txt", node.uuid);
        let target = safe_join(scriv_dir, &rel)?;
        atomic_write(&target, &node.synopsis)?;
        written.push(rel);
    }
    if !node.notes.trim().is_empty() {
        let rtf_notes = markdown_to_rtf(&node.notes);
        let rel = format!("Files/Data/{}/notes.rtf", node.uuid);
        let target = safe_join(scriv_dir, &rel)?;
        atomic_write(&target, &rtf_notes)?;
        written.push(rel);
    }

    xml_out.push_str(&format!(
        "{pad}<BinderItem UUID=\"{}\" Type=\"{}\">\n",
        xml_escape(&node.uuid),
        xml_escape(&node.item_type)
    ));
    xml_out.push_str(&format!(
        "{pad}  <Title>{}</Title>\n",
        xml_escape(&node.title)
    ));
    xml_out.push_str(&format!("{pad}  <MetaData>\n"));
    xml_out.push_str(&format!(
        "{pad}    <IncludeInCompile>{}</IncludeInCompile>\n",
        if node.include_in_compile { "Yes" } else { "No" }
    ));
    if !node.label.is_empty() {
        xml_out.push_str(&format!(
            "{pad}    <Label>{}</Label>\n",
            xml_escape(&node.label)
        ));
    }
    if !node.status.is_empty() {
        xml_out.push_str(&format!(
            "{pad}    <Status>{}</Status>\n",
            xml_escape(&node.status)
        ));
    }
    if node.target_words > 0 {
        xml_out.push_str(&format!(
            "{pad}    <Target Type=\"Words\">{}</Target>\n",
            node.target_words
        ));
    }
    xml_out.push_str(&format!("{pad}  </MetaData>\n"));

    if !node.children.is_empty() {
        xml_out.push_str(&format!("{pad}  <Children>\n"));
        for child in &node.children {
            write_scriv_node_recursive(child, scriv_dir, indent + 4, xml_out, written)?;
        }
        xml_out.push_str(&format!("{pad}  </Children>\n"));
    }
    xml_out.push_str(&format!("{pad}</BinderItem>\n"));
    Ok(())
}

/// Writes a full hierarchical [`ScrivBinderTree`] to a Scrivener 3 `.scriv` package directory.
pub fn export_scriv_tree(tree: &ScrivBinderTree, scriv_dir: &Path) -> Result<Vec<String>> {
    fs::create_dir_all(scriv_dir.join("Files/Data"))?;
    let stem = scriv_dir
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());

    let mut written = Vec::new();
    let mut draft_xml = String::new();
    for node in &tree.draft {
        write_scriv_node_recursive(node, scriv_dir, 8, &mut draft_xml, &mut written)?;
    }
    let mut research_xml = String::new();
    for node in &tree.research {
        write_scriv_node_recursive(node, scriv_dir, 8, &mut research_xml, &mut written)?;
    }
    let mut trash_xml = String::new();
    for node in &tree.trash {
        write_scriv_node_recursive(node, scriv_dir, 8, &mut trash_xml, &mut written)?;
    }

    // Store LaTeX-Build files and Research binary assets safely outside Draft
    for (rel, data) in &tree.latex_build_files {
        validate_zip_entry_name(rel)?;
        let out_rel = format!("Files/LaTeX-Build/{rel}");
        let target = safe_join(scriv_dir, &out_rel)?;
        atomic_write_bytes(&target, data)?;
        written.push(out_rel);
    }
    for (rel, data) in &tree.research_binary_files {
        validate_zip_entry_name(rel)?;
        let out_rel = format!("Files/Research/{rel}");
        let target = safe_join(scriv_dir, &out_rel)?;
        atomic_write_bytes(&target, data)?;
        written.push(out_rel);
    }

    let title_str = if tree.title.is_empty() {
        "Manuscript"
    } else {
        tree.title.as_str()
    };
    let scrivx = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ScrivenerProject Identifier="HEYHO-SCRIV-3" Version="2.0" Creator="Hey-Ho">
  <Binder>
    <BinderItem UUID="DRAFT-FOLDER" Type="DraftFolder">
      <Title>{}</Title>
      <Children>
{draft_xml}      </Children>
    </BinderItem>
    <BinderItem UUID="RESEARCH-FOLDER" Type="ResearchFolder">
      <Title>Research</Title>
      <Children>
{research_xml}      </Children>
    </BinderItem>
    <BinderItem UUID="TRASH-FOLDER" Type="TrashFolder">
      <Title>Trash</Title>
      <Children>
{trash_xml}      </Children>
    </BinderItem>
  </Binder>
</ScrivenerProject>
"#,
        xml_escape(title_str)
    );
    let scrivx_rel = format!("{stem}.scrivx");
    let scrivx_path = safe_join(scriv_dir, &scrivx_rel)?;
    atomic_write(&scrivx_path, &scrivx)?;
    written.push(scrivx_rel);
    Ok(written)
}

/// Converts an Overleaf `.zip` archive or directory into a hierarchical Scrivener 3 `.scriv` bundle.
pub fn overleaf_to_scriv(
    overleaf_path: &Path,
    out_scriv_dir: &Path,
    requested_mode: ScrivOverleafMode,
) -> Result<ScrivOverleafReport> {
    let mut raw_files: Vec<(String, Vec<u8>)> = Vec::new();
    if overleaf_path.is_file() {
        let bytes = fs::read(overleaf_path)?;
        let zr = ZipReader::from_bytes(&bytes)?;
        for e in zr.entries() {
            validate_zip_entry_name(&e.name)?;
            if !e.name.ends_with('/') {
                raw_files.push((e.name.clone(), e.data.clone()));
            }
        }
    } else if overleaf_path.is_dir() {
        collect_dir_files_recursive(overleaf_path, overleaf_path, &mut raw_files)?;
    } else {
        return Err(HeyHoError::NotFound(format!(
            "Overleaf source not found: {}",
            overleaf_path.display()
        )));
    }

    // Strip common single top-level directory prefix if present in the Overleaf ZIP
    let common_prefix = {
        let first_segs: HashSet<String> = raw_files
            .iter()
            .filter_map(|(p, _)| {
                let low = p.to_ascii_lowercase();
                if low.starts_with("__macosx/") {
                    return None;
                }
                p.split_once('/').map(|(a, _)| a.to_string())
            })
            .collect();
        let all_nested = raw_files
            .iter()
            .filter(|(p, _)| !p.to_ascii_lowercase().starts_with("__macosx/"))
            .all(|(p, _)| p.contains('/'));
        if all_nested && first_segs.len() == 1 {
            first_segs.into_iter().next().map(|s| format!("{s}/"))
        } else {
            None
        }
    };

    let mut files_map: HashMap<String, Vec<u8>> = HashMap::new();
    let mut path_lookup: HashMap<String, String> = HashMap::new();
    for (p, data) in raw_files {
        let low = p.to_ascii_lowercase();
        if low.starts_with("__macosx/") || low.contains("/__macosx/") {
            continue;
        }
        let stripped = match &common_prefix {
            Some(pref) => p.strip_prefix(pref).unwrap_or(&p).to_string(),
            None => p,
        };
        if stripped.is_empty() {
            continue;
        }
        path_lookup.insert(stripped.to_ascii_lowercase(), stripped.clone());
        files_map.insert(stripped, data);
    }

    let (meta_title, meta_mode, meta_map) = path_lookup
        .get(META_SIDECAR_NAME)
        .and_then(|k| files_map.get(k))
        .map(|b| parse_sidecar_meta(b))
        .unwrap_or_default();

    // Locate main.tex
    let main_tex_path = path_lookup
        .get("main.tex")
        .cloned()
        .or_else(|| {
            let mut texs: Vec<&String> = files_map
                .keys()
                .filter(|k| k.to_ascii_lowercase().ends_with(".tex"))
                .collect();
            texs.sort();
            texs.into_iter()
                .find(|k| {
                    files_map
                        .get(*k)
                        .map(|b| {
                            let s = String::from_utf8_lossy(b);
                            s.contains("\\documentclass") && s.contains("\\begin{document}")
                        })
                        .unwrap_or(false)
                })
                .cloned()
        })
        .ok_or_else(|| {
            HeyHoError::NotFound("no main.tex with \\documentclass found in Overleaf source".into())
        })?;

    let main_tex = files_map
        .get(&main_tex_path)
        .map(|b| String::from_utf8_lossy(b).to_string())
        .unwrap_or_default();

    let resolved_mode = match requested_mode {
        ScrivOverleafMode::Auto => meta_mode.unwrap_or_else(|| {
            if main_tex.contains("\\scenebreak") {
                ScrivOverleafMode::Fiction
            } else {
                ScrivOverleafMode::Academic
            }
        }),
        explicit => explicit,
    };

    let project_title = meta_title
        .or_else(|| extract_latex_brace_arg(&main_tex, "\\title"))
        .unwrap_or_else(|| {
            overleaf_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Manuscript")
                .to_string()
        });

    let mut tree = ScrivBinderTree {
        title: project_title.clone(),
        ..ScrivBinderTree::default()
    };
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(main_tex_path.to_ascii_lowercase());
    let mut uuid_counter = 0usize;
    let mut chapters_count = 0usize;
    let mut scenes_count = 0usize;
    let mut frontmatter_nodes: Vec<ScrivBinderNode> = Vec::new();
    let mut appendix_nodes: Vec<ScrivBinderNode> = Vec::new();
    let mut excluded_count = 0usize;

    // Walk main.tex body in exact compilation order tracking \frontmatter / \mainmatter / \appendix
    let body = main_tex
        .split_once("\\begin{document}")
        .map(|(_, b)| b)
        .unwrap_or(&main_tex);
    let body = body
        .split_once("\\end{document}")
        .map(|(b, _)| b)
        .unwrap_or(body);

    let mut zone = "main";
    let main_dir = main_tex_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("\\frontmatter") {
            zone = "front";
            continue;
        }
        if trimmed.starts_with("\\mainmatter") {
            zone = "main";
            continue;
        }
        if trimmed.starts_with("\\appendix") {
            zone = "appendix";
            continue;
        }
        if trimmed.starts_with("\\backmatter") {
            zone = "back";
            continue;
        }

        let (is_excluded_ref, target_opt) = if trimmed.starts_with("% \\input{") {
            (true, extract_latex_brace_arg(trimmed, "\\input"))
        } else if !trimmed.starts_with('%') && trimmed.contains("\\include{") {
            (false, extract_latex_brace_arg(trimmed, "\\include"))
        } else if !trimmed.starts_with('%') && trimmed.contains("\\input{") {
            (false, extract_latex_brace_arg(trimmed, "\\input"))
        } else {
            (false, None)
        };

        if let Some(target) = target_opt {
            if let Some(rel) = resolve_tex_rel_path(&target, main_dir, &path_lookup) {
                if visited.contains(&rel.to_ascii_lowercase()) || is_latex_build_path(&rel) {
                    continue;
                }
                let node = build_node_from_tex_file(
                    &rel,
                    "Text",
                    !is_excluded_ref,
                    &files_map,
                    &path_lookup,
                    &meta_map,
                    &mut visited,
                    &mut uuid_counter,
                    &mut scenes_count,
                    &mut excluded_count,
                );
                if !node.include_in_compile {
                    excluded_count += 1;
                    tree.draft.push(node);
                } else if zone == "front" || rel.to_ascii_lowercase().starts_with("frontmatter/") {
                    frontmatter_nodes.push(node);
                } else if zone == "appendix" || rel.to_ascii_lowercase().starts_with("appendices/")
                {
                    appendix_nodes.push(node);
                } else {
                    chapters_count += 1;
                    tree.draft.push(node);
                }
            }
        }
    }

    let frontmatter_count = frontmatter_nodes.len();
    if !frontmatter_nodes.is_empty() {
        tree.draft.insert(
            0,
            ScrivBinderNode {
                uuid: make_deterministic_uuid(&mut uuid_counter),
                item_type: "Folder".into(),
                title: "Front Matter".into(),
                include_in_compile: true,
                synopsis: String::new(),
                notes: String::new(),
                label: "Front Matter".into(),
                status: String::new(),
                target_words: 0,
                markdown: String::new(),
                raw_rel_path: None,
                raw_bytes: None,
                children: frontmatter_nodes,
            },
        );
    }

    let appendix_count = appendix_nodes.len();
    if !appendix_nodes.is_empty() {
        tree.draft.push(ScrivBinderNode {
            uuid: make_deterministic_uuid(&mut uuid_counter),
            item_type: "Folder".into(),
            title: "Appendices".into(),
            include_in_compile: true,
            synopsis: String::new(),
            notes: String::new(),
            label: "Appendix".into(),
            status: String::new(),
            target_words: 0,
            markdown: String::new(),
            raw_rel_path: None,
            raw_bytes: None,
            children: appendix_nodes,
        });
    }

    // Preserve LaTeX build files (main.tex, preamble.tex, .cls, .sty) and Research assets strictly under Research!
    let mut latex_build_children = Vec::new();
    let mut research_note_children = Vec::new();
    let mut sorted_keys: Vec<String> = files_map.keys().cloned().collect();
    sorted_keys.sort();
    for rel in sorted_keys {
        let low = rel.to_ascii_lowercase();
        if low == META_SIDECAR_NAME {
            continue;
        }
        let data = &files_map[&rel];
        if rel == main_tex_path || is_latex_build_path(&rel) {
            tree.latex_build_files.push((rel.clone(), data.clone()));
            latex_build_children.push(ScrivBinderNode {
                uuid: make_deterministic_uuid(&mut uuid_counter),
                item_type: "Text".into(),
                title: rel.clone(),
                include_in_compile: false,
                synopsis: "Preserved Overleaf LaTeX build file".into(),
                notes: String::new(),
                label: "LaTeX-Build".into(),
                status: String::new(),
                target_words: 0,
                markdown: String::from_utf8_lossy(data).to_string(),
                raw_rel_path: Some(rel),
                raw_bytes: None,
                children: Vec::new(),
            });
        } else if is_figure_asset(&rel) || is_table_asset(&rel) || is_bib_asset(&rel) {
            tree.research_binary_files.push((rel.clone(), data.clone()));
        } else if low.starts_with("research/") && (low.ends_with(".md") || low.ends_with(".txt")) {
            let stored = meta_map.get(&low);
            research_note_children.push(ScrivBinderNode {
                uuid: stored
                    .filter(|m| !m.uuid.is_empty())
                    .map(|m| m.uuid.clone())
                    .unwrap_or_else(|| make_deterministic_uuid(&mut uuid_counter)),
                item_type: "Text".into(),
                title: stored
                    .filter(|m| !m.title.is_empty())
                    .map(|m| m.title.clone())
                    .unwrap_or_else(|| {
                        Path::new(&rel)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Note")
                            .to_string()
                    }),
                include_in_compile: false,
                synopsis: stored.map(|m| m.synopsis.clone()).unwrap_or_default(),
                notes: stored.map(|m| m.notes.clone()).unwrap_or_default(),
                label: stored.map(|m| m.label.clone()).unwrap_or_default(),
                status: stored.map(|m| m.status.clone()).unwrap_or_default(),
                target_words: 0,
                markdown: String::from_utf8_lossy(data).trim().to_string(),
                raw_rel_path: None,
                raw_bytes: None,
                children: Vec::new(),
            });
        }
    }

    if !latex_build_children.is_empty() {
        tree.research.push(ScrivBinderNode {
            uuid: make_deterministic_uuid(&mut uuid_counter),
            item_type: "Folder".into(),
            title: "LaTeX-Build".into(),
            include_in_compile: false,
            synopsis: "Overleaf preamble, main.tex, and class/style files (isolated from Draft)"
                .into(),
            notes: String::new(),
            label: "LaTeX-Build".into(),
            status: String::new(),
            target_words: 0,
            markdown: String::new(),
            raw_rel_path: None,
            raw_bytes: None,
            children: latex_build_children,
        });
    }
    tree.research.extend(research_note_children);

    let files_written = export_scriv_tree(&tree, out_scriv_dir)?;

    Ok(ScrivOverleafReport {
        direction: "overleaf_to_scriv".into(),
        resolved_mode,
        project_title,
        chapters: chapters_count,
        scenes: scenes_count,
        frontmatter_items: frontmatter_count,
        appendix_items: appendix_count,
        research_assets: tree.research_binary_files.len(),
        latex_build_files: tree.latex_build_files.len(),
        excluded_items: excluded_count,
        metadata_preserved: !meta_map.is_empty(),
        files_written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "heyho_scriv_ol_{label}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn lossless_academic_scriv_to_overleaf_zip_and_back_preserves_hierarchy_and_metadata() {
        let src_scriv = tmp_path("acad_src.scriv");
        let mid_zip = tmp_path("acad_mid.zip");
        let dst_scriv = tmp_path("acad_dst.scriv");

        let tree = ScrivBinderTree {
            title: "PhD Thesis Draft".into(),
            draft: vec![
                ScrivBinderNode {
                    uuid: "FM-FOLDER-1".into(),
                    item_type: "Folder".into(),
                    title: "Front Matter".into(),
                    include_in_compile: true,
                    synopsis: String::new(),
                    notes: String::new(),
                    label: "Front Matter".into(),
                    status: String::new(),
                    target_words: 0,
                    markdown: String::new(),
                    raw_rel_path: None,
                    raw_bytes: None,
                    children: vec![ScrivBinderNode {
                        uuid: "FM-ABS-1".into(),
                        item_type: "Text".into(),
                        title: "Abstract".into(),
                        include_in_compile: true,
                        synopsis: "250-word abstract".into(),
                        notes: "Keep zero citations".into(),
                        label: "Final".into(),
                        status: "Revised".into(),
                        target_words: 250,
                        markdown: "This thesis improves exome CNV calling [@wolberg2026].".into(),
                        raw_rel_path: None,
                        raw_bytes: None,
                        children: Vec::new(),
                    }],
                },
                ScrivBinderNode {
                    uuid: "CH-1".into(),
                    item_type: "Folder".into(),
                    title: "Chapter 1: Introduction".into(),
                    include_in_compile: true,
                    synopsis: "Intro overview".into(),
                    notes: String::new(),
                    label: "Chapter".into(),
                    status: "First Draft".into(),
                    target_words: 3000,
                    markdown: String::new(),
                    raw_rel_path: None,
                    raw_bytes: None,
                    children: vec![
                        ScrivBinderNode {
                            uuid: "SEC-1-1".into(),
                            item_type: "Text".into(),
                            title: "Background".into(),
                            include_in_compile: true,
                            synopsis: "Clinical motivation".into(),
                            notes: "Check DDD-Africa counts".into(),
                            label: "Scene".into(),
                            status: "Revised".into(),
                            target_words: 1200,
                            markdown: "Exome sequencing detects **copy number variation**.".into(),
                            raw_rel_path: None,
                            raw_bytes: None,
                            children: Vec::new(),
                        },
                        ScrivBinderNode {
                            uuid: "SEC-1-2".into(),
                            item_type: "Text".into(),
                            title: "Scratchpad Unused".into(),
                            include_in_compile: false,
                            synopsis: "Cut scene".into(),
                            notes: String::new(),
                            label: "Idea".into(),
                            status: "To Do".into(),
                            target_words: 0,
                            markdown: "Do not include this draft paragraph in PDF.".into(),
                            raw_rel_path: None,
                            raw_bytes: None,
                            children: Vec::new(),
                        },
                    ],
                },
                ScrivBinderNode {
                    uuid: "APP-FOLDER".into(),
                    item_type: "Folder".into(),
                    title: "Appendices".into(),
                    include_in_compile: true,
                    synopsis: String::new(),
                    notes: String::new(),
                    label: "Appendix".into(),
                    status: String::new(),
                    target_words: 0,
                    markdown: String::new(),
                    raw_rel_path: None,
                    raw_bytes: None,
                    children: vec![ScrivBinderNode {
                        uuid: "APP-A".into(),
                        item_type: "Text".into(),
                        title: "Appendix A: Tables".into(),
                        include_in_compile: true,
                        synopsis: "Full tables".into(),
                        notes: String::new(),
                        label: "Appendix".into(),
                        status: "Final".into(),
                        target_words: 0,
                        markdown: "Supplementary evaluation metrics.".into(),
                        raw_rel_path: None,
                        raw_bytes: None,
                        children: Vec::new(),
                    }],
                },
            ],
            research: vec![ScrivBinderNode {
                uuid: "RES-NOTE-1".into(),
                item_type: "Text".into(),
                title: "Supervisor Notes".into(),
                include_in_compile: false,
                synopsis: String::new(),
                notes: String::new(),
                label: "Note".into(),
                status: String::new(),
                target_words: 0,
                markdown: "Remember to check ethics clearance M2502103.".into(),
                raw_rel_path: None,
                raw_bytes: None,
                children: Vec::new(),
            }],
            trash: vec![ScrivBinderNode {
                uuid: "TRASH-1".into(),
                item_type: "Text".into(),
                title: "Deleted Secret".into(),
                include_in_compile: false,
                synopsis: String::new(),
                notes: String::new(),
                label: String::new(),
                status: String::new(),
                target_words: 0,
                markdown: "MUST NEVER APPEAR IN OVERLEAF ZIP".into(),
                raw_rel_path: None,
                raw_bytes: None,
                children: Vec::new(),
            }],
            latex_build_files: Vec::new(),
            research_binary_files: vec![
                ("figures/roc.png".into(), b"\x89PNG\r\n\x1a\nFAKE".to_vec()),
                ("references.bib".into(), b"@article{wolberg2026,title={CNV}}".to_vec()),
            ],
        };

        export_scriv_tree(&tree, &src_scriv).unwrap();

        let rep1 = scriv_to_overleaf_zip(&src_scriv, &mid_zip, ScrivOverleafMode::Auto).unwrap();
        assert_eq!(rep1.resolved_mode, ScrivOverleafMode::Academic);
        assert_eq!(rep1.frontmatter_items, 1);
        assert_eq!(rep1.chapters, 1);
        assert_eq!(rep1.scenes, 1);
        assert_eq!(rep1.appendix_items, 1);
        assert_eq!(rep1.excluded_items, 1);

        let zr = ZipReader::from_bytes(&fs::read(&mid_zip).unwrap()).unwrap();
        let names: Vec<&str> = zr.entries().iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"main.tex"));
        assert!(names.contains(&"preamble.tex"));
        assert!(names.contains(&"frontmatter/01_abstract.tex"));
        assert!(names.contains(&"chapters/ch01_chapter_1_introduction.tex"));
        assert!(names.contains(&"chapters/ch01_chapter_1_introduction/sec01_background.tex"));
        assert!(names.contains(&"unused/sec02_scratchpad_unused.tex"));
        assert!(names.contains(&"appendices/app01_appendix_a_tables.tex"));
        assert!(names.contains(&"figures/roc.png"));
        assert!(names.contains(&"references.bib"));
        assert!(names.contains(&META_SIDECAR_NAME));
        // Trash MUST NEVER leak into Overleaf ZIP
        assert!(zr
            .entries()
            .iter()
            .all(|e| !String::from_utf8_lossy(&e.data).contains("MUST NEVER APPEAR")));

        // Round-trip back from Overleaf ZIP -> Scrivener 3 .scriv
        let rep2 = overleaf_to_scriv(&mid_zip, &dst_scriv, ScrivOverleafMode::Auto).unwrap();
        assert_eq!(rep2.resolved_mode, ScrivOverleafMode::Academic);
        assert!(rep2.metadata_preserved);
        assert_eq!(rep2.frontmatter_items, 1);
        assert_eq!(rep2.chapters, 1);
        assert_eq!(rep2.appendix_items, 1);

        let rt = load_scriv_tree(&dst_scriv).unwrap();
        assert_eq!(rt.title, "PhD Thesis Draft");
        assert_eq!(rt.draft[0].title, "Front Matter");
        assert_eq!(rt.draft[0].children[0].uuid, "FM-ABS-1");
        assert_eq!(rt.draft[0].children[0].synopsis, "250-word abstract");
        assert_eq!(rt.draft[0].children[0].notes, "Keep zero citations");
        assert_eq!(rt.draft[1].title, "Chapter 1: Introduction");
        assert_eq!(rt.draft[1].children.len(), 2);
        assert_eq!(rt.draft[1].children[0].uuid, "SEC-1-1");
        assert!(rt.draft[1].children[0].include_in_compile);
        assert!(!rt.draft[1].children[1].include_in_compile);
        assert!(rt
            .research
            .iter()
            .any(|n| n.title == "LaTeX-Build" && !n.include_in_compile));
        assert!(rt
            .latex_build_files
            .iter()
            .any(|(p, _)| p == "preamble.tex"));

        let _ = fs::remove_dir_all(&src_scriv);
        let _ = fs::remove_file(&mid_zip);
        let _ = fs::remove_dir_all(&dst_scriv);
    }

    #[test]
    fn fiction_mode_uses_scenebreak_without_numbered_sections_and_roundtrips() {
        let src_scriv = tmp_path("fict_src.scriv");
        let mid_zip = tmp_path("fict_mid.zip");
        let dst_scriv = tmp_path("fict_dst.scriv");

        let tree = ScrivBinderTree {
            title: "The Quantum Horizon".into(),
            draft: vec![ScrivBinderNode {
                uuid: "CH-FICT-1".into(),
                item_type: "Folder".into(),
                title: "Chapter One".into(),
                include_in_compile: true,
                synopsis: String::new(),
                notes: String::new(),
                label: "Chapter".into(),
                status: String::new(),
                target_words: 0,
                markdown: String::new(),
                raw_rel_path: None,
                raw_bytes: None,
                children: vec![
                    ScrivBinderNode {
                        uuid: "SC-1".into(),
                        item_type: "Text".into(),
                        title: "Scene 1: Arrival".into(),
                        include_in_compile: true,
                        synopsis: "Elena steps off the train".into(),
                        notes: String::new(),
                        label: "Scene".into(),
                        status: "Draft".into(),
                        target_words: 800,
                        markdown: "\"We arrived before dawn,\" she said.".into(),
                        raw_rel_path: None,
                        raw_bytes: None,
                        children: Vec::new(),
                    },
                    ScrivBinderNode {
                        uuid: "SC-2".into(),
                        item_type: "Text".into(),
                        title: "Scene 2: The Blackout".into(),
                        include_in_compile: true,
                        synopsis: "Power grid fails".into(),
                        notes: String::new(),
                        label: "Scene".into(),
                        status: "Draft".into(),
                        target_words: 900,
                        markdown: "The streetlights flickered and died.".into(),
                        raw_rel_path: None,
                        raw_bytes: None,
                        children: Vec::new(),
                    },
                ],
            }],
            research: Vec::new(),
            trash: Vec::new(),
            latex_build_files: Vec::new(),
            research_binary_files: Vec::new(),
        };

        export_scriv_tree(&tree, &src_scriv).unwrap();
        let rep = scriv_to_overleaf_zip(&src_scriv, &mid_zip, ScrivOverleafMode::Fiction).unwrap();
        assert_eq!(rep.resolved_mode, ScrivOverleafMode::Fiction);

        let zr = ZipReader::from_bytes(&fs::read(&mid_zip).unwrap()).unwrap();
        let ch_tex = zr.read_text("chapters/ch01_chapter_one.tex").unwrap();
        assert!(ch_tex.contains("\\scenebreak"));
        let sc1_tex = zr
            .read_text("chapters/ch01_chapter_one/scene01_scene_1_arrival.tex")
            .unwrap();
        assert!(!sc1_tex.contains("\\section{"));
        assert!(sc1_tex.contains("% @scriv-scene: Scene 1: Arrival"));

        let rep2 = overleaf_to_scriv(&mid_zip, &dst_scriv, ScrivOverleafMode::Auto).unwrap();
        assert_eq!(rep2.resolved_mode, ScrivOverleafMode::Fiction);
        let rt = load_scriv_tree(&dst_scriv).unwrap();
        assert_eq!(rt.draft[0].children.len(), 2);
        assert_eq!(rt.draft[0].children[0].title, "Scene 1: Arrival");
        assert_eq!(rt.draft[0].children[1].title, "Scene 2: The Blackout");

        let _ = fs::remove_dir_all(&src_scriv);
        let _ = fs::remove_file(&mid_zip);
        let _ = fs::remove_dir_all(&dst_scriv);
    }
}
