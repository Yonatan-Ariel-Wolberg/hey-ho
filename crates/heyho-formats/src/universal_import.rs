//! Hardened, 100% Pure-Rust `std` Universal Input Reader (`import_any_to_markdown`).
//!
//! Auto-detects and cleanly ingests ALL supported manuscript, slide, spreadsheet, notebook,
//! reference, and Overleaf project formats:
//! - `.md` / `.markdown` / `.txt` (UTF-8 BOM stripped)
//! - `.tex` / `.ltx` (single-file or multi-file `\input`/`\include` project via `overleaf`)
//! - `.zip` (hardened Overleaf / Markdown ZIP reader via `heyho_core::zip`, blocking Zip-Slip/Zip-Bomb)
//! - `.docx` / `.dotx` (OOXML ZIP reader) AND legacy binary `.dot`/`.doc` (graceful OLE2/UTF-16LE/ASCII extraction)
//! - `.odt` / `.ott` (ODF `content.xml` headings, paragraphs, lists, tables, links)
//! - `.scriv` (Scrivener 3 bundle via `import_scriv`)
//! - `.pptx` / `.potx` (`ppt/slides/slide*.xml` titles/bullets/tables + `ppt/notesSlides/notesSlide*.xml` notes)
//! - `.xlsx` / `.csv` / `.tsv` (Excel `sharedStrings.xml` + `sheet*.xml` or CSV/TSV -> Markdown tables)
//! - `.epub` (OPF spine + XHTML chapters -> Markdown)
//! - `.html` / `.htm` (sanitized HTML -> Markdown, stripping `<script>`/`<style>`)
//! - `.rtf` (RTF -> Markdown)
//! - `.ipynb` (Jupyter JSON cells -> Markdown + fenced code blocks)
//! - `.bib` / `.ris` (UTF-8-BOM-safe reference summary -> Markdown)

use crate::docx::import_docx_to_markdown;
use crate::epub::import_epub_to_markdown;
use crate::html::html_to_markdown;
use crate::odt::import_odt_to_markdown;
use crate::overleaf::{parse_bibtex_entries, BibEntry, OverleafProject};
use crate::pptx::import_pptx_to_markdown;
use crate::scrivener::{import_scriv, rtf_bytes_to_markdown};
use crate::xlsx::{import_xlsx_to_markdown, parse_csv_records};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::zip::{validate_zip_entry_name, ZipReader};
use std::fs;
use std::path::{Path, PathBuf};

/// Supported input formats recognized by [`import_any_to_markdown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFormat {
    Markdown,
    PlainText,
    Latex,
    OverleafZip,
    Docx,
    LegacyDocDot,
    Odt,
    Scrivener,
    Pptx,
    Xlsx,
    Csv,
    Tsv,
    Epub,
    Html,
    Rtf,
    Ipynb,
    BibTex,
    Ris,
}

/// Normalized Markdown import result with detected format, title, and diagnostics.
#[derive(Clone, Debug)]
pub struct ImportedDocument {
    pub format: InputFormat,
    pub title: String,
    pub markdown: String,
    pub warnings: Vec<String>,
    pub source_path: Option<PathBuf>,
}

/// Auto-detects the [`InputFormat`] from file path, directory type, and optional magic bytes.
pub fn detect_format(path: &Path, bytes: Option<&[u8]>) -> Result<InputFormat> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if path.is_dir() {
        if ext == "scriv" {
            return Ok(InputFormat::Scrivener);
        }
        // Directory containing `main.tex` -> Overleaf project
        if path.join("main.tex").is_file() {
            return Ok(InputFormat::Latex);
        }
    }

    match ext.as_str() {
        "md" | "markdown" | "mkd" => return Ok(InputFormat::Markdown),
        "txt" | "text" => return Ok(InputFormat::PlainText),
        "tex" | "ltx" => return Ok(InputFormat::Latex),
        "zip" => return Ok(InputFormat::OverleafZip),
        "docx" | "dotx" => return Ok(InputFormat::Docx),
        "dot" | "doc" => {
            if let Some(b) = bytes {
                if b.starts_with(b"PK\x03\x04") {
                    return Ok(InputFormat::Docx);
                }
            }
            return Ok(InputFormat::LegacyDocDot);
        }
        "odt" | "ott" => return Ok(InputFormat::Odt),
        "scriv" => return Ok(InputFormat::Scrivener),
        "pptx" | "potx" => return Ok(InputFormat::Pptx),
        "xlsx" | "xltx" => return Ok(InputFormat::Xlsx),
        "csv" => return Ok(InputFormat::Csv),
        "tsv" => return Ok(InputFormat::Tsv),
        "epub" => return Ok(InputFormat::Epub),
        "html" | "htm" | "xhtml" => return Ok(InputFormat::Html),
        "rtf" => return Ok(InputFormat::Rtf),
        "ipynb" => return Ok(InputFormat::Ipynb),
        "bib" | "bibtex" => return Ok(InputFormat::BibTex),
        "ris" => return Ok(InputFormat::Ris),
        _ => {}
    }

    // Fallback magic-byte sniffing
    if let Some(b) = bytes {
        if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            return Ok(InputFormat::LegacyDocDot);
        }
        if b.starts_with(b"{\\rtf") {
            return Ok(InputFormat::Rtf);
        }
        if b.starts_with(b"PK\x03\x04") {
            if let Ok(zr) = ZipReader::from_bytes(b) {
                if zr.get("word/document.xml").is_some() {
                    return Ok(InputFormat::Docx);
                }
                if zr.get("ppt/presentation.xml").is_some() {
                    return Ok(InputFormat::Pptx);
                }
                if zr.get("xl/workbook.xml").is_some() {
                    return Ok(InputFormat::Xlsx);
                }
                if zr.get("content.xml").is_some() && zr.get("mimetype").is_some() {
                    return Ok(InputFormat::Odt);
                }
                if zr.get("META-INF/container.xml").is_some() {
                    return Ok(InputFormat::Epub);
                }
                return Ok(InputFormat::OverleafZip);
            }
        }
        let s = String::from_utf8_lossy(b);
        let t = s.strip_prefix('\u{FEFF}').unwrap_or(&s).trim_start();
        if t.starts_with("\\documentclass") || t.contains("\\begin{document}") {
            return Ok(InputFormat::Latex);
        }
        if t.starts_with("<!DOCTYPE html") || t.starts_with("<html") {
            return Ok(InputFormat::Html);
        }
        if t.starts_with("TY  -") {
            return Ok(InputFormat::Ris);
        }
    }

    Err(HeyHoError::InvalidFormat(format!(
        "unsupported or unrecognized input format: {}",
        path.display()
    )))
}

/// Auto-detects and cleanly imports any supported file or bundle at `path` into Markdown.
pub fn import_any_to_markdown(path: &Path) -> Result<ImportedDocument> {
    if !path.exists() {
        return Err(HeyHoError::NotFound(format!(
            "input path not found: {}",
            path.display()
        )));
    }

    let default_title = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Imported Document")
        .to_string();

    if path.is_dir() {
        let fmt = detect_format(path, None)?;
        match fmt {
            InputFormat::Scrivener => {
                let items = import_scriv(path)?;
                let mut chunks = Vec::new();
                for item in &items {
                    if !item.title.trim().is_empty() {
                        chunks.push(format!("# {}\n\n{}", item.title.trim(), item.markdown.trim()));
                    } else if !item.markdown.trim().is_empty() {
                        chunks.push(item.markdown.trim().to_string());
                    }
                }
                return Ok(ImportedDocument {
                    format: InputFormat::Scrivener,
                    title: default_title,
                    markdown: chunks.join("\n\n") + "\n",
                    warnings: Vec::new(),
                    source_path: Some(path.to_path_buf()),
                });
            }
            InputFormat::Latex => {
                let proj = OverleafProject::from_dir(path)?;
                return Ok(ImportedDocument {
                    format: InputFormat::Latex,
                    title: if proj.title.is_empty() {
                        default_title
                    } else {
                        proj.title.clone()
                    },
                    markdown: proj.to_markdown(),
                    warnings: Vec::new(),
                    source_path: Some(path.to_path_buf()),
                });
            }
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unsupported directory bundle: {}",
                    path.display()
                )));
            }
        }
    }

    let bytes = fs::read(path)?;
    let format = detect_format(path, Some(&bytes))?;

    // For `.tex` / `.ltx` files on disk, prefer multi-file Overleaf project resolution!
    if format == InputFormat::Latex {
        if let Ok(proj) = OverleafProject::from_tex_file(path) {
            return Ok(ImportedDocument {
                format: InputFormat::Latex,
                title: if proj.title.is_empty() {
                    default_title
                } else {
                    proj.title.clone()
                },
                markdown: proj.to_markdown(),
                warnings: Vec::new(),
                source_path: Some(path.to_path_buf()),
            });
        }
    }

    let mut imported = import_bytes_to_markdown(format, &bytes, &default_title)?;
    imported.source_path = Some(path.to_path_buf());
    Ok(imported)
}

/// Imports an in-memory byte buffer of a known [`InputFormat`] into Markdown.
pub fn import_bytes_to_markdown(
    format: InputFormat,
    bytes: &[u8],
    fallback_title: &str,
) -> Result<ImportedDocument> {
    let mut warnings = Vec::new();
    let title = fallback_title.to_string();

    let markdown = match format {
        InputFormat::Markdown | InputFormat::PlainText => {
            let text = String::from_utf8_lossy(bytes);
            let stripped = text
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&text)
                .replace("\r\n", "\n");
            stripped
        }
        InputFormat::Latex => {
            let text = String::from_utf8_lossy(bytes);
            let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            crate::latex::latex_to_markdown(stripped)
        }
        InputFormat::OverleafZip => import_zip_project_to_markdown(bytes, &mut warnings)?,
        InputFormat::Docx => import_docx_to_markdown(bytes)?,
        InputFormat::LegacyDocDot => {
            warnings.push(
                "Legacy binary OLE2 .doc/.dot imported via graceful UTF-16LE/ASCII text extraction"
                    .into(),
            );
            extract_legacy_ole2_text(bytes)
        }
        InputFormat::Odt => import_odt_to_markdown(bytes)?,
        InputFormat::Scrivener => {
            return Err(HeyHoError::InvalidFormat(
                "Scrivener .scriv packages must be imported from a directory path".into(),
            ));
        }
        InputFormat::Pptx => import_pptx_to_markdown(bytes)?,
        InputFormat::Xlsx => import_xlsx_to_markdown(bytes)?,
        InputFormat::Csv => {
            let text = String::from_utf8_lossy(bytes);
            delimited_to_markdown(&text, ',')
        }
        InputFormat::Tsv => {
            let text = String::from_utf8_lossy(bytes);
            delimited_to_markdown(&text, '\t')
        }
        InputFormat::Epub => import_epub_to_markdown(bytes)?,
        InputFormat::Html => {
            let text = String::from_utf8_lossy(bytes);
            html_to_markdown(&text)
        }
        InputFormat::Rtf => rtf_bytes_to_markdown(bytes) + "\n",
        InputFormat::Ipynb => {
            let text = String::from_utf8_lossy(bytes);
            import_ipynb_to_markdown(&text)?
        }
        InputFormat::BibTex => {
            let text = String::from_utf8_lossy(bytes);
            let entries = parse_bibtex_entries(&text);
            format_bib_entries_markdown("BibTeX References", &entries)
        }
        InputFormat::Ris => {
            let text = String::from_utf8_lossy(bytes);
            let entries = parse_ris_entries(&text);
            format_bib_entries_markdown("RIS References", &entries)
        }
    };

    Ok(ImportedDocument {
        format,
        title,
        markdown,
        warnings,
        source_path: None,
    })
}

/// Hardened ZIP project importer: blocks Zip-Slip/Zip-Bomb via `heyho_core::zip::ZipReader`,
/// auto-detects Overleaf `main.tex` / root `.tex` projects OR Markdown bundles.
fn import_zip_project_to_markdown(bytes: &[u8], warnings: &mut Vec<String>) -> Result<String> {
    // 1. Validate archive strictly first (Zip-Slip & Zip-Bomb defenses)
    let zr = ZipReader::from_bytes(bytes)?;
    for e in zr.entries() {
        validate_zip_entry_name(&e.name)?;
    }

    // 2. Try Overleaf LaTeX project first
    if let Ok(proj) = OverleafProject::from_zip_bytes(bytes) {
        return Ok(proj.to_markdown());
    }

    // 3. Fall back to root/sorted `.md` / `.markdown` / `.txt` files inside the ZIP
    let mut md_entries: Vec<&heyho_core::zip::ZipEntry> = zr
        .entries()
        .iter()
        .filter(|e| {
            let l = e.name.to_ascii_lowercase();
            !e.name.ends_with('/')
                && (l.ends_with(".md") || l.ends_with(".markdown") || l.ends_with(".txt"))
        })
        .collect();
    md_entries.sort_by(|a, b| a.name.cmp(&b.name));

    if md_entries.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "ZIP archive contains neither an Overleaf .tex project nor Markdown/text files".into(),
        ));
    }

    let mut out = Vec::new();
    for entry in md_entries {
        let text = String::from_utf8_lossy(&entry.data);
        let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text).trim();
        if !clean.is_empty() {
            out.push(clean.to_string());
        }
    }
    warnings.push("Imported Markdown/text files from ZIP archive".into());
    Ok(out.join("\n\n") + "\n")
}

/// Graceful pure-Rust text extractor for legacy binary OLE2 `.dot`/`.doc` Word files.
/// Never crashes on arbitrary binary data; extracts clean UTF-16LE and ASCII prose runs
/// while filtering standard OLE2/CFB structural header noise.
#[must_use]
pub fn extract_legacy_ole2_text(bytes: &[u8]) -> String {
    const NOISE_MARKERS: &[&str] = &[
        "Root Entry",
        "WordDocument",
        "1Table",
        "0Table",
        "SummaryInformation",
        "DocumentSummaryInformation",
        "CompObj",
        "Microsoft Word",
        "Normal.dot",
        "MSWordDoc",
        "Word.Document",
        "Times New Roman",
        "Calibri",
        "Cambria",
    ];

    let is_noise = |s: &str| -> bool {
        let t = s.trim();
        t.len() < 4 || NOISE_MARKERS.iter().any(|m| t == *m || t.starts_with(m))
    };

    // 1. Scan for UTF-16LE printable runs (Word 97-2003 stores Unicode text in UTF-16LE)
    let mut utf16_runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        let printable = matches!(unit, 0x0009 | 0x000A | 0x000D | 0x0020..=0x007E | 0x00A0..=0x024F | 0x2010..=0x2027);
        if printable {
            if let Some(ch) = char::from_u32(u32::from(unit)) {
                if ch == '\r' {
                    cur.push('\n');
                } else {
                    cur.push(ch);
                }
            }
            i += 2;
        } else {
            let trimmed = cur.trim();
            if trimmed.chars().count() >= 6
                && trimmed.chars().any(char::is_alphabetic)
                && !is_noise(trimmed)
            {
                utf16_runs.push(trimmed.to_string());
            }
            cur.clear();
            i += 2;
        }
    }
    let trimmed = cur.trim();
    if trimmed.chars().count() >= 6
        && trimmed.chars().any(char::is_alphabetic)
        && !is_noise(trimmed)
    {
        utf16_runs.push(trimmed.to_string());
    }

    // 2. Also scan for printable ASCII runs (Word 97-2003 compressed 8-bit piece tables)
    let mut ascii_runs: Vec<String> = Vec::new();
    let mut acur = String::new();
    for &b in bytes {
        if matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E) {
            if b == b'\r' {
                acur.push('\n');
            } else {
                acur.push(b as char);
            }
        } else {
            let t = acur.trim();
            if t.len() >= 8 && t.chars().any(char::is_alphabetic) && !is_noise(t) {
                ascii_runs.push(t.to_string());
            }
            acur.clear();
        }
    }
    let t = acur.trim();
    if t.len() >= 8 && t.chars().any(char::is_alphabetic) && !is_noise(t) {
        ascii_runs.push(t.to_string());
    }

    let mut chosen = if !utf16_runs.is_empty() {
        utf16_runs
    } else {
        ascii_runs
    };
    chosen.dedup();
    if chosen.is_empty() {
        return "*(Legacy binary document contained no extractable text)*\n".to_string();
    }
    chosen.join("\n\n") + "\n"
}

fn delimited_to_markdown(text: &str, delim: char) -> String {
    let rows: Vec<Vec<String>> = parse_csv_records(text, delim)
        .into_iter()
        .filter(|r| !(r.len() == 1 && r[0].trim().is_empty()))
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let esc = |s: &str| s.trim().replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut lines = Vec::new();
    let mut hdr: Vec<String> = rows[0].iter().map(|c| esc(c)).collect();
    hdr.resize(cols, String::new());
    lines.push(format!("| {} |", hdr.join(" | ")));
    let sep: Vec<&str> = (0..cols).map(|_| "---").collect();
    lines.push(format!("| {} |", sep.join(" | ")));
    for r in rows.iter().skip(1) {
        let mut cells: Vec<String> = r.iter().map(|c| esc(c)).collect();
        cells.resize(cols, String::new());
        lines.push(format!("| {} |", cells.join(" | ")));
    }
    lines.join("\n") + "\n"
}

/// Converts a Jupyter `.ipynb` JSON notebook into Markdown + fenced 10pt code blocks.
pub fn import_ipynb_to_markdown(raw_json: &str) -> Result<String> {
    let clean = raw_json.strip_prefix('\u{FEFF}').unwrap_or(raw_json);
    let root = parse_json(clean)?;
    let lang = root
        .get("metadata")
        .and_then(|m| {
            m.get("kernelspec")
                .and_then(|k| k.get("language"))
                .and_then(JsonValue::as_str)
                .or_else(|| {
                    m.get("language_info")
                        .and_then(|l| l.get("name"))
                        .and_then(JsonValue::as_str)
                })
        })
        .unwrap_or("python")
        .to_string();

    let cells = root
        .get("cells")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("Jupyter .ipynb missing 'cells' array".into()))?;

    let mut blocks = Vec::new();
    for cell in cells {
        let cell_type = cell
            .get("cell_type")
            .and_then(JsonValue::as_str)
            .unwrap_or("markdown");
        let source = extract_ipynb_source(cell.get("source"));
        match cell_type {
            "markdown" | "raw" => {
                if !source.trim().is_empty() {
                    blocks.push(source.trim_end().to_string());
                }
            }
            "code" => {
                let fence = if source.contains("```") { "````" } else { "```" };
                blocks.push(format!("{fence}{lang}\n{}\n{fence}", source.trim_end()));
                // Include compact plain-text stream/result outputs if present
                if let Some(outputs) = cell.get("outputs").and_then(JsonValue::as_array) {
                    let mut out_lines = Vec::new();
                    for out in outputs {
                        let txt = extract_ipynb_source(out.get("text")).trim().to_string();
                        if !txt.is_empty() {
                            out_lines.push(txt);
                        } else if let Some(data) = out.get("data") {
                            let plain = extract_ipynb_source(data.get("text/plain"))
                                .trim()
                                .to_string();
                            if !plain.is_empty() {
                                out_lines.push(plain);
                            }
                        }
                    }
                    if !out_lines.is_empty() {
                        blocks.push(format!("```text\n{}\n```", out_lines.join("\n")));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(blocks.join("\n\n") + "\n")
}

fn extract_ipynb_source(val: Option<&JsonValue>) -> String {
    match val {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(JsonValue::as_str)
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// UTF-8-BOM-safe pure-Rust RIS parser (zero byte-slice char-boundary panics!).
#[must_use]
pub fn parse_ris_entries(input: &str) -> Vec<BibEntry> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut entries = Vec::new();
    let mut cur: Option<BibEntry> = None;
    let mut authors: Vec<String> = Vec::new();

    for raw_line in clean.lines() {
        let line = raw_line.strip_prefix('\u{FEFF}').unwrap_or(raw_line).trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Safe char-based split on `"  -"` (never byte-slices `&trimmed[2..5]`!)
        let parsed = trimmed
            .split_once("  -")
            .or_else(|| trimmed.split_once(" - "))
            .map(|(tag, val)| (tag.trim().to_ascii_uppercase(), val.trim()));

        let Some((tag, val)) = parsed else {
            continue;
        };
        if tag.len() != 2 || !tag.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }

        match tag.as_str() {
            "TY" => {
                if let Some(mut e) = cur.take() {
                    if !authors.is_empty() {
                        e.author = authors.join(" and ");
                        authors.clear();
                    }
                    if e.key.is_empty() {
                        e.key = format!("ris_{}", entries.len() + 1);
                    }
                    entries.push(e);
                }
                cur = Some(BibEntry {
                    entry_type: val.to_ascii_lowercase(),
                    ..BibEntry::default()
                });
            }
            "ER" => {
                if let Some(mut e) = cur.take() {
                    if !authors.is_empty() {
                        e.author = authors.join(" and ");
                        authors.clear();
                    }
                    if e.key.is_empty() {
                        let base = e.primary_surname().replace(' ', "");
                        e.key = if base.is_empty() {
                            format!("ris_{}", entries.len() + 1)
                        } else {
                            format!("{base}{}", e.year)
                        };
                    }
                    entries.push(e);
                }
            }
            _ => {
                let entry = cur.get_or_insert_with(BibEntry::default);
                match tag.as_str() {
                    "AU" | "A1" | "A2" => {
                        if !val.is_empty() {
                            authors.push(val.to_string());
                        }
                    }
                    "TI" | "T1" => {
                        if entry.title.is_empty() {
                            entry.title = val.to_string();
                        }
                    }
                    "JO" | "JF" | "T2" | "JA" => {
                        if entry.venue.is_empty() {
                            entry.venue = val.to_string();
                        }
                    }
                    "PY" | "Y1" | "DA" => {
                        if entry.year.is_empty() {
                            entry.year = val.chars().take(4).collect();
                        }
                    }
                    "VL" => entry.volume = val.to_string(),
                    "IS" => entry.number = val.to_string(),
                    "SP" => entry.pages = val.to_string(),
                    "EP" => {
                        if !entry.pages.is_empty() && !val.is_empty() {
                            entry.pages.push('–');
                            entry.pages.push_str(val);
                        }
                    }
                    "DO" => entry.doi = val.to_string(),
                    "UR" => entry.url = val.to_string(),
                    "ID" => entry.key = val.to_string(),
                    _ => {}
                }
            }
        }
    }

    if let Some(mut e) = cur.take() {
        if !authors.is_empty() {
            e.author = authors.join(" and ");
        }
        if e.key.is_empty() {
            e.key = format!("ris_{}", entries.len() + 1);
        }
        entries.push(e);
    }
    entries
}

fn format_bib_entries_markdown(heading: &str, entries: &[BibEntry]) -> String {
    let mut out = format!("# {heading}\n\n");
    if entries.is_empty() {
        out.push_str("*(No references parsed)*\n");
        return out;
    }
    let esc = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
    out.push_str("| Key | Author(s) | Year | Title | Venue |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for e in entries {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            esc(&e.key),
            esc(&e.author),
            esc(&e.year),
            esc(&e.title),
            esc(&e.venue)
        ));
    }
    out.push_str("\n## Formatted Bibliography\n\n");
    for e in entries {
        out.push_str(&format!("- {}\n", e.harvard_reference()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docx::{markdown_to_docx_bytes, DocxOptions};
    use crate::epub::markdown_to_epub_bytes;
    use crate::ir::{CellValue, Sheet, Spreadsheet};
    use crate::odt::markdown_to_odt_bytes;
    use crate::pptx::markdown_to_pptx_bytes;
    use crate::scrivener::{export_document_to_scriv, markdown_to_rtf};
    use crate::xlsx::export_xlsx_bytes;
    use heyho_core::zip::ZipWriter;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "heyho_uimp_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn universal_import_ingests_all_13_format_families_cleanly() {
        let dir = tmp_dir("all");

        // 1. .md / .txt with UTF-8 BOM
        let md_path = dir.join("doc.md");
        fs::write(&md_path, "\u{FEFF}# Hello BOM\n\nBody.\n").unwrap();
        let r_md = import_any_to_markdown(&md_path).unwrap();
        assert_eq!(r_md.format, InputFormat::Markdown);
        assert!(r_md.markdown.starts_with("# Hello BOM"));

        let txt_path = dir.join("notes.txt");
        fs::write(&txt_path, "\u{FEFF}Plain notes line.\n").unwrap();
        let r_txt = import_any_to_markdown(&txt_path).unwrap();
        assert_eq!(r_txt.format, InputFormat::PlainText);
        assert!(r_txt.markdown.starts_with("Plain notes"));

        // 2. Multi-file .tex via Overleaf module
        fs::write(dir.join("part.tex"), r"\section{Sub} Included prose.").unwrap();
        let tex_path = dir.join("main.tex");
        fs::write(
            &tex_path,
            r"\documentclass{article}\begin{document}\input{part}\end{document}",
        )
        .unwrap();
        let r_tex = import_any_to_markdown(&tex_path).unwrap();
        assert_eq!(r_tex.format, InputFormat::Latex);
        assert!(r_tex.markdown.contains("Included prose."));

        // 3. Hardened Overleaf .zip (and blocks Zip-Slip!)
        let mut zw = ZipWriter::new();
        zw.add_deflated(
            "main.tex",
            br"\documentclass{report}\begin{document}\chapter{Zip Chap}Zip content.\end{document}",
        )
        .unwrap();
        let zip_path = dir.join("project.zip");
        fs::write(&zip_path, zw.finish().unwrap()).unwrap();
        let r_zip = import_any_to_markdown(&zip_path).unwrap();
        assert_eq!(r_zip.format, InputFormat::OverleafZip);
        assert!(r_zip.markdown.contains("Zip content."));

        // 4. .docx AND legacy binary .dot (OLE2 UTF-16LE + binary noise)
        let docx_path = dir.join("sample.docx");
        let docx_bytes =
            markdown_to_docx_bytes("# Word Title\n\nWord body.\n", &DocxOptions::default()).unwrap();
        fs::write(&docx_path, &docx_bytes).unwrap();
        let r_docx = import_any_to_markdown(&docx_path).unwrap();
        assert_eq!(r_docx.format, InputFormat::Docx);
        assert!(r_docx.markdown.contains("Word Title"));

        let dot_path = dir.join("legacy.dot");
        let mut ole = vec![0xD0u8, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0x00, 0x00];
        for u in "Legacy Template Prose Body".encode_utf16() {
            ole.extend_from_slice(&u.to_le_bytes());
        }
        ole.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFE]);
        fs::write(&dot_path, &ole).unwrap();
        let r_dot = import_any_to_markdown(&dot_path).unwrap();
        assert_eq!(r_dot.format, InputFormat::LegacyDocDot);
        assert!(r_dot.markdown.contains("Legacy Template Prose Body"));

        // 5. .odt
        let odt_path = dir.join("sample.odt");
        let odt_bytes =
            markdown_to_odt_bytes("# ODT Head\n\n- Item 1\n\n| K | V |\n|---|---|\n| a | 1 |\n")
                .unwrap();
        fs::write(&odt_path, &odt_bytes).unwrap();
        let r_odt = import_any_to_markdown(&odt_path).unwrap();
        assert_eq!(r_odt.format, InputFormat::Odt);
        assert!(r_odt.markdown.contains("# ODT Head"));
        assert!(r_odt.markdown.contains("| K | V |"));

        // 6. .scriv bundle
        let scriv_dir = dir.join("novel.scriv");
        let sdoc = crate::markdown::parse_markdown("# Scriv Scene\n\nHello **Scrivener**.");
        export_document_to_scriv(&sdoc, &scriv_dir).unwrap();
        let r_scriv = import_any_to_markdown(&scriv_dir).unwrap();
        assert_eq!(r_scriv.format, InputFormat::Scrivener);
        assert!(r_scriv.markdown.contains("**Scrivener**"));

        // 7. .pptx (slides + speaker notes)
        let pptx_path = dir.join("deck.pptx");
        let pptx_bytes =
            markdown_to_pptx_bytes("# Slide One\n\n- Bullet\n\nNote: Speak slowly.\n").unwrap();
        fs::write(&pptx_path, &pptx_bytes).unwrap();
        let r_pptx = import_any_to_markdown(&pptx_path).unwrap();
        assert_eq!(r_pptx.format, InputFormat::Pptx);
        assert!(r_pptx.markdown.contains("Slide One"));
        assert!(r_pptx.markdown.contains("Note: Speak slowly."));

        // 8. .xlsx, .csv, .tsv
        let xlsx_path = dir.join("data.xlsx");
        let xlsx_bytes = export_xlsx_bytes(&Spreadsheet {
            sheets: vec![Sheet {
                name: "Metrics".into(),
                rows: vec![
                    vec![CellValue::Text("Tool".into()), CellValue::Text("F1".into())],
                    vec![CellValue::Text("CatBoost".into()), CellValue::Number(0.95)],
                ],
                freeze_header_row: true,
            }],
        })
        .unwrap();
        fs::write(&xlsx_path, &xlsx_bytes).unwrap();
        let r_xlsx = import_any_to_markdown(&xlsx_path).unwrap();
        assert_eq!(r_xlsx.format, InputFormat::Xlsx);
        assert!(r_xlsx.markdown.contains("CatBoost"));

        let csv_path = dir.join("tbl.csv");
        fs::write(&csv_path, "\u{FEFF}A,B\n1,2\n").unwrap();
        assert!(import_any_to_markdown(&csv_path).unwrap().markdown.contains("| A | B |"));

        let tsv_path = dir.join("tbl.tsv");
        fs::write(&tsv_path, "X\tY\n3\t4\n").unwrap();
        assert!(import_any_to_markdown(&tsv_path).unwrap().markdown.contains("| X | Y |"));

        // 9. .epub
        let epub_path = dir.join("book.epub");
        let epub_bytes = markdown_to_epub_bytes("# Ep Ch1\n\nEPUB text.\n").unwrap();
        fs::write(&epub_path, &epub_bytes).unwrap();
        let r_epub = import_any_to_markdown(&epub_path).unwrap();
        assert_eq!(r_epub.format, InputFormat::Epub);
        assert!(r_epub.markdown.contains("EPUB text."));

        // 10. .html (strips script & style)
        let html_path = dir.join("page.html");
        fs::write(
            &html_path,
            "<html><style>p{color:red}</style><body><script>evil()</script><h1>Title</h1><p>Clean</p></body></html>",
        )
        .unwrap();
        let r_html = import_any_to_markdown(&html_path).unwrap();
        assert_eq!(r_html.format, InputFormat::Html);
        assert!(!r_html.markdown.contains("evil()"));
        assert!(r_html.markdown.contains("# Title"));

        // 11. .rtf
        let rtf_path = dir.join("note.rtf");
        fs::write(&rtf_path, markdown_to_rtf("# RTF Head\n\nRTF body.")).unwrap();
        let r_rtf = import_any_to_markdown(&rtf_path).unwrap();
        assert_eq!(r_rtf.format, InputFormat::Rtf);
        assert!(r_rtf.markdown.contains("RTF body."));

        // 12. .ipynb
        let ipynb_path = dir.join("analysis.ipynb");
        fs::write(
            &ipynb_path,
            r##"{"cells":[{"cell_type":"markdown","source":["# NB Title"]},{"cell_type":"code","source":["print(42)"],"outputs":[{"text":["42\n"]}]}],"metadata":{"kernelspec":{"language":"python"}},"nbformat":4,"nbformat_minor":5}"##,
        )
        .unwrap();
        let r_ipynb = import_any_to_markdown(&ipynb_path).unwrap();
        assert_eq!(r_ipynb.format, InputFormat::Ipynb);
        assert!(r_ipynb.markdown.contains("# NB Title"));
        assert!(r_ipynb.markdown.contains("```python\nprint(42)\n```"));

        // 13. .bib & .ris (with UTF-8 BOM + non-ASCII!)
        let bib_path = dir.join("refs.bib");
        fs::write(
            &bib_path,
            "\u{FEFF}@article{Lombard2025, author={Lombard, Zané}, year={2025}, title={Genomics}, journal={AJHG}}\n",
        )
        .unwrap();
        let r_bib = import_any_to_markdown(&bib_path).unwrap();
        assert_eq!(r_bib.format, InputFormat::BibTex);
        assert!(r_bib.markdown.contains("Lombard2025"));

        let ris_path = dir.join("refs.ris");
        fs::write(
            &ris_path,
            "\u{FEFF}TY  - JOUR\nAU  - Café, A.\nTI  - Éxome CNV\nPY  - 2026\nER  - \n",
        )
        .unwrap();
        let r_ris = import_any_to_markdown(&ris_path).unwrap();
        assert_eq!(r_ris.format, InputFormat::Ris);
        assert!(r_ris.markdown.contains("Éxome CNV"));

        let _ = fs::remove_dir_all(&dir);
    }
}
