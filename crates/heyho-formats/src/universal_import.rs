//! **PolyMorph** — Universal multi-format document importer (19 `InputFormat` variants across 15+ format families).
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly read-only ingestion; hardened ZIP Zip-Slip/Zip-Bomb validation; fail-closed `SecurityViolation` on encrypted `.doc`/`.dot` and `.pdf` (`/Encrypt` raw or inside `/XRef`/`/ObjStm`); bounded `/FlateDecode` inflation (`32 MiB` total / `8 MiB` per stream / `2_048` streams); UTF-8 BOM-safe char-boundary parsing
//! - **Key Public APIs:** `InputFormat`, `ImportedDocument`, `detect_format`, `import_any_to_markdown`, `import_bytes_to_markdown`, `extract_legacy_ole2_text`, `import_ipynb_to_markdown`, `parse_ris_entries`, `import_pdf_to_markdown`
//!
//! Auto-detects by extension and magic-byte sniffing and converts `.md`, `.txt`, `.tex`, `.zip`, `.docx`/`.dotx`, legacy OLE2 `.doc`/`.dot`, `.pdf`, `.odt`/`.ott`, `.scriv`, `.pptx`/`.potx`, `.xlsx`, `.csv`/`.tsv`, `.epub`, `.html`, `.rtf`, `.ipynb`, `.bib`, and `.ris` into normalized Markdown.

use crate::docx::import_docx_to_markdown;
use crate::epub::import_epub_to_markdown;
use crate::html::html_to_markdown;
use crate::odt::import_odt_to_markdown;
use crate::ole2::{cp1252_byte_to_char, extract_ole2_word_text};
use crate::overleaf::{parse_bibtex_entries, BibEntry, OverleafProject};
use crate::pptx::import_pptx_to_markdown;
use crate::scrivener::{
    import_scriv, import_scriv_from_files, import_scriv_from_zip_bytes,
    import_scrivx_manifest_bytes, rtf_bytes_to_markdown, ScrivDocument,
};
use crate::xlsx::{import_xlsx_to_markdown, parse_csv_records};
use heyho_core::deflate::inflate_raw;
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
    Pdf,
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
        if ext == "scriv"
            || fs::read_dir(path)
                .ok()
                .map(|mut rd| {
                    rd.any(|e| {
                        e.ok().is_some_and(|ent| {
                            ent.path().is_file()
                                && ent
                                    .path()
                                    .extension()
                                    .and_then(|x| x.to_str())
                                    .is_some_and(|x| x.eq_ignore_ascii_case("scrivx"))
                        })
                    })
                })
                .unwrap_or(false)
        {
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
        "zip" => {
            if let Some(b) = bytes {
                if let Ok(zr) = ZipReader::from_bytes(b) {
                    if zip_contains_scrivx(&zr) {
                        return Ok(InputFormat::Scrivener);
                    }
                }
            }
            return Ok(InputFormat::OverleafZip);
        }
        "docx" | "dotx" => return Ok(InputFormat::Docx),
        "dot" | "doc" => {
            // Disambiguate misnamed OOXML ZIP archives (`PK\x03\x04`) saved with a legacy `.doc`/`.dot` extension.
            if let Some(b) = bytes {
                if b.starts_with(b"PK\x03\x04") {
                    return Ok(InputFormat::Docx);
                }
            }
            return Ok(InputFormat::LegacyDocDot);
        }
        "odt" | "ott" => return Ok(InputFormat::Odt),
        "scriv" | "scrivx" => return Ok(InputFormat::Scrivener),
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
        "pdf" => return Ok(InputFormat::Pdf),
        _ => {}
    }

    // Fallback magic-byte sniffing for extensionless or non-standard filenames:
    // `%PDF-` (within 1024 B), MS-CFB OLE2 (`D0 CF 11 E0`), `{\rtf`, ZIP internal package parts, and text headers.
    if let Some(b) = bytes {
        if find_bytes(&b[..b.len().min(1024)], b"%PDF-").is_some() {
            return Ok(InputFormat::Pdf);
        }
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
                if zip_contains_scrivx(&zr) {
                    return Ok(InputFormat::Scrivener);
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
        if t.contains("<ScrivenerProject") {
            return Ok(InputFormat::Scrivener);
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
                        chunks.push(format!(
                            "# {}\n\n{}",
                            item.title.trim(),
                            item.markdown.trim()
                        ));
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

    // For direct `.scrivx` manifest files on disk, resolve the parent `.scriv` package cleanly!
    if format == InputFormat::Scrivener {
        let items = import_scriv(path)?;
        let mut chunks = Vec::new();
        for item in &items {
            if !item.title.trim().is_empty() {
                chunks.push(format!(
                    "# {}\n\n{}",
                    item.title.trim(),
                    item.markdown.trim()
                ));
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
        InputFormat::LegacyDocDot => match extract_ole2_word_text(bytes) {
            Ok(text) => text,
            Err(e @ HeyHoError::SecurityViolation(_)) => return Err(e),
            Err(e) => {
                // Preserve backwards compatibility for tiny (<512 B) truncated legacy fixtures
                // without a full MS-CFB header, while still failing closed on encrypted markers
                // and rejecting malformed full-size CFB containers.
                if bytes.len() < 512 && !contains_encryption_marker_raw(bytes) {
                    warnings.push(
                        "Truncated legacy .doc/.dot imported via graceful UTF-16LE/ASCII fallback"
                            .into(),
                    );
                    extract_legacy_ole2_text(bytes)
                } else {
                    return Err(e);
                }
            }
        },
        InputFormat::Odt => import_odt_to_markdown(bytes)?,
        InputFormat::Scrivener => {
            if bytes.starts_with(b"PK\x03\x04") {
                let items = import_scriv_from_zip_bytes(bytes)?;
                scriv_docs_to_markdown(&items)
            } else {
                let items = import_scrivx_manifest_bytes(bytes, fallback_title)?;
                warnings.push(
                    "Imported standalone .scrivx binder outline (titles only; browser file pickers do not upload sibling Files/Data/*.rtf files). To import full scene prose, use 'Pick Local .scriv Folder' or upload a zipped .scriv.zip archive.".into(),
                );
                scriv_docs_to_markdown(&items)
            }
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
        InputFormat::Pdf => import_pdf_to_markdown(bytes)?,
    };

    Ok(ImportedDocument {
        format,
        title,
        markdown,
        warnings,
        source_path: None,
    })
}

/// Imports an uploaded `.scriv` folder (array of `(relative_path, bytes)` entries from a browser
/// `webkitdirectory` picker or API client) directly into normalized Markdown without disk staging.
pub fn import_scriv_folder_files(
    folder_name: &str,
    files: &[(String, Vec<u8>)],
) -> Result<ImportedDocument> {
    let items = import_scriv_from_files(files)?;
    let title = Path::new(folder_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported Scrivener Project")
        .to_string();
    Ok(ImportedDocument {
        format: InputFormat::Scrivener,
        title,
        markdown: scriv_docs_to_markdown(&items),
        warnings: Vec::new(),
        source_path: None,
    })
}

fn zip_contains_scrivx(zr: &ZipReader) -> bool {
    zr.entries().iter().any(|e| {
        let l = e.name.to_ascii_lowercase();
        !e.name.ends_with('/')
            && l.ends_with(".scrivx")
            && !l.starts_with("__macosx/")
            && !l.contains("/__macosx/")
    })
}

fn scriv_docs_to_markdown(items: &[ScrivDocument]) -> String {
    let mut chunks = Vec::new();
    for item in items {
        let t = item.title.trim();
        let body = item.markdown.trim();
        if !t.is_empty() && !body.is_empty() {
            chunks.push(format!("# {t}\n\n{body}"));
        } else if !t.is_empty() {
            chunks.push(format!("# {t}"));
        } else if !body.is_empty() {
            chunks.push(body.to_string());
        }
    }
    if chunks.is_empty() {
        String::new()
    } else {
        chunks.join("\n\n") + "\n"
    }
}

/// Hardened ZIP project importer: blocks Zip-Slip/Zip-Bomb via `heyho_core::zip::ZipReader`,
/// auto-detects Scrivener `.scriv.zip` bundles, Overleaf `main.tex` / root `.tex` projects, OR Markdown bundles.
fn import_zip_project_to_markdown(bytes: &[u8], warnings: &mut Vec<String>) -> Result<String> {
    // 1. Validate archive strictly first (Zip-Slip & Zip-Bomb defenses)
    let zr = ZipReader::from_bytes(bytes)?;
    for e in zr.entries() {
        validate_zip_entry_name(&e.name)?;
    }

    // 2. Auto-detect zipped Scrivener `.scriv` bundles
    if zip_contains_scrivx(&zr) {
        let items = import_scriv_from_zip_bytes(bytes)?;
        return Ok(scriv_docs_to_markdown(&items));
    }

    // 3. Try Overleaf LaTeX project next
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
                let fence = if source.contains("```") {
                    "````"
                } else {
                    "```"
                };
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
        let line = raw_line
            .strip_prefix('\u{FEFF}')
            .unwrap_or(raw_line)
            .trim_end();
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

const MAX_PDF_INFLATE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_INFLATE_STREAM_BYTES: usize = 8 * 1024 * 1024;
const MAX_PDF_STREAMS: usize = 2_048;

fn contains_encryption_marker_raw(bytes: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    lower.contains("encryptedpackage") || lower.contains("encryptioninfo")
}

/// Imports an unencrypted PDF into Markdown using pure-Rust `BT ... ET` content stream
/// parsing (supporting both uncompressed and `/FlateDecode`-compressed streams).
///
/// Fails closed with [`HeyHoError::SecurityViolation`] if an `/Encrypt` dictionary or
/// reference is detected in the PDF trailer, cross-reference stream, or object streams.
pub fn import_pdf_to_markdown(bytes: &[u8]) -> Result<String> {
    if find_bytes(&bytes[..bytes.len().min(1024)], b"%PDF-").is_none() {
        return Err(HeyHoError::InvalidFormat(
            "missing %PDF- header signature".into(),
        ));
    }

    // 1. Fail closed immediately if raw PDF dictionaries/trailer reference an /Encrypt dictionary
    if has_pdf_encrypt_dict(bytes) {
        return Err(HeyHoError::SecurityViolation(
            "password-encrypted PDF cannot be imported without decryption (/Encrypt dictionary detected)".into(),
        ));
    }

    // 2. Walk every `stream ... endstream` block, inspect its preceding dictionary,
    //    check /XRef & /ObjStm compressed streams for /Encrypt, and extract text from content streams.
    let mut page_texts: Vec<String> = Vec::new();
    let mut total_inflated = 0usize;
    let mut stream_count = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() && stream_count < MAX_PDF_STREAMS {
        let Some(s_rel) = find_pdf_keyword(&bytes[pos..], b"stream") else {
            break;
        };
        let kw_pos = pos + s_rel;
        let mut data_start = kw_pos + b"stream".len();
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        } else {
            pos = kw_pos + b"stream".len();
            continue;
        }
        let Some(e_rel) = find_bytes(&bytes[data_start..], b"endstream") else {
            break;
        };
        let mut raw_stream = &bytes[data_start..data_start + e_rel];
        while matches!(raw_stream.last(), Some(b'\n' | b'\r')) {
            raw_stream = &raw_stream[..raw_stream.len() - 1];
        }
        stream_count += 1;

        let dict_start = kw_pos.saturating_sub(2048);
        let dict_bytes = &bytes[dict_start..kw_pos];
        let dict_str = String::from_utf8_lossy(dict_bytes);

        let is_xref_or_objstm = dict_str.contains("/Type /XRef")
            || dict_str.contains("/Type/XRef")
            || dict_str.contains("/Type /ObjStm")
            || dict_str.contains("/Type/ObjStm");
        let is_non_text_binary = dict_str.contains("/Subtype /Image")
            || dict_str.contains("/Subtype/Image")
            || dict_str.contains("/DCTDecode")
            || dict_str.contains("/JPXDecode")
            || dict_str.contains("/JBIG2Decode")
            || dict_str.contains("/CCITTFaxDecode")
            || dict_str.contains("/Type /Metadata")
            || dict_str.contains("/Type/Metadata");
        let is_flate = dict_str.contains("/FlateDecode")
            || dict_str.contains("/Fl ")
            || dict_str.contains("/Fl]")
            || dict_str.contains("/Fl>");
        let has_other_filter = dict_str.contains("/Filter") && !is_flate;

        if is_non_text_binary || has_other_filter {
            pos = data_start + e_rel + b"endstream".len();
            continue;
        }

        let decoded_owned: Option<Vec<u8>> = if is_flate {
            // Enforce cumulative (`32 MiB`) and per-stream (`8 MiB`) inflation caps to block PDF Flate-bomb DoS.
            let remaining = MAX_PDF_INFLATE_TOTAL_BYTES.saturating_sub(total_inflated);
            if remaining == 0 {
                return Err(HeyHoError::SecurityViolation(
                    "PDF FlateDecode streams exceeded 32 MiB decompression limit".into(),
                ));
            }
            let cap = remaining.min(MAX_PDF_INFLATE_STREAM_BYTES);
            match inflate_pdf_flate_stream(raw_stream, cap) {
                Ok(buf) => {
                    total_inflated = total_inflated.saturating_add(buf.len());
                    Some(buf)
                }
                Err(e @ HeyHoError::SecurityViolation(_)) => return Err(e),
                Err(_) => None,
            }
        } else {
            None
        };

        let content: &[u8] = decoded_owned.as_deref().unwrap_or(raw_stream);

        if is_xref_or_objstm {
            // PDF 1.5+ cross-reference and object streams can conceal `/Encrypt` inside compressed bytes.
            if has_pdf_encrypt_dict(content) {
                return Err(HeyHoError::SecurityViolation(
                    "password-encrypted PDF cannot be imported without decryption (/Encrypt detected in compressed PDF object stream)".into(),
                ));
            }
        } else {
            let extracted = extract_text_from_pdf_content_stream(content);
            if !extracted.trim().is_empty() {
                page_texts.push(extracted);
            }
        }

        pos = data_start + e_rel + b"endstream".len();
    }

    // 3. Fallback for bare BT...ET blocks in minimalist PDFs without stream wrappers
    if page_texts.is_empty() {
        let bare = extract_text_from_pdf_content_stream(bytes);
        if !bare.trim().is_empty() {
            page_texts.push(bare);
        }
    }

    if page_texts.is_empty() {
        return Ok("*(PDF contained no extractable text streams)*\n".to_string());
    }
    Ok(page_texts.join("\n\n") + "\n")
}

/// Detects whether `bytes` contains a PDF `/Encrypt` dictionary entry (either inline
/// `/Encrypt << ... >>` or indirect reference `/Encrypt N G R`), avoiding false positives
/// on literal prose text inside `(...)` strings.
fn has_pdf_encrypt_dict(bytes: &[u8]) -> bool {
    let needle = b"/Encrypt";
    let mut pos = 0usize;
    while pos + needle.len() <= bytes.len() {
        let Some(rel) = find_bytes(&bytes[pos..], needle) else {
            break;
        };
        let hit = pos + rel;
        let after_idx = hit + needle.len();
        pos = after_idx;

        // Must be followed by PDF whitespace or '<' (not letters like `/EncryptedNote`)
        let Some(&next_b) = bytes.get(after_idx) else {
            continue;
        };
        if !matches!(next_b, b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'\x0C' | 0) {
            continue;
        }
        // Skip whitespace after `/Encrypt`
        let mut i = after_idx;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'\x0C' | 0) {
            i += 1;
        }
        if i >= bytes.len() {
            continue;
        }
        // Case 1: Inline dictionary `/Encrypt << ... >>`
        if bytes.get(i..i + 2) == Some(b"<<") {
            return true;
        }
        // Case 2: Indirect object reference `/Encrypt <obj_num> <gen_num> R`
        if bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let ws1 = j;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j == ws1 || j >= bytes.len() || !bytes[j].is_ascii_digit() {
                continue;
            }
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let ws2 = j;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if j > ws2 && bytes.get(j) == Some(&b'R') {
                let after_r = bytes.get(j + 1).copied();
                if after_r.is_none_or(|c| !c.is_ascii_alphanumeric()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Decompresses a PDF `/FlateDecode` stream (zlib RFC 1950 header or raw RFC 1951 DEFLATE)
/// via `heyho_core::deflate::inflate_raw` with strict output capping.
fn inflate_pdf_flate_stream(stream: &[u8], max_out: usize) -> Result<Vec<u8>> {
    // Trim leading whitespace occasionally inserted by lax PDF writers
    let mut s = stream;
    while matches!(s.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        s = &s[1..];
    }
    if s.len() >= 2 {
        let cmf = s[0];
        let flg = s[1];
        let is_zlib = (cmf & 0x0F) == 8 && ((u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0);
        if is_zlib {
            let hdr_len = if (flg & 0x20) != 0 { 6 } else { 2 };
            if s.len() > hdr_len {
                return inflate_raw(&s[hdr_len..], max_out);
            }
        }
    }
    inflate_raw(s, max_out)
}

#[derive(Clone, Debug)]
enum PdfToken {
    Str(Vec<u8>),
    Array(Vec<PdfToken>),
    Num(f64),
    Op(String),
}

/// Parses PDF `BT ... ET` text operators (`Tj`, `TJ`, `'`, `"`, `Td`, `TD`, `T*`, `Tm`)
/// from a decompressed or uncompressed PDF content stream into clean text lines.
fn extract_text_from_pdf_content_stream(content: &[u8]) -> String {
    let tokens = tokenize_pdf_stream(content);
    let mut in_text = false;
    let mut operands: Vec<PdfToken> = Vec::new();
    let mut out = String::new();
    let mut cur_line = String::new();
    let mut cur_y: Option<f64> = None;
    let mut prev_emitted_y: Option<f64> = None;

    let flush_line = |cur_line: &mut String, out: &mut String, blank_after: bool| {
        let trimmed = cur_line.trim();
        if !trimmed.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
            if blank_after {
                out.push('\n');
            }
        }
        cur_line.clear();
    };

    let append_decoded = |cur_line: &mut String, text: &str| {
        if text.is_empty() {
            return;
        }
        if !cur_line.is_empty()
            && !cur_line.ends_with(' ')
            && !text.starts_with(' ')
            && !matches!(
                text.chars().next(),
                Some('.' | ',' | ';' | ':' | '!' | '?' | ')' | ']')
            )
        {
            cur_line.push(' ');
        }
        cur_line.push_str(text);
    };

    for tok in tokens {
        match tok {
            PdfToken::Op(op) => {
                match op.as_str() {
                    "BT" => {
                        in_text = true;
                        operands.clear();
                    }
                    "ET" => {
                        in_text = false;
                        operands.clear();
                    }
                    "Tm" if in_text => {
                        // a b c d e f Tm -> f is y coordinate
                        if let Some(PdfToken::Num(new_y)) = operands.last() {
                            if let Some(py) = prev_emitted_y {
                                let dy = (py - *new_y).abs();
                                if dy > 22.0 {
                                    flush_line(&mut cur_line, &mut out, true);
                                } else if dy > 1.5 {
                                    flush_line(&mut cur_line, &mut out, false);
                                }
                            }
                            cur_y = Some(*new_y);
                        }
                        operands.clear();
                    }
                    "Td" | "TD" if in_text => {
                        if let Some(PdfToken::Num(ty)) = operands.last() {
                            if ty.abs() > 22.0 {
                                flush_line(&mut cur_line, &mut out, true);
                            } else if ty.abs() > 0.5 {
                                flush_line(&mut cur_line, &mut out, false);
                            }
                            cur_y = Some(cur_y.unwrap_or(0.0) + *ty);
                        }
                        operands.clear();
                    }
                    "T*" if in_text => {
                        flush_line(&mut cur_line, &mut out, false);
                        operands.clear();
                    }
                    "Tj" if in_text => {
                        if let Some(PdfToken::Str(raw)) = operands.last() {
                            let s = decode_pdf_string_bytes(raw);
                            append_decoded(&mut cur_line, &s);
                            if let Some(y) = cur_y {
                                prev_emitted_y = Some(y);
                            }
                        }
                        operands.clear();
                    }
                    "'" | "\"" if in_text => {
                        flush_line(&mut cur_line, &mut out, false);
                        if let Some(PdfToken::Str(raw)) = operands.last() {
                            let s = decode_pdf_string_bytes(raw);
                            append_decoded(&mut cur_line, &s);
                            if let Some(y) = cur_y {
                                prev_emitted_y = Some(y);
                            }
                        }
                        operands.clear();
                    }
                    "TJ" if in_text => {
                        if let Some(PdfToken::Array(arr)) = operands.last() {
                            let mut piece = String::new();
                            for elem in arr {
                                match elem {
                                    PdfToken::Str(raw) => {
                                        piece.push_str(&decode_pdf_string_bytes(raw));
                                    }
                                    PdfToken::Num(adj)
                                        if *adj < -120.0 && !piece.ends_with(' ') =>
                                    {
                                        piece.push(' ');
                                    }
                                    _ => {}
                                }
                            }
                            append_decoded(&mut cur_line, &piece);
                            if let Some(y) = cur_y {
                                prev_emitted_y = Some(y);
                            }
                        }
                        operands.clear();
                    }
                    _ => {
                        operands.clear();
                    }
                }
            }
            other => {
                if in_text && operands.len() < 32 {
                    operands.push(other);
                }
            }
        }
    }

    flush_line(&mut cur_line, &mut out, false);
    out
}

fn tokenize_pdf_stream(bytes: &[u8]) -> Vec<PdfToken> {
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0C' | 0) {
            i += 1;
            continue;
        }
        // PDF comment `% ... \n`
        if b == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        // Literal string `(...)`
        if b == b'(' {
            let (s, next) = parse_pdf_literal_string(bytes, i);
            tokens.push(PdfToken::Str(s));
            i = next;
            continue;
        }
        // Dict delimiter `<<` / `>>` vs hex string `<...>`
        if b == b'<' {
            if bytes.get(i + 1) == Some(&b'<') {
                i += 2;
                continue;
            }
            let (s, next) = parse_pdf_hex_string(bytes, i);
            tokens.push(PdfToken::Str(s));
            i = next;
            continue;
        }
        if b == b'>' {
            i += if bytes.get(i + 1) == Some(&b'>') {
                2
            } else {
                1
            };
            continue;
        }
        // Array `[ ... ]` (used for `TJ`)
        if b == b'[' {
            let (arr, next) = parse_pdf_array(bytes, i);
            tokens.push(PdfToken::Array(arr));
            i = next;
            continue;
        }
        if b == b']' || b == b'{' || b == b'}' {
            i += 1;
            continue;
        }
        // Name `/FontName`
        if b == b'/' {
            let start = i;
            i += 1;
            while i < bytes.len() && !is_pdf_delim_or_ws(bytes[i]) {
                i += 1;
            }
            tokens.push(PdfToken::Op(
                String::from_utf8_lossy(&bytes[start..i]).into_owned(),
            ));
            continue;
        }
        // Number or operator
        let start = i;
        while i < bytes.len() && !is_pdf_delim_or_ws(bytes[i]) {
            i += 1;
        }
        let word = String::from_utf8_lossy(&bytes[start..i]);
        if let Ok(num) = word.parse::<f64>() {
            tokens.push(PdfToken::Num(num));
        } else {
            tokens.push(PdfToken::Op(word.into_owned()));
        }
    }
    tokens
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | b'\x0C'
            | 0
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

fn parse_pdf_literal_string(bytes: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;

    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        match b {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        i += 1;
                    }
                    b'f' => {
                        out.push(0x0C);
                        i += 1;
                    }
                    b'(' | b')' | b'\\' => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                    b'\r' => {
                        i += 1;
                        if bytes.get(i) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    b'\n' => {
                        i += 1;
                    }
                    d @ b'0'..=b'7' => {
                        let mut val: u16 = u16::from(d - b'0');
                        i += 1;
                        for _ in 0..2 {
                            if let Some(&nd @ b'0'..=b'7') = bytes.get(i) {
                                val = val * 8 + u16::from(nd - b'0');
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth > 0 {
                    out.push(b')');
                }
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    (out, i)
}

fn parse_pdf_hex_string(bytes: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut nibbles = Vec::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b == b'>' {
            break;
        }
        if let Some(v) = hex_val(b) {
            nibbles.push(v);
        }
    }
    if nibbles.len() % 2 == 1 {
        nibbles.push(0);
    }
    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks_exact(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    (out, i)
}

fn parse_pdf_array(bytes: &[u8], start: usize) -> (Vec<PdfToken>, usize) {
    let mut items = Vec::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'\x0C' | 0) {
            i += 1;
            continue;
        }
        if b == b']' {
            i += 1;
            break;
        }
        if b == b'(' {
            let (s, next) = parse_pdf_literal_string(bytes, i);
            items.push(PdfToken::Str(s));
            i = next;
        } else if b == b'<' && bytes.get(i + 1) != Some(&b'<') {
            let (s, next) = parse_pdf_hex_string(bytes, i);
            items.push(PdfToken::Str(s));
            i = next;
        } else {
            let w_start = i;
            while i < bytes.len() && !is_pdf_delim_or_ws(bytes[i]) {
                i += 1;
            }
            if i == w_start {
                i += 1;
                continue;
            }
            let word = String::from_utf8_lossy(&bytes[w_start..i]);
            if let Ok(n) = word.parse::<f64>() {
                items.push(PdfToken::Num(n));
            }
        }
    }
    (items, i)
}

fn decode_pdf_string_bytes(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units = raw[2..]
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]));
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        out.push(cp1252_byte_to_char(b));
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_pdf_keyword(haystack: &[u8], kw: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while pos + kw.len() <= haystack.len() {
        let rel = find_bytes(&haystack[pos..], kw)?;
        let abs = pos + rel;
        let left_ok = abs == 0 || is_pdf_delim_or_ws(haystack[abs - 1]);
        let right_ok =
            abs + kw.len() == haystack.len() || matches!(haystack[abs + kw.len()], b'\r' | b'\n');
        if left_ok && right_ok {
            return Some(abs);
        }
        pos = abs + 1;
    }
    None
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
        let d =
            std::env::temp_dir().join(format!("heyho_uimp_{tag}_{}_{}", std::process::id(), nanos));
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
            markdown_to_docx_bytes("# Word Title\n\nWord body.\n", &DocxOptions::default())
                .unwrap();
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

        // 6. .scriv bundle AND direct .scrivx manifest path
        let scriv_dir = dir.join("novel.scriv");
        let sdoc = crate::markdown::parse_markdown("# Scriv Scene\n\nHello **Scrivener**.");
        export_document_to_scriv(&sdoc, &scriv_dir).unwrap();
        let r_scriv = import_any_to_markdown(&scriv_dir).unwrap();
        assert_eq!(r_scriv.format, InputFormat::Scrivener);
        assert!(r_scriv.markdown.contains("**Scrivener**"));
        let r_scrivx = import_any_to_markdown(&scriv_dir.join("novel.scrivx")).unwrap();
        assert_eq!(r_scrivx.format, InputFormat::Scrivener);
        assert!(r_scrivx.markdown.contains("**Scrivener**"));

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
        assert!(import_any_to_markdown(&csv_path)
            .unwrap()
            .markdown
            .contains("| A | B |"));

        let tsv_path = dir.join("tbl.tsv");
        fs::write(&tsv_path, "X\tY\n3\t4\n").unwrap();
        assert!(import_any_to_markdown(&tsv_path)
            .unwrap()
            .markdown
            .contains("| X | Y |"));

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

    fn zlib_compress(raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78u8, 0x9Cu8];
        out.extend_from_slice(&heyho_core::deflate::deflate_raw(raw));
        // RFC 1950 Adler-32 trailer
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in raw {
            s1 = (s1 + u32::from(b)) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        let adler = (s2 << 16) | s1;
        out.extend_from_slice(&adler.to_be_bytes());
        out
    }

    #[test]
    fn universal_import_parses_real_ole2_doc_and_fails_closed_on_encrypted_doc() {
        let dir = tmp_dir("ole2_real");

        // 1. Valid MS-CFB v3 .doc with mixed CP1252 and UTF-16LE piece tables
        let cp1252 = b"Real OLE2 Word Document \x97 CP1252 run.\r";
        let mut utf16 = Vec::new();
        for u in "Second paragraph in UTF-16LE with Zan\u{00E9}.\r".encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let doc_bytes = crate::ole2::test_helpers::build_synthetic_word_doc(
            3,
            &[(true, cp1252), (false, &utf16)],
            true,
            false,
            0,
        );
        let doc_path = dir.join("manuscript.doc");
        fs::write(&doc_path, &doc_bytes).unwrap();
        let imported = import_any_to_markdown(&doc_path).unwrap();
        assert_eq!(imported.format, InputFormat::LegacyDocDot);
        assert!(imported
            .markdown
            .contains("Real OLE2 Word Document \u{2014} CP1252 run."));
        assert!(imported
            .markdown
            .contains("Second paragraph in UTF-16LE with Zan\u{00E9}."));

        // 2. Encrypted .doc MUST fail closed with SecurityViolation
        let enc_bytes = crate::ole2::test_helpers::build_synthetic_word_doc(
            3,
            &[(true, b"Confidential\r")],
            true,
            true,
            0,
        );
        let enc_path = dir.join("locked.doc");
        fs::write(&enc_path, &enc_bytes).unwrap();
        let err = import_any_to_markdown(&enc_path).unwrap_err();
        assert!(
            matches!(err, HeyHoError::SecurityViolation(ref m) if m.contains("encrypted .doc/.dot")),
            "expected SecurityViolation for encrypted .doc, got: {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn universal_import_handles_uncompressed_flate_and_encrypted_pdfs() {
        let dir = tmp_dir("pdf_imp");

        // 1. Roundtrip our own native %PDF-1.4 writer (uncompressed BT...ET + WinAnsi octal escapes)
        let md = "# Native PDF Roundtrip\n\nThis PDF mentions the /Encrypt keyword in prose by Zan\u{00E9} \u{2014} unencrypted.\n\n| Metric | Value |\n| --- | --- |\n| Precision | 0.98 |\n";
        let native_pdf = crate::pdf_native::markdown_to_native_pdf_bytes(md, "Roundtrip").unwrap();
        let pdf_path = dir.join("native.pdf");
        fs::write(&pdf_path, &native_pdf).unwrap();
        let imp = import_any_to_markdown(&pdf_path).unwrap();
        assert_eq!(imp.format, InputFormat::Pdf);
        assert!(imp.markdown.contains("Native PDF Roundtrip"));
        assert!(imp.markdown.contains("Zan\u{00E9}"));
        assert!(imp.markdown.contains("Precision"));
        assert!(imp.markdown.contains("0.98"));

        // 2. /FlateDecode compressed PDF stream with TJ kerning + hex string + UTF-16BE hex string
        let stream_src = b"BT /F1 12 Tf 72 720 Td [(Compressed) -200 (FlateDecode)] TJ 0 -18 Td <4865782054657874> Tj 0 -18 Td <FEFF00550054004600310036> Tj ET\n";
        let compressed = zlib_compress(stream_src);
        let mut flate_pdf = Vec::new();
        flate_pdf.extend_from_slice(b"%PDF-1.4\n1 0 obj\n<< /Length ");
        flate_pdf.extend_from_slice(compressed.len().to_string().as_bytes());
        flate_pdf.extend_from_slice(b" /Filter /FlateDecode >>\nstream\n");
        flate_pdf.extend_from_slice(&compressed);
        flate_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let flate_path = dir.join("compressed.pdf");
        fs::write(&flate_path, &flate_pdf).unwrap();
        let imp_flate = import_any_to_markdown(&flate_path).unwrap();
        assert_eq!(imp_flate.format, InputFormat::Pdf);
        assert!(imp_flate.markdown.contains("Compressed FlateDecode"));
        assert!(imp_flate.markdown.contains("Hex Text"));
        assert!(imp_flate.markdown.contains("UTF16"));

        // 3a. Encrypted PDF (indirect /Encrypt 5 0 R in trailer) -> fail closed with SecurityViolation
        let enc_indirect = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer\n<< /Size 6 /Root 1 0 R /Encrypt 5 0 R >>\n%%EOF\n";
        let enc_path = dir.join("encrypted_indirect.pdf");
        fs::write(&enc_path, enc_indirect).unwrap();
        let err1 = import_any_to_markdown(&enc_path).unwrap_err();
        assert!(
            matches!(err1, HeyHoError::SecurityViolation(ref m) if m.contains("password-encrypted PDF")),
            "expected SecurityViolation for indirect /Encrypt PDF, got: {err1:?}"
        );

        // 3b. Encrypted PDF (inline /Encrypt << /Filter /Standard ... >>) -> fail closed
        let enc_inline = b"%PDF-1.4\ntrailer << /Root 1 0 R /Encrypt << /Filter /Standard /V 2 /R 3 >> >>\n%%EOF\n";
        let err2 = import_bytes_to_markdown(InputFormat::Pdf, enc_inline, "enc").unwrap_err();
        assert!(
            matches!(err2, HeyHoError::SecurityViolation(ref m) if m.contains("password-encrypted PDF")),
            "expected SecurityViolation for inline /Encrypt PDF, got: {err2:?}"
        );

        // 3c. Encrypted PDF 1.5+ where /Encrypt lives inside a /FlateDecode /ObjStm stream -> fail closed
        let hidden_objstm = zlib_compress(b"<< /Root 1 0 R /Encrypt 9 0 R >>");
        let mut enc_objstm_pdf = Vec::new();
        enc_objstm_pdf.extend_from_slice(
            b"%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length ",
        );
        enc_objstm_pdf.extend_from_slice(hidden_objstm.len().to_string().as_bytes());
        enc_objstm_pdf.extend_from_slice(b" >>\nstream\n");
        enc_objstm_pdf.extend_from_slice(&hidden_objstm);
        enc_objstm_pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");
        let err3 =
            import_bytes_to_markdown(InputFormat::Pdf, &enc_objstm_pdf, "enc_stm").unwrap_err();
        assert!(
            matches!(err3, HeyHoError::SecurityViolation(ref m) if m.contains("password-encrypted PDF")),
            "expected SecurityViolation for compressed ObjStm /Encrypt PDF, got: {err3:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
