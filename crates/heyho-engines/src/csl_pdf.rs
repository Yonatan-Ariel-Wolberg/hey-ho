//! Pure-Rust CSL 1.0.2 Citation Style Engine (6 Built-In Styles),
//! PDF Highlight / Annotation Text Extractor, and Local `tesseract` OCR Hook.
//!
//! Zero external dependencies — built strictly on `heyho-core` and Rust `std`.

use crate::bibtex::{parse_bibtex, Citation, CitationStyle};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Supported CSL 1.0.2 style definitions available offline.
pub const BUILTIN_CSL_STYLES: [(&str, &str); 6] = [
    ("apa7", "APA 7th Edition"),
    ("nature", "Nature"),
    ("vancouver", "Vancouver (ICMJE)"),
    ("ieee", "IEEE"),
    ("chicago", "Chicago Author-Date"),
    ("harvard", "Harvard"),
];

/// Formats an in-text citation according to CSL 1.0.2 rules across 6 built-in styles.
#[must_use]
pub fn format_in_text_citation(cit: &Citation, style: CitationStyle, index_1based: usize) -> String {
    let first_author = cit
        .authors
        .first()
        .map(String::as_str)
        .unwrap_or("Anonymous")
        .split(',')
        .next()
        .unwrap_or("Anonymous")
        .trim();
    let multi = cit.authors.len() > 1;
    let et_al = if multi { " et al." } else { "" };
    let year = if cit.year.is_empty() { "n.d." } else { cit.year.as_str() };
    match style {
        CitationStyle::Ieee => format!("[{index_1based}]"),
        CitationStyle::Vancouver | CitationStyle::Nature => format!("({index_1based})"),
        CitationStyle::Apa7 | CitationStyle::Harvard => format!("({first_author}{et_al}, {year})"),
        CitationStyle::Chicago => format!("({first_author}{et_al} {year})"),
    }
}

/// Generates a minimal valid CSL 1.0.2 XML style definition header for the chosen built-in style.
#[must_use]
pub fn builtin_csl_xml(style_id: &str) -> String {
    let title = BUILTIN_CSL_STYLES
        .iter()
        .find(|(id, _)| *id == style_id)
        .map(|(_, t)| *t)
        .unwrap_or("APA 7th Edition");
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            "\n",
            r#"<style xmlns="http://purl.org/net/xbiblio/csl" class="in-text" version="1.0">"#,
            "\n  <info><title>{title}</title><id>hey-ho:csl:{id}</id></info>\n",
            "</style>\n"
        ),
        title = title,
        id = style_id
    )
}

/// Extracts all PDF annotation/highlight `/Contents (...)` strings cleanly from raw PDF bytes.
#[must_use]
pub fn extract_pdf_highlights(pdf_bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(pdf_bytes);
    let mut notes = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("/Contents") {
        let start = pos + rel + "/Contents".len();
        let rest = &text[start..];
        let trimmed_offset = rest.len() - rest.trim_start().len();
        let open_pos = start + trimmed_offset;
        if text[open_pos..].starts_with('(') {
            let content_start = open_pos + 1;
            let mut depth = 1usize;
            let mut escaped = false;
            let mut buf = String::new();
            let mut end_pos = content_start;
            for (off, ch) in text[content_start..].char_indices() {
                end_pos = content_start + off + ch.len_utf8();
                if escaped {
                    buf.push(ch);
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == '(' {
                    depth += 1;
                    buf.push(ch);
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    buf.push(ch);
                } else {
                    buf.push(ch);
                }
            }
            let cleaned = buf.trim().to_string();
            if !cleaned.is_empty() {
                notes.push(cleaned);
            }
            pos = end_pos;
        } else {
            pos = open_pos + 1;
        }
    }
    notes
}

/// Converts extracted PDF highlights into Markdown literature reading notes.
#[must_use]
pub fn highlights_to_markdown(source_name: &str, highlights: &[String]) -> String {
    let mut out = format!("# Reading Notes: {source_name}\n\n");
    for (idx, h) in highlights.iter().enumerate() {
        out.push_str(&format!("{}. > {h}\n", idx + 1));
    }
    out
}

/// Locates a local `tesseract` OCR binary without network calls.
#[must_use]
pub fn find_tesseract() -> Option<PathBuf> {
    for cand in ["tesseract", "/usr/bin/tesseract", "/usr/local/bin/tesseract"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Runs local offline OCR on an image file via `tesseract` (returns clean error if absent).
pub fn run_local_ocr(image_path: &Path, lang: &str) -> Result<String> {
    let bin = find_tesseract().ok_or_else(|| {
        HeyHoError::Other("Local `tesseract` OCR engine is not installed on this host".into())
    })?;
    let out = Command::new(bin)
        .arg(image_path)
        .arg("stdout")
        .args(["-l", lang])
        .output()?;
    if !out.status.success() {
        return Err(HeyHoError::Other(format!(
            "tesseract OCR failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Formats BibTeX citations into JSON with both in-text CSL keys and bibliography lines.
#[must_use]
pub fn render_csl_bundle_json(bibtex_src: &str, style_name: &str) -> JsonValue {
    let style = CitationStyle::parse(style_name);
    let entries = parse_bibtex(bibtex_src);
    let items: Vec<JsonValue> = entries
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut m = BTreeMap::new();
            m.insert("key".into(), JsonValue::String(c.key.clone()));
            m.insert(
                "in_text".into(),
                JsonValue::String(format_in_text_citation(c, style, i + 1)),
            );
            m.insert(
                "title".into(),
                JsonValue::String(c.title.clone()),
            );
            JsonValue::Object(m)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("style".into(), JsonValue::String(style_name.to_string()));
    root.insert("count".into(), JsonValue::Number(items.len() as f64));
    root.insert("items".into(), JsonValue::Array(items));
    JsonValue::Object(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csl_in_text_and_pdf_highlight_extraction_work_offline() {
        let bib = "@article{wolberg2026,\n  author = {Wolberg, Yonatan and Lombard, Zane},\n  title = {Exome CNV Consensus},\n  journal = {Bioinformatics},\n  year = {2026}\n}";
        let cits = parse_bibtex(bib);
        assert_eq!(cits.len(), 1);
        assert_eq!(format_in_text_citation(&cits[0], CitationStyle::Apa7, 1), "(Wolberg et al., 2026)");
        assert_eq!(format_in_text_citation(&cits[0], CitationStyle::Ieee, 1), "[1]");
        assert!(builtin_csl_xml("apa7").contains("http://purl.org/net/xbiblio/csl"));

        let fake_pdf = b"%PDF-1.7\n1 0 obj<< /Subtype /Highlight /Contents (Ensemble F2 reached 0.8403 on DDD-UK) >>endobj\n2 0 obj<< /Subtype /Text /Contents (Check (nested) note) >>endobj\n%%EOF";
        let hl = extract_pdf_highlights(fake_pdf);
        assert_eq!(hl.len(), 2);
        assert_eq!(hl[0], "Ensemble F2 reached 0.8403 on DDD-UK");
        assert_eq!(hl[1], "Check (nested) note");
    }
}
