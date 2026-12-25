// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **CiteVault** & **PageLens** — CSL 1.0.2 Formatter, PDF Highlight Extractor & Local OCR Adapter.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; bounded 4 MiB per-stream `inflate_raw` cap defeating PDF FlateDecode zip bombs; strict `xml_escape` on CSL XML; ASCII language-code allowlist, `./-` flag-injection guard, 60 s timeout, and 16 MiB cap on optional local `tesseract`.
//! - **Key Public APIs:** `BUILTIN_CSL_STYLES`, `format_in_text_citation`, `builtin_csl_xml`, `extract_pdf_highlights`, `highlights_to_markdown`, `find_tesseract`, `run_local_ocr`, `render_csl_bundle_json`
//!
//! Formats offline CSL 1.0.2 in-text citations and XML style headers across 6 built-in styles,
//! extracts plaintext and FlateDecode-compressed PDF `/Contents` highlights (including UTF-16BE
//! hex strings), and provides a hardened optional local `tesseract` OCR hook.

use crate::bibtex::{parse_bibtex, Citation, CitationStyle};
use heyho_core::deflate::inflate_raw;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const OCR_TIMEOUT: Duration = Duration::from_secs(60);
const OCR_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Supported CSL 1.0.2 style definitions available offline.
pub const BUILTIN_CSL_STYLES: [(&str, &str); 6] = [
    ("apa7", "APA 7th Edition"),
    ("nature", "Nature"),
    ("vancouver", "Vancouver (ICMJE)"),
    ("ieee", "IEEE"),
    ("chicago", "Chicago Author-Date"),
    ("harvard", "Harvard"),
];

fn author_surname(author: &str) -> &str {
    let trimmed = author.trim();
    if let Some((fam, _)) = trimmed.split_once(',') {
        fam.trim()
    } else {
        trimmed.split_whitespace().last().unwrap_or("Anonymous")
    }
}

/// Formats an in-text citation according to CSL 1.0.2 rules across 6 built-in styles.
#[must_use]
pub fn format_in_text_citation(
    cit: &Citation,
    style: CitationStyle,
    index_1based: usize,
) -> String {
    let first_author = cit
        .authors
        .first()
        .map(|s| author_surname(s))
        .filter(|s| !s.is_empty())
        .unwrap_or("Anonymous");
    let year = if cit.year.is_empty() {
        "n.d."
    } else {
        cit.year.as_str()
    };
    match style {
        CitationStyle::Ieee => format!("[{index_1based}]"),
        CitationStyle::Vancouver | CitationStyle::Nature => format!("({index_1based})"),
        CitationStyle::Apa7 | CitationStyle::Harvard => match cit.authors.len() {
            0 | 1 => format!("({first_author}, {year})"),
            2 => {
                let second = author_surname(&cit.authors[1]);
                format!("({first_author} & {second}, {year})")
            }
            _ => format!("({first_author} et al., {year})"),
        },
        CitationStyle::Chicago => match cit.authors.len() {
            0 | 1 => format!("({first_author} {year})"),
            2 => {
                let second = author_surname(&cit.authors[1]);
                format!("({first_author} and {second} {year})")
            }
            _ => format!("({first_author} et al. {year})"),
        },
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
        title = xml_escape(title),
        id = xml_escape(style_id)
    )
}

/// Extracts all PDF annotation/highlight `/Contents (...)` and `/Contents <...>` strings
/// cleanly from raw PDF bytes (including FlateDecode object streams), without panicking
/// on EOF or arbitrary non-UTF-8 binary sequences.
#[must_use]
pub fn extract_pdf_highlights(pdf_bytes: &[u8]) -> Vec<String> {
    let mut notes = Vec::new();
    let text = String::from_utf8_lossy(pdf_bytes);
    extract_contents_from_text(&text, &mut notes);

    // Best-effort scan of FlateDecode streams for compressed annotation dictionaries.
    let mut scan = 0usize;
    while let Some(rel) = find_bytes(&pdf_bytes[scan..], b"stream") {
        let mut s_start = scan + rel + b"stream".len();
        if pdf_bytes.get(s_start) == Some(&b'\r') {
            s_start += 1;
        }
        if pdf_bytes.get(s_start) == Some(&b'\n') {
            s_start += 1;
        } else {
            scan = s_start;
            continue;
        }
        let Some(end_rel) = find_bytes(&pdf_bytes[s_start..], b"endstream") else {
            break;
        };
        let s_end = s_start + end_rel;
        let stream_data = &pdf_bytes[s_start..s_end];
        // Check zlib CM=8 (DEFLATE) header byte, skip the 2-byte zlib header, and bound
        // decompression to 4 MiB per stream so hostile PDFs cannot trigger memory exhaustion.
        if stream_data.len() > 6 && (stream_data[0] & 0x0f) == 8 {
            if let Ok(inflated) = inflate_raw(&stream_data[2..], 4 * 1024 * 1024) {
                let inflated_text = String::from_utf8_lossy(&inflated);
                extract_contents_from_text(&inflated_text, &mut notes);
            }
        }
        scan = s_end + b"endstream".len();
    }
    notes
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_contents_from_text(text: &str, notes: &mut Vec<String>) {
    let mut pos = 0usize;
    while pos < text.len() {
        let Some(rel) = text[pos..].find("/Contents") else {
            break;
        };
        let start = pos + rel + "/Contents".len();
        if start >= text.len() {
            break;
        }
        let rest = &text[start..];
        let trimmed_offset = rest.len() - rest.trim_start().len();
        let open_pos = start + trimmed_offset;
        if open_pos >= text.len() {
            break;
        }
        if text[open_pos..].starts_with('(') {
            let content_start = open_pos + 1;
            let mut depth = 1usize;
            let mut buf = String::new();
            let mut end_pos = content_start;
            let mut chars = text[content_start..].char_indices().peekable();
            while let Some((off, ch)) = chars.next() {
                end_pos = content_start + off + ch.len_utf8();
                if ch == '\\' {
                    if let Some(&(next_off, next_ch)) = chars.peek() {
                        chars.next();
                        end_pos = content_start + next_off + next_ch.len_utf8();
                        match next_ch {
                            'n' => buf.push('\n'),
                            'r' => buf.push('\r'),
                            't' => buf.push('\t'),
                            'b' => buf.push('\u{0008}'),
                            'f' => buf.push('\u{000c}'),
                            '\r' | '\n' => {}
                            d if ('0'..='7').contains(&d) => {
                                let mut oct = String::new();
                                oct.push(d);
                                for _ in 0..2 {
                                    if let Some(&(o_off, o_ch)) = chars.peek() {
                                        if ('0'..='7').contains(&o_ch) {
                                            oct.push(o_ch);
                                            chars.next();
                                            end_pos = content_start + o_off + o_ch.len_utf8();
                                        } else {
                                            break;
                                        }
                                    }
                                }
                                if let Ok(v) = u8::from_str_radix(&oct, 8) {
                                    buf.push(v as char);
                                }
                            }
                            other => buf.push(other),
                        }
                    }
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
        } else if text[open_pos..].starts_with('<') && !text[open_pos..].starts_with("<<") {
            let hex_start = open_pos + 1;
            if let Some(close_rel) = text[hex_start..].find('>') {
                let hex_raw = &text[hex_start..hex_start + close_rel];
                if let Some(decoded) = decode_pdf_hex_string(hex_raw) {
                    let cleaned = decoded.trim().to_string();
                    if !cleaned.is_empty() {
                        notes.push(cleaned);
                    }
                }
                pos = hex_start + close_rel + 1;
            } else {
                break;
            }
        } else {
            let step = text[open_pos..].chars().next().map_or(0, char::len_utf8);
            if step == 0 {
                break;
            }
            pos = open_pos + step;
        }
    }
}

fn decode_pdf_hex_string(raw: &str) -> Option<String> {
    let mut digits: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 == 1 {
        digits.push(b'0');
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        bytes.push(((hi << 4) | lo) as u8);
    }
    // PDF hex strings beginning with `0xFE 0xFF` encode big-endian UTF-16BE text (ISO 32000).
    if bytes.starts_with(&[0xfe, 0xff]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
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
    for cand in [
        "tesseract",
        "/usr/bin/tesseract",
        "/usr/local/bin/tesseract",
    ] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Runs local offline OCR on an image file via `tesseract` (returns clean error if absent).
pub fn run_local_ocr(image_path: &Path, lang: &str) -> Result<String> {
    let lang_trimmed = lang.trim();
    if lang_trimmed.is_empty()
        || !lang_trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '+')
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid tesseract language specifier '{lang}'"
        )));
    }
    // Prefix paths starting with `-` using `./` so `tesseract` cannot misinterpret a
    // filename as a CLI option flag; pair with strict ASCII `[A-Za-z0-9_+]` language check.
    let safe_image_path = if image_path.to_string_lossy().starts_with('-') {
        PathBuf::from(".").join(image_path)
    } else {
        image_path.to_path_buf()
    };
    let bin = find_tesseract().ok_or_else(|| {
        HeyHoError::Other("Local `tesseract` OCR engine is not installed on this host".into())
    })?;
    let mut child = Command::new(bin)
        .arg(&safe_image_path)
        .arg("stdout")
        .args(["-l", lang_trimmed])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing tesseract stdout".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing tesseract stderr".into()))?;
    let out_h = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .take(OCR_MAX_OUTPUT_BYTES as u64)
            .read_to_end(&mut buf);
        buf
    });
    let err_h = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.take(64 * 1024).read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if start.elapsed() >= OCR_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err(HeyHoError::Other(
                    "tesseract OCR timed out after 60s".into(),
                ));
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let stdout = out_h.join().unwrap_or_default();
    let stderr = err_h.join().unwrap_or_default();
    if !status.success() {
        return Err(HeyHoError::Other(format!(
            "tesseract OCR failed: {}",
            String::from_utf8_lossy(&stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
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
            m.insert("title".into(), JsonValue::String(c.title.clone()));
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
        assert_eq!(
            format_in_text_citation(&cits[0], CitationStyle::Apa7, 1),
            "(Wolberg & Lombard, 2026)"
        );
        assert_eq!(
            format_in_text_citation(&cits[0], CitationStyle::Chicago, 1),
            "(Wolberg and Lombard 2026)"
        );
        assert_eq!(
            format_in_text_citation(&cits[0], CitationStyle::Ieee, 1),
            "[1]"
        );
        assert!(builtin_csl_xml("apa7").contains("http://purl.org/net/xbiblio/csl"));

        let bib3 = "@article{w3,\n  author = {Wolberg, Y. and Lombard, Z. and Hazelhurst, S.},\n  year = {2026}\n}";
        let cits3 = parse_bibtex(bib3);
        assert_eq!(
            format_in_text_citation(&cits3[0], CitationStyle::Apa7, 1),
            "(Wolberg et al., 2026)"
        );

        let fake_pdf = b"%PDF-1.7\n1 0 obj<< /Subtype /Highlight /Contents (Ensemble F2 reached 0.8403 on DDD-UK) >>endobj\n2 0 obj<< /Subtype /Text /Contents (Check (nested) note) >>endobj\n%%EOF";
        let hl = extract_pdf_highlights(fake_pdf);
        assert_eq!(hl.len(), 2);
        assert_eq!(hl[0], "Ensemble F2 reached 0.8403 on DDD-UK");
        assert_eq!(hl[1], "Check (nested) note");
    }

    #[test]
    fn pdf_highlights_handle_eof_binary_bytes_and_xml_escape() {
        assert!(extract_pdf_highlights(b"/Contents").is_empty());
        assert!(extract_pdf_highlights(b"/Contents   ").is_empty());
        assert!(extract_pdf_highlights(b"/Contents \xff\xfe/Contents (ok)").len() == 1);
        assert_eq!(
            extract_pdf_highlights(b"/Contents <FEFF00480069>"),
            vec!["Hi".to_string()]
        );
        let xml = builtin_csl_xml("x\"><evil/>");
        assert!(!xml.contains("<evil/>"));
        assert!(run_local_ocr(Path::new("x.png"), "--bad").is_err());
    }
}
