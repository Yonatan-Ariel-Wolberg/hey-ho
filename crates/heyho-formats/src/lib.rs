//! **`heyho-formats` Umbrella** (Folio Canvas, Typeset Studio, MarkWeave, QuillBinder, SlideCraft, PressForge, SceneScript, FormCast, GridCalc, PageLens, PolyMorph) — Pure-Rust document interchange, multi-format publishing, and structural parity auditing.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; verify-before-overwrite atomic archive writes; hardened ZIP/XML validation blocking Zip-Slip, Zip-Bomb, XXE, and malformed parts before any output is persisted
//! - **Key Public APIs:** `audit`, `docx`, `epub`, `epub_audit`, `fountain_quarto`, `html`, `ir`, `latex`, `markdown`, `odt`, `ole2`, `omml`, `overleaf`, `pdf_native`, `pdf_toolkit`, `pptx`, `preflight`, `scrivener`, `templates`, `typst`, `universal_import`, `xlsx`, `validate_xml_archive_bytes`, `write_verified_archive_file`
//!
//! Exports and imports `.md`, `.html`, `.tex`, `.typ`, `.zip`, `.docx`, `.odt`, `.pptx`, `.xlsx`, `.epub`, `.pdf`, `.scriv`, `.rtf`, `.fountain`, `.qmd`, and `.doc`/`.dot` compatibility formats, alongside 50 built-in templates across 6 categories and dual-engine parity auditing.

#![forbid(unsafe_code)]

pub mod audit;
pub mod docx;
pub mod epub;
pub mod epub_audit;
pub mod fountain_quarto;
pub mod html;
pub mod ir;
pub mod latex;
pub mod markdown;
pub mod odt;
pub mod ole2;
pub mod omml;
pub mod overleaf;
pub mod pdf_native;
pub mod pdf_toolkit;
pub mod pptx;
pub mod preflight;
pub mod scriv_overleaf;
pub mod scrivener;
pub mod templates;
pub mod typst;
pub mod universal_import;
pub mod xlsx;

use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::validate_well_formed_xml;
use heyho_core::zip::ZipReader;
use std::path::Path;

/// Verifies every XML-family entry (`.xml`, `.rels`, `.xhtml`, `.opf`, `.svg`) inside a ZIP
/// archive buffer via hardened [`ZipReader`] and [`validate_well_formed_xml`].
/// Returns the number of verified XML entries, or an error if ANY part is malformed.
pub fn validate_xml_archive_bytes(bytes: &[u8]) -> Result<usize> {
    // Hardened ZipReader enforces CRC-32, Zip-Slip, and Zip-Bomb checks before any XML part is scanned.
    let zr = ZipReader::from_bytes(bytes)?;
    let mut checked = 0usize;
    for entry in zr.entries() {
        let lower = entry.name.to_ascii_lowercase();
        if lower.ends_with(".xml")
            || lower.ends_with(".rels")
            || lower.ends_with(".xhtml")
            || lower.ends_with(".opf")
            || lower.ends_with(".svg")
        {
            // Reject invalid UTF-8 or unbalanced/malformed XML across every package XML-family entry.
            let text = std::str::from_utf8(&entry.data).map_err(|_| {
                HeyHoError::InvalidFormat(format!(
                    "archive entry '{}' is not valid UTF-8",
                    entry.name
                ))
            })?;
            validate_well_formed_xml(text).map_err(|e| {
                HeyHoError::InvalidFormat(format!("malformed XML in '{}': {e}", entry.name))
            })?;
            checked += 1;
        }
    }
    Ok(checked)
}

/// Verify-before-overwrite archive writer: validates all ZIP/XML parts BEFORE atomically
/// replacing `out_path`, guaranteeing an existing document is never clobbered by invalid XML.
pub fn write_verified_archive_file(out_path: &Path, bytes: &[u8]) -> Result<usize> {
    // Validation runs strictly in memory before atomic_write_bytes touches the target path.
    let checked = validate_xml_archive_bytes(bytes)?;
    atomic_write_bytes(out_path, bytes)?;
    Ok(checked)
}

/// Depth-aware XML tag close finder shared across `.docx`, `.odt`, `.pptx`, and `audit.rs`.
/// Correctly tracks nested occurrences of `tag` and ignores self-closing `<tag .../>`.
pub(crate) fn find_matching_xml_close(
    xml: &str,
    tag: &str,
    after_open_gt: usize,
) -> Option<(usize, usize)> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    // Caller already consumed the opening `<tag ...>`; scan until nesting depth drops to 0.
    let mut depth = 1usize;
    let mut pos = after_open_gt;
    let bytes = xml.as_bytes();
    while pos < xml.len() {
        let rest = &xml[pos..];
        let next_o = rest.find(&open_prefix);
        let next_c = rest.find(&close_tag);
        match (next_o, next_c) {
            (Some(o), Some(c)) if o < c => {
                let abs = pos + o;
                let after = abs + open_prefix.len();
                // Require an XML name delimiter so prefix-sharing tags (e.g. `<w:pPr>` for `<w:p>`) do not increment depth.
                let is_tag = matches!(
                    bytes.get(after),
                    Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
                );
                if is_tag {
                    if let Some(gt_rel) = xml[abs..].find('>') {
                        let gt_abs = abs + gt_rel;
                        // Self-closing `<tag .../>` opens and closes immediately and must not raise depth.
                        if bytes.get(gt_abs.saturating_sub(1)) != Some(&b'/') {
                            depth += 1;
                        }
                        pos = gt_abs + 1;
                        continue;
                    }
                }
                pos = after;
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some((pos + c, pos + c + close_tag.len()));
                }
                pos += c + close_tag.len();
            }
            _ => return None,
        }
    }
    None
}
