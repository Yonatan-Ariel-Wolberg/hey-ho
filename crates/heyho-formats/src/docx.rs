//! **Folio Canvas** — Native OOXML `.docx` exporter and depth-aware round-trip importer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero filesystem reads unless jailed `base_dir` is opted in via `safe_join` + symlink containment; SVG XXE/XSS element & URI sanitizer; URL scheme allowlist; verify-before-overwrite archive writes
//! - **Key Public APIs:** `DocxOptions`, `markdown_to_docx_bytes`, `export_docx_bytes`, `write_docx_file`, `import_docx_bytes`, `import_docx_to_markdown`, `sanitize_and_validate_svg`, `derive_short_caption`
//!
//! Produces and parses ECMA-376 `.docx` archives featuring Booktabs DXA tables (`<w:tblHeader/>`, `<w:cantSplit/>`, `<w:gridSpan>`, `<w:vMerge>`), Portrait/Landscape `<w:sectPr>` breaks with Roman/Arabic `<w:pgNumType>`, `<asvg:svgBlip>` vector figures, `<m:oMath>` equations, Track Changes, comments, and pre-populated dot-leader TOC/LOF/LOT fields.

use crate::find_matching_xml_close;
use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TableCellSpan, TocFieldKind, VerticalMerge,
};
use crate::markdown::{parse_markdown, render_markdown};
use heyho_core::error::Result;
use heyho_core::fs_safe::safe_join;
use heyho_core::xml::{extract_attr, validate_well_formed_xml, xml_escape, xml_unescape};
use heyho_core::zip::{reject_xml_dtd_and_entities, ZipReader, ZipWriter};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Valid 1x1 transparent PNG fallback paired with `<asvg:svgBlip>` for OOXML compliance.
const FALLBACK_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

const MAX_SVG_BYTES: usize = 16 * 1024 * 1024;
const MAX_RASTER_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_IMG_CX_EMU: u64 = 5_486_400; // 6.0 inches
const DEFAULT_IMG_CY_EMU: u64 = 3_429_000; // 3.75 inches
const MAX_IMG_CY_EMU: u64 = 4_572_000; // 5.0 inches

/// Configuration options for `.docx` generation.
#[derive(Clone, Debug)]
pub struct DocxOptions {
    pub author: String,
    pub date_iso: String,
    /// Optional workspace root directory jailing local `.png`/`.jpg`/`.svg` figure lookups
    /// via `safe_join`. When `None` (default), NO filesystem reads are ever performed.
    pub base_dir: Option<PathBuf>,
}

impl Default for DocxOptions {
    fn default() -> Self {
        Self {
            author: "Hey-Ho Author".to_string(),
            date_iso: "2026-01-01T00:00:00Z".to_string(),
            base_dir: None,
        }
    }
}

impl DocxOptions {
    /// Sets a jailed `base_dir` for resolving relative local figure files safely.
    #[must_use]
    pub fn with_base_dir(mut self, base_dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(base_dir.into());
        self
    }
}

#[derive(Clone, Debug)]
struct SectionState {
    orientation: SectionOrientation,
    page_number: Option<PageNumberFormat>,
    page_start: Option<u32>,
    different_first_page: bool,
}

impl Default for SectionState {
    fn default() -> Self {
        Self {
            orientation: SectionOrientation::Portrait,
            page_number: None,
            page_start: None,
            different_first_page: false,
        }
    }
}

enum MediaPayload {
    SvgWithPngFallback {
        svg_xml: String,
        png_bytes: Option<Vec<u8>>,
    },
    Png {
        bytes: Vec<u8>,
    },
    Jpeg {
        bytes: Vec<u8>,
    },
}

struct MediaAsset {
    r_id_primary: String,
    r_id_svg: Option<String>,
    primary_target: String,
    svg_target: Option<String>,
    payload: MediaPayload,
    cx_emu: u64,
    cy_emu: u64,
}

struct CommentRecord {
    id: usize,
    text: String,
}

/// Sanitizes and validates an SVG XML payload:
/// - rejects oversized input and `<!ENTITY` (XXE),
/// - strips `<!DOCTYPE ...>`, non-`<?xml` processing instructions, foreign-namespace elements
///   (any non-SVG XML namespace such as XHTML `h:body`/`<body xmlns="...xhtml">`), and all
///   active/script/style/SMIL/embedding/XHTML-resource elements by local name,
/// - strips `on*=` event-handler attributes, `xml:base`/`manifest`/`profile`/`srcset`/`poster`/`ping`,
///   raw-URL `background`, CSS obfuscation (`/*...*/`, `\hex`), double-encoded & HTML5 entities
///   (`&colon;`, `&tab;`, `&newline;`), dangerous URI/CSS payloads (`javascript:`, `vbscript:`,
///   `data:text/html`, `data:image/svg+xml`, `data:application/xhtml+xml`, `data:text/xml`,
///   `expression(`, `@import`, `image-set(`, `src(`, `image(`, `cross-fade(`, `element(`,
///   external `url(...)`), and external `href` on `<use>`/`<image>`/`<feImage>`/`<pattern>`/`<linearGradient>`/`<radialGradient>`,
/// - verifies `<svg` root presence and well-formed XML via `validate_well_formed_xml`.
#[must_use]
pub fn sanitize_and_validate_svg(raw: &str) -> Option<String> {
    const FORBIDDEN_SVG_LOCAL_TAGS: &[&str] = &[
        "script",
        "style",
        "foreignobject",
        "iframe",
        "object",
        "embed",
        "applet",
        "handler",
        "listener",
        "set",
        "animate",
        "animatecolor",
        "animatetransform",
        "animatemotion",
        "discard",
    ];

    if raw.is_empty() || raw.len() > MAX_SVG_BYTES {
        return None;
    }
    let clean_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw).trim();
    // Defense-in-depth XXE gate: reject any entity declaration before stripping DOCTYPE or active tags.
    let upper = clean_bom.to_ascii_uppercase();
    if upper.contains("<!ENTITY") {
        return None;
    }
    // Strip DOCTYPE, foreign-namespace / XHTML elements, and active scripting/style/embedding/SMIL
    // elements to a fixed point so nested-tag reconstruction (e.g. `<scr<script/>ipt>`) cannot survive.
    let mut s = strip_doctype_decls(clean_bom);
    for _ in 0..4 {
        let prev = s.clone();
        s = strip_foreign_ns_and_blocked_svg_elements(&s);
        for tag in FORBIDDEN_SVG_LOCAL_TAGS {
            s = strip_xml_element_ci(&s, tag);
        }
        if s == prev {
            break;
        }
    }
    s = strip_dangerous_svg_attributes(&s);
    let trimmed = s.trim();
    if !has_svg_root(trimmed) {
        return None;
    }
    if validate_well_formed_xml(trimmed).is_err() {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_svg_namespace_uri(ns: &str) -> bool {
    let t = ns.trim();
    t.is_empty() || t.eq_ignore_ascii_case("http://www.w3.org/2000/svg")
}

fn is_blocked_xhtml_or_active_local(local_lower: &str) -> bool {
    matches!(
        local_lower,
        "script"
            | "style"
            | "foreignobject"
            | "iframe"
            | "object"
            | "embed"
            | "applet"
            | "handler"
            | "listener"
            | "set"
            | "animate"
            | "animatecolor"
            | "animatetransform"
            | "animatemotion"
            | "discard"
            | "html"
            | "head"
            | "body"
            | "base"
            | "link"
            | "meta"
            | "img"
            | "picture"
            | "source"
            | "video"
            | "audio"
            | "track"
            | "form"
            | "input"
            | "button"
            | "textarea"
            | "select"
            | "frame"
            | "frameset"
            | "table"
            | "tr"
            | "td"
            | "th"
            | "tbody"
            | "thead"
            | "tfoot"
    ) || local_lower.starts_with("animate")
}

/// Parses raw XML attributes `(name, value)` from the attribute substring inside an opening tag.
fn parse_svg_tag_attrs_raw(attr_src: &str) -> Vec<(String, String)> {
    let bytes = attr_src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let ns = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = &attr_src[ns..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let vs = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let v = &attr_src[vs..i];
            if i < bytes.len() {
                i += 1;
            }
            v
        } else {
            let vs = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &attr_src[vs..i]
        };
        if !name.is_empty() {
            out.push((name.to_string(), xml_unescape(val)));
        }
    }
    out
}

/// Strips any element belonging to a non-SVG XML namespace (e.g., `<h:body>`, `<body xmlns="...xhtml">`,
/// `<h:table>`, `<ev:listener>`), any blocked active/XHTML element, and any non-`<?xml` PI.
fn strip_foreign_ns_and_blocked_svg_elements(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut ns_stack: Vec<(Option<String>, BTreeMap<String, String>)> = Vec::new();
    let mut skip_depth = 0usize;

    while pos < bytes.len() {
        let Some(lt_rel) = input[pos..].find('<') else {
            if skip_depth == 0 {
                out.push_str(&input[pos..]);
            }
            break;
        };
        let lt = pos + lt_rel;
        if skip_depth == 0 {
            out.push_str(&input[pos..lt]);
        }

        if input[lt..].starts_with("<!--") {
            if let Some(end) = input[lt + 4..].find("-->") {
                let after = lt + 4 + end + 3;
                if skip_depth == 0 {
                    out.push_str(&input[lt..after]);
                }
                pos = after;
                continue;
            }
            break;
        }
        if input[lt..].starts_with("<![CDATA[") {
            if let Some(end) = input[lt + 9..].find("]]>") {
                let after = lt + 9 + end + 3;
                if skip_depth == 0 {
                    out.push_str(&input[lt..after]);
                }
                pos = after;
                continue;
            }
            break;
        }
        if input[lt..].starts_with("<?") {
            if let Some(end) = input[lt + 2..].find("?>") {
                let after = lt + 2 + end + 2;
                let pi_body = input[lt + 2..lt + 2 + end].trim_start();
                let is_xml_decl = pi_body
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .is_some_and(|t| t.eq_ignore_ascii_case("xml"));
                if skip_depth == 0 && is_xml_decl {
                    out.push_str(&input[lt..after]);
                }
                pos = after;
                continue;
            }
            break;
        }

        let Some(gt) = find_xml_tag_close_gt(bytes, lt + 1) else {
            if skip_depth == 0 {
                out.push_str(&input[lt..]);
            }
            break;
        };
        let raw_tag = &input[lt..=gt];
        pos = gt + 1;

        if raw_tag.starts_with("<!") {
            if skip_depth == 0 {
                out.push_str(raw_tag);
            }
            continue;
        }

        let is_closing = raw_tag.starts_with("</");
        let is_self_closing = !is_closing && raw_tag.ends_with("/>");

        if skip_depth > 0 {
            if is_closing {
                skip_depth -= 1;
            } else if !is_self_closing {
                skip_depth += 1;
            }
            continue;
        }

        if is_closing {
            ns_stack.pop();
            out.push_str(raw_tag);
            continue;
        }

        let inner_end = if is_self_closing {
            raw_tag.len().saturating_sub(2)
        } else {
            raw_tag.len().saturating_sub(1)
        };
        let inner = raw_tag[1..inner_end].trim();
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let qname = &inner[..name_end];
        let attrs = parse_svg_tag_attrs_raw(&inner[name_end..]);

        let (mut cur_default_ns, mut cur_prefixes) = ns_stack
            .last()
            .cloned()
            .unwrap_or_else(|| (None, BTreeMap::new()));
        for (k, v) in &attrs {
            if k == "xmlns" {
                cur_default_ns = Some(v.trim().to_string());
            } else if let Some(pfx) = k.strip_prefix("xmlns:") {
                cur_prefixes.insert(pfx.to_string(), v.trim().to_string());
            }
        }

        let (elem_prefix, elem_local) = match qname.split_once(':') {
            Some((p, l)) => (Some(p), l),
            None => (None, qname),
        };
        let local_lower = elem_local.to_ascii_lowercase();

        let is_foreign_ns = match elem_prefix {
            Some(pfx) => !cur_prefixes
                .get(pfx)
                .is_some_and(|uri| is_svg_namespace_uri(uri)),
            None => cur_default_ns
                .as_deref()
                .is_some_and(|uri| !is_svg_namespace_uri(uri)),
        };

        if is_foreign_ns || is_blocked_xhtml_or_active_local(&local_lower) {
            if !is_self_closing {
                skip_depth = 1;
            }
            continue;
        }

        if !is_self_closing {
            ns_stack.push((cur_default_ns, cur_prefixes));
        }
        out.push_str(raw_tag);
    }

    out
}

fn has_svg_root(xml: &str) -> bool {
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if xml[pos..].starts_with("<?") {
            if let Some(end) = xml[pos + 2..].find("?>") {
                pos += 2 + end + 2;
                continue;
            }
            return false;
        }
        if xml[pos..].starts_with("<!--") {
            if let Some(end) = xml[pos + 4..].find("-->") {
                pos += 4 + end + 3;
                continue;
            }
            return false;
        }
        return xml[pos..].starts_with("<svg>")
            || xml[pos..].starts_with("<svg ")
            || xml[pos..].starts_with("<svg\n")
            || xml[pos..].starts_with("<svg\t")
            || xml[pos..].starts_with("<svg/")
            || xml[pos..].starts_with("<svg:svg");
    }
    false
}

fn strip_doctype_decls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let upper = input.to_ascii_uppercase();
    while let Some(rel) = upper[pos..].find("<!DOCTYPE") {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        let mut i = start + "<!DOCTYPE".len();
        let bytes = input.as_bytes();
        let mut bracket_depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => {
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        pos = i;
    }
    out.push_str(&input[pos..]);
    out
}

fn is_xml_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}

fn is_xml_prefix_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn xml_qname_matches_local_ci(qname_lower: &str, lower_tag: &str) -> bool {
    if qname_lower == lower_tag {
        return true;
    }
    if let Some((prefix, local)) = qname_lower.split_once(':') {
        return !prefix.is_empty()
            && !local.contains(':')
            && prefix.bytes().all(is_xml_prefix_byte)
            && local == lower_tag;
    }
    false
}

fn find_xml_tag_close_gt(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

fn strip_xml_element_ci(input: &str, tag: &str) -> String {
    let lower_tag = tag.to_ascii_lowercase();
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lbytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(rel) = input[pos..].find('<') {
        let start = pos + rel;
        // Skip comments and CDATA verbatim so we do not corrupt unrelated XML markup.
        if input[start..].starts_with("<!--") {
            if let Some(end) = input[start + 4..].find("-->") {
                let after = start + 4 + end + 3;
                out.push_str(&input[pos..after]);
                pos = after;
                continue;
            }
        }
        if input[start..].starts_with("<![CDATA[") {
            if let Some(end) = input[start + 9..].find("]]>") {
                let after = start + 9 + end + 3;
                out.push_str(&input[pos..after]);
                pos = after;
                continue;
            }
        }

        let name_start = start + 1;
        let mut name_end = name_start;
        while name_end < lbytes.len() && is_xml_tag_name_byte(lbytes[name_end]) {
            name_end += 1;
        }
        let qname_lower = &lower[name_start..name_end];
        let valid_boundary = matches!(
            bytes.get(name_end),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        );

        if name_end == name_start
            || !valid_boundary
            || !xml_qname_matches_local_ci(qname_lower, &lower_tag)
        {
            out.push_str(&input[pos..start + 1]);
            pos = start + 1;
            continue;
        }

        // Matched `<tag ...>` or `<prefix:tag ...>` (case-insensitive).
        out.push_str(&input[pos..start]);
        let Some(gt_abs) = find_xml_tag_close_gt(bytes, name_end) else {
            return out;
        };
        if bytes.get(gt_abs.saturating_sub(1)) == Some(&b'/') {
            pos = gt_abs + 1;
            continue;
        }

        // Scan forward for the matching closing tag `</qname ...>` (handling nested same-tag depth).
        let mut depth = 1usize;
        let mut scan = gt_abs + 1;
        let mut closed_at = None;
        while let Some(lt_rel) = input[scan..].find('<') {
            let lt = scan + lt_rel;
            if bytes.get(lt + 1) == Some(&b'/') {
                let cn_start = lt + 2;
                let mut cn_end = cn_start;
                while cn_end < lbytes.len() && is_xml_tag_name_byte(lbytes[cn_end]) {
                    cn_end += 1;
                }
                let close_qname = &lower[cn_start..cn_end];
                let mut after_ws = cn_end;
                while after_ws < bytes.len() && bytes[after_ws].is_ascii_whitespace() {
                    after_ws += 1;
                }
                if close_qname == qname_lower && bytes.get(after_ws) == Some(&b'>') {
                    depth -= 1;
                    if depth == 0 {
                        closed_at = Some(after_ws + 1);
                        break;
                    }
                    scan = after_ws + 1;
                    continue;
                }
            } else {
                let on_start = lt + 1;
                let mut on_end = on_start;
                while on_end < lbytes.len() && is_xml_tag_name_byte(lbytes[on_end]) {
                    on_end += 1;
                }
                if &lower[on_start..on_end] == qname_lower
                    && matches!(
                        bytes.get(on_end),
                        Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
                    )
                {
                    if let Some(inner_gt) = find_xml_tag_close_gt(bytes, on_end) {
                        if bytes.get(inner_gt.saturating_sub(1)) != Some(&b'/') {
                            depth += 1;
                        }
                        scan = inner_gt + 1;
                        continue;
                    }
                }
            }
            scan = lt + 1;
        }
        if let Some(end_pos) = closed_at {
            pos = end_pos;
        } else {
            return out;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn strip_dangerous_svg_attributes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let Some(lt_rel) = input[pos..].find('<') else {
            out.push_str(&input[pos..]);
            break;
        };
        let lt = pos + lt_rel;
        out.push_str(&input[pos..lt]);

        if input[lt..].starts_with("<!--") {
            if let Some(end) = input[lt + 4..].find("-->") {
                out.push_str(&input[lt..lt + 4 + end + 3]);
                pos = lt + 4 + end + 3;
                continue;
            }
        }
        if input[lt..].starts_with("<![CDATA[") {
            if let Some(end) = input[lt + 9..].find("]]>") {
                out.push_str(&input[lt..lt + 9 + end + 3]);
                pos = lt + 9 + end + 3;
                continue;
            }
        }

        let mut i = lt + 1;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                Some(q) if b == q => quote = None,
                Some(_) => {}
                None if b == b'"' || b == b'\'' => quote = Some(b),
                None if b == b'>' => break,
                None => {}
            }
            i += 1;
        }
        if i >= bytes.len() {
            out.push_str(&input[lt..]);
            break;
        }
        let raw_tag = &input[lt..=i];
        out.push_str(&clean_svg_tag_attrs(raw_tag));
        pos = i + 1;
    }
    out
}

fn clean_svg_tag_attrs(tag: &str) -> String {
    if tag.starts_with("</") || tag.starts_with("<?") || tag.starts_with("<!") {
        return tag.to_string();
    }
    let self_closing = tag.ends_with("/>");
    let inner_end = if self_closing {
        tag.len().saturating_sub(2)
    } else {
        tag.len().saturating_sub(1)
    };
    let inner = &tag[1..inner_end];
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let tag_name = &inner[..i];
    let tag_lower = tag_name.to_ascii_lowercase();
    let tag_local = tag_lower
        .rsplit_once(':')
        .map_or(tag_lower.as_str(), |(_, l)| l);
    let mut out = String::with_capacity(tag.len());
    out.push('<');
    out.push_str(tag_name);

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &inner[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if !attr_name.is_empty() && !attr_name.to_ascii_lowercase().starts_with("on") {
                out.push(' ');
                out.push_str(attr_name);
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let (quote, val_raw) = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let vs = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let v = &inner[vs..i];
            if i < bytes.len() {
                i += 1;
            }
            (q as char, v)
        } else {
            let vs = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            ('"', &inner[vs..i])
        };

        let lower_name = attr_name.to_ascii_lowercase();
        let is_xmlns = lower_name == "xmlns" || lower_name.starts_with("xmlns:");
        let local_name = lower_name
            .rsplit_once(':')
            .map_or(lower_name.as_str(), |(_, l)| l);
        let is_event_handler = !is_xmlns && local_name.starts_with("on") && local_name.len() > 2;
        let is_blocked_attr_name = !is_xmlns
            && matches!(
                local_name,
                "base"
                    | "manifest"
                    | "profile"
                    | "srcset"
                    | "poster"
                    | "ping"
                    | "codebase"
                    | "archive"
                    | "longdesc"
                    | "usemap"
                    | "dynsrc"
                    | "lowsrc"
                    | "action"
                    | "formaction"
            );
        let is_unsafe_background =
            !is_xmlns && local_name == "background" && is_unsafe_background_attr_value(val_raw);
        let is_ref_attr =
            !is_xmlns && matches!(local_name, "href" | "src" | "to" | "values" | "from" | "by");
        let is_dangerous_payload =
            !is_xmlns && is_unsafe_svg_attr_value(val_raw, is_ref_attr || local_name == "style");
        let is_external_element_ref = !is_xmlns
            && matches!(local_name, "href" | "src")
            && match tag_local {
                "use" | "pattern" | "lineargradient" | "radialgradient" => {
                    is_external_use_href(val_raw)
                }
                "image" | "feimage" => is_external_image_href(val_raw),
                _ => false,
            };

        if !is_event_handler
            && !is_blocked_attr_name
            && !is_unsafe_background
            && !is_dangerous_payload
            && !is_external_element_ref
        {
            out.push(' ');
            out.push_str(attr_name);
            out.push('=');
            out.push(quote);
            out.push_str(val_raw);
            out.push(quote);
        }
    }

    if self_closing {
        out.push_str("/>");
    } else {
        out.push('>');
    }
    out
}

/// Decodes XML & HTML5 named/numeric entities (2 passes, also stripping zero/control numeric
/// refs such as `&#0;` and decoding `&colon;`, `&tab;`, `&newline;`) so double-encoded or
/// HTML5-entity payloads like `&amp;#x6a;avascript:`, `java&tab;script&colon;`, and
/// `java&#0;script:` cannot evade security checks.
fn decode_xml_entities_2pass(val: &str) -> String {
    fn decode_one_pass(input: &str) -> String {
        let base = xml_unescape(input);
        let mut out = String::with_capacity(base.len());
        let bytes = base.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'&' && bytes.get(i + 1) == Some(&b'#') {
                let mut j = i + 2;
                let is_hex = matches!(bytes.get(j), Some(b'x' | b'X'));
                if is_hex {
                    j += 1;
                }
                let d_start = j;
                while j < bytes.len()
                    && (j - d_start) < 8
                    && if is_hex {
                        bytes[j].is_ascii_hexdigit()
                    } else {
                        bytes[j].is_ascii_digit()
                    }
                {
                    j += 1;
                }
                if j > d_start {
                    let digits = &base[d_start..j];
                    let has_semi = bytes.get(j) == Some(&b';');
                    let parsed = if is_hex {
                        u32::from_str_radix(digits, 16).ok()
                    } else {
                        digits.parse::<u32>().ok()
                    };
                    if let Some(cp) = parsed {
                        if let Some(ch) = char::from_u32(cp) {
                            if !ch.is_control() {
                                out.push(ch);
                            }
                        }
                        i = if has_semi { j + 1 } else { j };
                        continue;
                    }
                }
            } else if bytes[i] == b'&' {
                if let Some(rel_semi) = base[i + 1..].find(';') {
                    if rel_semi > 0 && rel_semi <= 12 {
                        let ent = &base[i + 1..i + 1 + rel_semi];
                        let mapped = match ent.to_ascii_lowercase().as_str() {
                            "colon" => Some(':'),
                            "tab" => Some('\t'),
                            "newline" => Some('\n'),
                            "lpar" => Some('('),
                            "rpar" => Some(')'),
                            "sol" => Some('/'),
                            "bsol" => Some('\\'),
                            "semi" => Some(';'),
                            "commat" => Some('@'),
                            "num" => Some('#'),
                            _ => None,
                        };
                        if let Some(ch) = mapped {
                            out.push(ch);
                            i = i + 1 + rel_semi + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = base[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    let pass1 = decode_one_pass(val);
    decode_one_pass(&pass1)
}

/// Strips CSS `/* ... */` comments in O(N) linear time (including unterminated `/*` to EOF).
fn strip_css_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("/*") {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some(end_rel) = input[start + 2..].find("*/") {
            pos = start + 2 + end_rel + 2;
        } else {
            return out;
        }
    }
    out.push_str(&input[pos..]);
    out
}

/// Decodes CSS Syntax Level 3 backslash escapes (`\XXXXXX[optional ws]` and `\c`).
fn decode_css_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next.is_ascii_hexdigit() {
                let mut j = i + 1;
                while j < bytes.len() && (j - (i + 1)) < 6 && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if let Ok(cp) = u32::from_str_radix(&input[i + 1..j], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        if !ch.is_control() {
                            out.push(ch);
                        }
                    }
                }
                // CSS consumes a single optional trailing whitespace (or `\r\n`) after `\hex`.
                if j < bytes.len() && bytes[j] == b'\r' && bytes.get(j + 1) == Some(&b'\n') {
                    j += 2;
                } else if j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
                {
                    j += 1;
                }
                i = j;
                continue;
            }
            if !matches!(next, b'\n' | b'\r' | 0x0c) {
                let ch = input[i + 1..].chars().next().unwrap();
                out.push(ch);
                i += 1 + ch.len_utf8();
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Normalizes an SVG attribute value for security inspection:
/// 2-pass XML entity decode -> strip CSS comments -> decode CSS `\hex` escapes ->
/// strip CSS comments again -> remove whitespace & control characters -> ASCII lowercase.
fn normalize_svg_attr_for_check(val: &str) -> String {
    let decoded = decode_xml_entities_2pass(val);
    let no_comments1 = strip_css_comments(&decoded);
    let css_decoded = decode_css_escapes(&no_comments1);
    let no_comments2 = strip_css_comments(&css_decoded);
    no_comments2
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Returns `true` if `compact_lower` contains any CSS `url(...)` referencing an external or
/// non-fragment target (same-document `url(#id)` references are preserved).
fn contains_external_css_url(compact_lower: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = compact_lower[pos..].find("url(") {
        let arg_start = pos + rel + 4;
        let arg = &compact_lower[arg_start..];
        let trimmed_arg = arg.trim_start_matches(['"', '\'']);
        if !trimmed_arg.starts_with('#') {
            return true;
        }
        let Some(close_rel) = trimmed_arg.find(')') else {
            return true;
        };
        let frag = trimmed_arg[..close_rel].trim_end_matches(['"', '\'']);
        if frag.len() <= 1 || frag.contains(':') || frag.contains("//") || frag.contains('\\') {
            return true;
        }
        pos = arg_start;
    }
    false
}

fn contains_dangerous_css_func(compact_lower: &str) -> bool {
    const FUNCS: &[&str] = &["image-set(", "cross-fade(", "image(", "src(", "element("];
    let bytes = compact_lower.as_bytes();
    for needle in FUNCS {
        let mut pos = 0usize;
        while let Some(rel) = compact_lower[pos..].find(needle) {
            let start = pos + rel;
            let boundary_ok = if start == 0 {
                true
            } else {
                let prev = bytes[start - 1];
                !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
            };
            let vendor_prefixed = ["-webkit-", "-moz-", "-o-", "-ms-"]
                .iter()
                .any(|p| compact_lower[..start].ends_with(p));
            if boundary_ok || vendor_prefixed {
                return true;
            }
            pos = start + needle.len();
        }
    }
    false
}

fn is_unsafe_background_attr_value(val: &str) -> bool {
    let compact = normalize_svg_attr_for_check(val);
    if compact.is_empty() {
        return false;
    }
    // Legacy HTML `background="..."` triggers 0-click URL fetches on raw URLs/paths;
    // reject any value that isn't a plain `#hex` or alphabetic color keyword.
    if compact.starts_with('#')
        && matches!(compact.len(), 4 | 5 | 7 | 9)
        && compact[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    if compact.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    true
}

fn is_unsafe_svg_attr_value(val: &str, reject_file_scheme: bool) -> bool {
    let compact = normalize_svg_attr_for_check(val);
    if compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:text/html")
        || compact.contains("data:image/svg+xml")
        || compact.contains("data:application/xhtml")
        || compact.contains("data:text/xml")
        || compact.contains("data:application/xml")
        || compact.contains("expression(")
        || compact.contains("@import")
        || compact.contains("-moz-binding")
        || compact.contains("behavior:")
        || contains_dangerous_css_func(&compact)
        || contains_external_css_url(&compact)
    {
        return true;
    }
    if reject_file_scheme
        && (compact.starts_with("file:")
            || compact.contains(";file:")
            || compact.contains("url(file:"))
    {
        return true;
    }
    false
}

fn is_pure_internal_fragment(compact: &str) -> bool {
    compact.starts_with('#')
        && compact.len() > 1
        && !compact.contains(':')
        && !compact.contains("//")
        && !compact.contains('\\')
}

/// On `<use>` (and `<pattern>`/`<linearGradient>`/`<radialGradient>`), only pure same-document
/// `#fragment` references are permitted.
fn is_external_use_href(val: &str) -> bool {
    let compact = normalize_svg_attr_for_check(val);
    !is_pure_internal_fragment(&compact)
}

/// On `<image>` and `<feImage>`, block all external URLs / relative paths / active data URIs,
/// permitting only pure same-document `#fragment` or inline raster `data:image/(png|jpeg|jpg|gif|webp);`.
fn is_external_image_href(val: &str) -> bool {
    let compact = normalize_svg_attr_for_check(val);
    if is_pure_internal_fragment(&compact) {
        return false;
    }
    let is_safe_inline_raster = compact.starts_with("data:image/png;")
        || compact.starts_with("data:image/jpeg;")
        || compact.starts_with("data:image/jpg;")
        || compact.starts_with("data:image/gif;")
        || compact.starts_with("data:image/webp;");
    !is_safe_inline_raster
}

/// Pure-Rust RFC 4648 base64 encoder (0 external deps, `#![forbid(unsafe_code)]`).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// Pure-Rust RFC 4648 base64 decoder (ignores ASCII whitespace).
pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = [0u8; 4];
    let mut count = 0usize;
    let mut pad = 0usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            buf[count] = 0;
            count += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return None;
            }
            buf[count] = val(b)?;
            count += 1;
        }
        if count == 4 {
            let n = (u32::from(buf[0]) << 18)
                | (u32::from(buf[1]) << 12)
                | (u32::from(buf[2]) << 6)
                | u32::from(buf[3]);
            out.push(((n >> 16) & 0xFF) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if pad < 1 {
                out.push((n & 0xFF) as u8);
            }
            count = 0;
            pad = 0;
        }
    }
    if count != 0 {
        return None;
    }
    Some(out)
}

fn parse_img_width_hint(src: &str, max_w_emu: u64) -> Option<u64> {
    // Supports optional `;wfrac=0.38` / `;win=2.40` inside data-URI params OR `#wfrac=0.38` / `#win=2.40` on paths.
    let meta_slice = if let Some(comma) = src.find(',') {
        if src.starts_with("data:") {
            &src[..comma]
        } else {
            src
        }
    } else {
        src
    };
    for tok in meta_slice.split([';', '#', '&']) {
        if let Some(val) = tok.strip_prefix("wfrac=") {
            if let Ok(frac) = val.trim().parse::<f64>() {
                if frac.is_finite() && (0.05..=1.2).contains(&frac) {
                    return Some(((max_w_emu as f64) * frac).round().max(457_200.0) as u64);
                }
            }
        } else if let Some(val) = tok.strip_prefix("win=") {
            if let Ok(inches) = val.trim().parse::<f64>() {
                if inches.is_finite() && (0.3..=11.0).contains(&inches) {
                    let target = (inches * 914_400.0).round() as u64;
                    return Some(target.clamp(457_200, max_w_emu));
                }
            }
        }
    }
    None
}

fn strip_img_path_fragments(src: &str) -> &str {
    if src.starts_with("data:") {
        return src;
    }
    src.split('#').next().unwrap_or(src)
}

fn decode_data_uri_raster(src: &str) -> Option<(&'static str, Vec<u8>)> {
    let trimmed = src.trim();
    if !trimmed.starts_with("data:") {
        return None;
    }
    let (header, b64) = trimmed.split_once(";base64,")?;
    let header_lower = header.to_ascii_lowercase();
    if header_lower.starts_with("data:image/png") {
        let bytes = base64_decode(b64)?;
        if is_png_bytes(&bytes) && bytes.len() <= MAX_RASTER_BYTES {
            return Some(("png", bytes));
        }
    } else if header_lower.starts_with("data:image/jpeg")
        || header_lower.starts_with("data:image/jpg")
    {
        let bytes = base64_decode(b64)?;
        if is_jpeg_bytes(&bytes) && bytes.len() <= MAX_RASTER_BYTES {
            return Some(("jpg", bytes));
        }
    }
    None
}

fn svg_aspect_emu_box(svg_xml: &str) -> (u64, u64) {
    let mut w_opt: Option<f64> = None;
    let mut h_opt: Option<f64> = None;
    if let Some(svg_start) = svg_xml.find("<svg") {
        if let Some(gt) = svg_xml[svg_start..].find('>') {
            let tag = &svg_xml[svg_start..=svg_start + gt];
            if let Some(vb) = extract_attr(tag, "viewBox") {
                let nums: Vec<f64> = vb
                    .split(|c: char| c.is_ascii_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse::<f64>().ok())
                    .collect();
                if nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0 {
                    w_opt = Some(nums[2]);
                    h_opt = Some(nums[3]);
                }
            }
            if w_opt.is_none() {
                let parse_len = |raw: &str| -> Option<f64> {
                    let s = raw.trim();
                    let (num_s, mult) = if let Some(n) = s.strip_suffix("mm") {
                        (n, 3.779_527_559)
                    } else if let Some(n) = s.strip_suffix("in") {
                        (n, 96.0)
                    } else if let Some(n) = s.strip_suffix("pt") {
                        (n, 96.0 / 72.0)
                    } else {
                        (s.trim_end_matches("px"), 1.0)
                    };
                    num_s.trim().parse::<f64>().ok().map(|v| v * mult)
                };
                w_opt = extract_attr(tag, "width").and_then(|s| parse_len(&s));
                h_opt = extract_attr(tag, "height").and_then(|s| parse_len(&s));
            }
        }
    }
    if let (Some(w), Some(h)) = (w_opt, h_opt) {
        if w > 1.0 && h > 1.0 {
            let cx = DEFAULT_IMG_CX_EMU as f64;
            let mut cy = cx * (h / w);
            let mut final_cx = cx;
            if cy > MAX_IMG_CY_EMU as f64 {
                let s = (MAX_IMG_CY_EMU as f64) / cy;
                cy *= s;
                final_cx *= s;
            }
            return (
                final_cx.round().max(457_200.0) as u64,
                cy.round().max(457_200.0) as u64,
            );
        }
    }
    (DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU)
}

/// Resolves an image block strictly within `base_dir` (never escaping `base_dir`, never
/// following symlinks outside `base_dir`, and never reading the filesystem when `base_dir` is `None`).
#[allow(clippy::too_many_arguments)]
fn resolve_media_asset(
    alt: &str,
    src: &str,
    svg_data: Option<&str>,
    base_dir: Option<&Path>,
    idx: usize,
    next_rid: &mut usize,
    max_w_emu: u64,
    max_h_emu: u64,
) -> MediaAsset {
    let explicit_w_emu = parse_img_width_hint(src, max_w_emu);
    let inline_raster = decode_data_uri_raster(src);
    if let Some(raw_svg) = svg_data {
        let valid_svg = sanitize_and_validate_svg(raw_svg).unwrap_or_else(|| placeholder_svg(alt));
        let png_fallback = match inline_raster {
            Some(("png", bytes)) => Some(bytes),
            _ => None,
        };
        let mut asset = make_svg_asset_with_png(idx, next_rid, valid_svg, png_fallback);
        if let MediaPayload::SvgWithPngFallback {
            ref svg_xml,
            ref png_bytes,
        } = asset.payload
        {
            if let Some((w, h)) = png_bytes.as_deref().and_then(png_dimensions) {
                let (cx, cy) = fit_emu_box_in_bounds(w, h, max_w_emu, max_h_emu, explicit_w_emu);
                asset.cx_emu = cx;
                asset.cy_emu = cy;
            } else {
                let (cx, cy) =
                    svg_aspect_emu_box_in_bounds(svg_xml, max_w_emu, max_h_emu, explicit_w_emu);
                asset.cx_emu = cx;
                asset.cy_emu = cy;
            }
        }
        return asset;
    }

    if let Some((kind, bytes)) = inline_raster {
        if kind == "png" {
            let (cx, cy) = png_dimensions(&bytes)
                .map(|(w, h)| fit_emu_box_in_bounds(w, h, max_w_emu, max_h_emu, explicit_w_emu))
                .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
            let r_id = format!("rId{}", *next_rid);
            *next_rid += 1;
            return MediaAsset {
                r_id_primary: r_id,
                r_id_svg: None,
                primary_target: format!("media/image{idx}.png"),
                svg_target: None,
                payload: MediaPayload::Png { bytes },
                cx_emu: cx,
                cy_emu: cy,
            };
        }
        let (cx, cy) = jpeg_dimensions(&bytes)
            .map(|(w, h)| fit_emu_box_in_bounds(w, h, max_w_emu, max_h_emu, explicit_w_emu))
            .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
        let r_id = format!("rId{}", *next_rid);
        *next_rid += 1;
        return MediaAsset {
            r_id_primary: r_id,
            r_id_svg: None,
            primary_target: format!("media/image{idx}.jpg"),
            svg_target: None,
            payload: MediaPayload::Jpeg { bytes },
            cx_emu: cx,
            cy_emu: cy,
        };
    }

    if let Some(root) = base_dir {
        let trimmed = strip_img_path_fragments(src.trim());
        let lower_src = trimmed.to_ascii_lowercase();
        if !trimmed.is_empty()
            && !lower_src.starts_with("http://")
            && !lower_src.starts_with("https://")
            && !lower_src.starts_with("data:")
        {
            if let Some(mut asset) = try_load_jailed_local_asset(root, trimmed, alt, idx, next_rid)
            {
                let dims = match &asset.payload {
                    MediaPayload::Png { bytes } => png_dimensions(bytes),
                    MediaPayload::Jpeg { bytes } => jpeg_dimensions(bytes),
                    MediaPayload::SvgWithPngFallback { png_bytes, .. } => {
                        png_bytes.as_deref().and_then(png_dimensions)
                    }
                };
                if let Some((w, h)) = dims {
                    let (cx, cy) =
                        fit_emu_box_in_bounds(w, h, max_w_emu, max_h_emu, explicit_w_emu);
                    asset.cx_emu = cx;
                    asset.cy_emu = cy;
                }
                return asset;
            }
        }
    }

    make_svg_asset_with_png(idx, next_rid, placeholder_svg(alt), None)
}

fn read_jailed_file_bytes(
    canon_root: &Path,
    cand: &str,
    max_bytes: usize,
) -> Option<(PathBuf, Vec<u8>)> {
    // Jail relative figure lookups strictly inside `canon_root` and block escaping symlinks (anti-LFI).
    let joined = safe_join(canon_root, cand).ok()?;
    let meta = fs::symlink_metadata(&joined).ok()?;
    if meta.file_type().is_symlink() {
        let resolved = fs::canonicalize(&joined).ok()?;
        if !resolved.starts_with(canon_root) {
            return None;
        }
    }
    let file_meta = fs::metadata(&joined).ok()?;
    if !file_meta.is_file() || file_meta.len() as usize > max_bytes {
        return None;
    }
    let bytes = fs::read(&joined).ok()?;
    Some((joined, bytes))
}

fn try_load_jailed_local_asset(
    root: &Path,
    rel_src: &str,
    alt: &str,
    idx: usize,
    next_rid: &mut usize,
) -> Option<MediaAsset> {
    let canon_root = fs::canonicalize(root).ok()?;
    let lower = rel_src.to_ascii_lowercase();
    let stem = if let Some(s) = rel_src
        .strip_suffix(".pdf")
        .or_else(|| rel_src.strip_suffix(".PDF"))
        .or_else(|| rel_src.strip_suffix(".png"))
        .or_else(|| rel_src.strip_suffix(".PNG"))
        .or_else(|| rel_src.strip_suffix(".jpg"))
        .or_else(|| rel_src.strip_suffix(".JPG"))
        .or_else(|| rel_src.strip_suffix(".jpeg"))
        .or_else(|| rel_src.strip_suffix(".JPEG"))
        .or_else(|| rel_src.strip_suffix(".svg"))
        .or_else(|| rel_src.strip_suffix(".SVG"))
    {
        s.to_string()
    } else {
        rel_src.to_string()
    };

    // Build candidate stem roots: exact path first, then `figures/<file_stem>` fallback inside `canon_root`.
    let mut stem_roots = vec![stem.clone()];
    if let Some(base_stem) = Path::new(&stem).file_name().and_then(|n| n.to_str()) {
        let fig_fallback = format!("figures/{base_stem}");
        if fig_fallback != stem {
            stem_roots.push(fig_fallback);
        }
    }

    // If caller explicitly referenced a `.png`/`.jpg`/`.jpeg` file directly, try exact match first
    // unless a sibling `.svg` also exists for `.pdf`/extensionless references.
    if lower.ends_with(".png") {
        if let Some((_, bytes)) = read_jailed_file_bytes(&canon_root, rel_src, MAX_RASTER_BYTES) {
            if is_png_bytes(&bytes) {
                let (cx, cy) = png_dimensions(&bytes)
                    .map(|(w, h)| fit_emu_box(w, h))
                    .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
                let r_id = format!("rId{}", *next_rid);
                *next_rid += 1;
                return Some(MediaAsset {
                    r_id_primary: r_id,
                    r_id_svg: None,
                    primary_target: format!("media/image{idx}.png"),
                    svg_target: None,
                    payload: MediaPayload::Png { bytes },
                    cx_emu: cx,
                    cy_emu: cy,
                });
            }
        }
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        if let Some((_, bytes)) = read_jailed_file_bytes(&canon_root, rel_src, MAX_RASTER_BYTES) {
            if is_jpeg_bytes(&bytes) {
                let (cx, cy) = jpeg_dimensions(&bytes)
                    .map(|(w, h)| fit_emu_box(w, h))
                    .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
                let r_id = format!("rId{}", *next_rid);
                *next_rid += 1;
                return Some(MediaAsset {
                    r_id_primary: r_id,
                    r_id_svg: None,
                    primary_target: format!("media/image{idx}.jpg"),
                    svg_target: None,
                    payload: MediaPayload::Jpeg { bytes },
                    cx_emu: cx,
                    cy_emu: cy,
                });
            }
        }
    }

    // Check each stem root for:
    // 1. Paired SVG + PNG (best OOXML vector + crisp high-DPI raster fallback)
    // 2. Standalone PNG
    // 3. Standalone JPEG
    // 4. Standalone SVG (with aspect-matched EMU box and raster fallback)
    // 5. Standalone PDF (check companion page1 PNG or extract embedded images natively in Rust)
    for sroot in &stem_roots {
        let svg_cand = format!("{sroot}.svg");
        let png_cand = format!("{sroot}.png");
        let jpg_cand = format!("{sroot}.jpg");
        let jpeg_cand = format!("{sroot}.jpeg");
        let pdf_cand = format!("{sroot}.pdf");

        let svg_loaded = read_jailed_file_bytes(&canon_root, &svg_cand, MAX_SVG_BYTES)
            .and_then(|(_, b)| String::from_utf8(b).ok())
            .and_then(|raw| sanitize_and_validate_svg(&raw));
        let png_loaded = read_jailed_file_bytes(&canon_root, &png_cand, MAX_RASTER_BYTES)
            .map(|(_, b)| b)
            .filter(|b| is_png_bytes(b));

        if let Some(valid_svg) = svg_loaded {
            return Some(make_svg_asset_with_png(
                idx, next_rid, valid_svg, png_loaded,
            ));
        }
        if let Some(bytes) = png_loaded {
            let (cx, cy) = png_dimensions(&bytes)
                .map(|(w, h)| fit_emu_box(w, h))
                .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
            let r_id = format!("rId{}", *next_rid);
            *next_rid += 1;
            return Some(MediaAsset {
                r_id_primary: r_id,
                r_id_svg: None,
                primary_target: format!("media/image{idx}.png"),
                svg_target: None,
                payload: MediaPayload::Png { bytes },
                cx_emu: cx,
                cy_emu: cy,
            });
        }
        for jc in [&jpg_cand, &jpeg_cand] {
            if let Some((_, bytes)) = read_jailed_file_bytes(&canon_root, jc, MAX_RASTER_BYTES) {
                if is_jpeg_bytes(&bytes) {
                    let (cx, cy) = jpeg_dimensions(&bytes)
                        .map(|(w, h)| fit_emu_box(w, h))
                        .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
                    let r_id = format!("rId{}", *next_rid);
                    *next_rid += 1;
                    return Some(MediaAsset {
                        r_id_primary: r_id,
                        r_id_svg: None,
                        primary_target: format!("media/image{idx}.jpg"),
                        svg_target: None,
                        payload: MediaPayload::Jpeg { bytes },
                        cx_emu: cx,
                        cy_emu: cy,
                    });
                }
            }
        }
        if let Some((_, bytes)) = read_jailed_file_bytes(&canon_root, &pdf_cand, MAX_RASTER_BYTES) {
            if bytes.starts_with(b"%PDF-") {
                // First check for an accompanying page-1 PNG (e.g. `ethics_approval_page1.png`),
                // then extract embedded raster XObjects natively in pure Rust (0 external binaries!).
                let page1_png = format!("{sroot}_page1.png");
                if let Some((_, p1_bytes)) =
                    read_jailed_file_bytes(&canon_root, &page1_png, MAX_RASTER_BYTES)
                {
                    if is_png_bytes(&p1_bytes) {
                        let (cx, cy) = png_dimensions(&p1_bytes)
                            .map(|(w, h)| fit_emu_box(w, h))
                            .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
                        let r_id = format!("rId{}", *next_rid);
                        *next_rid += 1;
                        return Some(MediaAsset {
                            r_id_primary: r_id,
                            r_id_svg: None,
                            primary_target: format!("media/image{idx}.png"),
                            svg_target: None,
                            payload: MediaPayload::Png { bytes: p1_bytes },
                            cx_emu: cx,
                            cy_emu: cy,
                        });
                    }
                }
                if let Some(png_bytes) =
                    crate::pdf_native::extract_pdf_embedded_images_as_png(&bytes)
                {
                    if is_png_bytes(&png_bytes) {
                        let (cx, cy) = png_dimensions(&png_bytes)
                            .map(|(w, h)| fit_emu_box(w, h))
                            .unwrap_or((DEFAULT_IMG_CX_EMU, DEFAULT_IMG_CY_EMU));
                        let r_id = format!("rId{}", *next_rid);
                        *next_rid += 1;
                        return Some(MediaAsset {
                            r_id_primary: r_id,
                            r_id_svg: None,
                            primary_target: format!("media/image{idx}.png"),
                            svg_target: None,
                            payload: MediaPayload::Png { bytes: png_bytes },
                            cx_emu: cx,
                            cy_emu: cy,
                        });
                    }
                }
            }
        }
    }
    let _ = alt;
    None
}

fn make_svg_asset_with_png(
    idx: usize,
    next_rid: &mut usize,
    svg_xml: String,
    png_bytes: Option<Vec<u8>>,
) -> MediaAsset {
    // OOXML SVG embedding pairs a primary raster fallback (`rId_png`, preferring a real PNG sibling
    // or rendered fallback over the 1x1 stub) with `<asvg:svgBlip>` (`rId_svg`) for crisp vector scaling.
    let (cx_emu, cy_emu) = png_bytes
        .as_deref()
        .and_then(png_dimensions)
        .map(|(w, h)| fit_emu_box(w, h))
        .unwrap_or_else(|| svg_aspect_emu_box(&svg_xml));
    let r_id_png = format!("rId{}", *next_rid);
    *next_rid += 1;
    let r_id_svg = format!("rId{}", *next_rid);
    *next_rid += 1;
    MediaAsset {
        r_id_primary: r_id_png,
        r_id_svg: Some(r_id_svg),
        primary_target: format!("media/image{idx}.png"),
        svg_target: Some(format!("media/image{idx}.svg")),
        payload: MediaPayload::SvgWithPngFallback { svg_xml, png_bytes },
        cx_emu,
        cy_emu,
    }
}

fn is_png_bytes(b: &[u8]) -> bool {
    b.len() >= 24 && b.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
}

fn png_dimensions(b: &[u8]) -> Option<(u32, u32)> {
    if !is_png_bytes(b) || &b[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
    let h = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
    if w > 0 && h > 0 {
        Some((w, h))
    } else {
        None
    }
}

fn is_jpeg_bytes(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF
}

fn jpeg_dimensions(b: &[u8]) -> Option<(u32, u32)> {
    if !is_jpeg_bytes(b) {
        return None;
    }
    let mut i = 2usize;
    while i + 4 < b.len() {
        if b[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < b.len() && b[i] == 0xFF {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let marker = b[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA || i + 2 > b.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([b[i], b[i + 1]]));
        if seg_len < 2 || i + seg_len > b.len() {
            break;
        }
        if matches!(marker, 0xC0..=0xC2) && seg_len >= 7 {
            let h = u32::from(u16::from_be_bytes([b[i + 3], b[i + 4]]));
            let w = u32::from(u16::from_be_bytes([b[i + 5], b[i + 6]]));
            if w > 0 && h > 0 {
                return Some((w, h));
            }
        }
        i += seg_len;
    }
    None
}

fn fit_emu_box(px_w: u32, px_h: u32) -> (u64, u64) {
    fit_emu_box_in_bounds(px_w, px_h, DEFAULT_IMG_CX_EMU, MAX_IMG_CY_EMU, None)
}

fn fit_emu_box_in_bounds(
    px_w: u32,
    px_h: u32,
    max_w_emu: u64,
    max_h_emu: u64,
    explicit_w_emu: Option<u64>,
) -> (u64, u64) {
    let w = f64::from(px_w.max(1));
    let h = f64::from(px_h.max(1));
    let target_w = explicit_w_emu.unwrap_or(max_w_emu).min(max_w_emu) as f64;
    let raw_w = w * 9525.0;
    let scale_w = if explicit_w_emu.is_some() {
        target_w / raw_w
    } else {
        (target_w / raw_w).min(1.0)
    };
    let mut final_w = raw_w * scale_w;
    let mut final_h = (h * 9525.0) * scale_w;
    if final_h > max_h_emu as f64 {
        let s = (max_h_emu as f64) / final_h;
        final_w *= s;
        final_h *= s;
    }
    (
        final_w.round().max(457_200.0) as u64,
        final_h.round().max(457_200.0) as u64,
    )
}

fn svg_aspect_emu_box_in_bounds(
    svg_xml: &str,
    max_w_emu: u64,
    max_h_emu: u64,
    explicit_w_emu: Option<u64>,
) -> (u64, u64) {
    let (base_cx, base_cy) = svg_aspect_emu_box(svg_xml);
    let target_w = explicit_w_emu.unwrap_or(max_w_emu).min(max_w_emu) as f64;
    let ar = (base_cy as f64) / (base_cx.max(1) as f64);
    let mut final_w = target_w;
    let mut final_h = final_w * ar;
    if final_h > max_h_emu as f64 {
        let s = (max_h_emu as f64) / final_h;
        final_w *= s;
        final_h *= s;
    }
    (
        final_w.round().max(457_200.0) as u64,
        final_h.round().max(457_200.0) as u64,
    )
}

/// Exports Markdown directly to `.docx` bytes.
pub fn markdown_to_docx_bytes(md: &str, opts: &DocxOptions) -> Result<Vec<u8>> {
    let doc = parse_markdown(md);
    export_docx_bytes(&doc, opts)
}

fn split_doc_sections<'a>(doc: &'a Document) -> Vec<(SectionState, Vec<&'a Block>)> {
    let mut sections: Vec<(SectionState, Vec<&'a Block>)> = Vec::new();
    let mut cur_state = SectionState::default();
    let mut cur_blocks: Vec<&'a Block> = Vec::new();
    let mut has_started_content = false;

    for block in &doc.blocks {
        if let Block::SectionBreak(dir) = block {
            if has_started_content || !cur_blocks.is_empty() {
                sections.push((cur_state.clone(), std::mem::take(&mut cur_blocks)));
                cur_state.page_start = None;
                cur_state.different_first_page = false;
            }
            if let Some(o) = dir.orientation {
                cur_state.orientation = o;
            }
            if let Some(p) = dir.page_number {
                cur_state.page_number = Some(p);
            }
            if let Some(s) = dir.page_start {
                cur_state.page_start = Some(s);
            }
            if dir.different_first_page || dir.page_number == Some(PageNumberFormat::None) {
                cur_state.different_first_page = true;
            }
        } else {
            has_started_content = true;
            cur_blocks.push(block);
        }
    }
    sections.push((cur_state, cur_blocks));
    sections
}

/// Computes full-document TOC, LOF, and LOT overrides (`hh_toc_override`, `hh_lof_override`,
/// `hh_lot_override`) so split front-matter `.docx` files display the complete thesis indices
/// without broken cross-file `PAGEREF` bookmarks or Microsoft Word auto-reset fields.
pub(crate) fn serialize_doc_index_overrides(doc: &Document) -> BTreeMap<String, String> {
    let sections = split_doc_sections(doc);
    let idx = collect_doc_index(&sections);
    let sanitize = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    let mut meta = BTreeMap::new();
    if !idx.headings.is_empty() {
        let lines: Vec<String> = idx
            .headings
            .iter()
            .map(|h| {
                format!(
                    "{}\t{}\t{}",
                    h.level,
                    sanitize(&h.title),
                    sanitize(&h.page_label)
                )
            })
            .collect();
        meta.insert("hh_toc_override".to_string(), lines.join("\n"));
    }
    if !idx.figures.is_empty() {
        let lines: Vec<String> = idx
            .figures
            .iter()
            .map(|f| format!("0\t{}\t{}", sanitize(&f.label), sanitize(&f.page_label)))
            .collect();
        meta.insert("hh_lof_override".to_string(), lines.join("\n"));
    }
    if !idx.tables.is_empty() {
        let lines: Vec<String> = idx
            .tables
            .iter()
            .map(|t| format!("0\t{}\t{}", sanitize(&t.label), sanitize(&t.page_label)))
            .collect();
        meta.insert("hh_lot_override".to_string(), lines.join("\n"));
    }
    meta
}

/// Exports a [`Document`] to valid native OOXML `.docx` bytes.
pub fn export_docx_bytes(doc: &Document, opts: &DocxOptions) -> Result<Vec<u8>> {
    let sections = split_doc_sections(doc);
    let doc_index = collect_doc_index(&sections);

    let mut body_xml = String::new();
    let mut comments: Vec<CommentRecord> = Vec::new();
    let mut media: Vec<MediaAsset> = Vec::new();
    let mut ext_links: Vec<(String, String)> = Vec::new();
    let mut seen_bookmarks: HashSet<String> = HashSet::new();
    let mut bookmark_id = 1usize;
    let mut fig_caption_counter = 0usize;
    let mut tbl_caption_counter = 0usize;
    let mut eq_counter = 1usize;
    let mut rev_id = 1usize;
    let mut next_rid = 10usize;
    let author = if !doc.author.is_empty() {
        doc.author.as_str()
    } else {
        opts.author.as_str()
    };

    let explicit_margins = doc.metadata.get("overleaf.margins_dxa").and_then(|s| {
        let parts: Vec<u32> = s
            .split(',')
            .filter_map(|p| p.trim().parse::<u32>().ok())
            .collect();
        if parts.len() == 4 {
            Some((parts[0], parts[1], parts[2], parts[3]))
        } else {
            None
        }
    });
    let margins_dxa: (u32, u32, u32, u32) = explicit_margins.unwrap_or((1440, 1273, 1440, 1273));
    let line_spacing_twips: Option<u32> = doc
        .metadata
        .get("overleaf.line_spacing_twips")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| (200..=720).contains(&v));

    let section_count = sections.len();
    for (sec_idx, (sec_state, blocks)) in sections.iter().enumerate() {
        let tbl_width_dxa: u32 = match (sec_state.orientation, explicit_margins) {
            (SectionOrientation::Portrait, Some((_, r, _, l))) => 11_906u32
                .saturating_sub(r)
                .saturating_sub(l)
                .clamp(6_000, 10_800),
            (SectionOrientation::Landscape, Some((t, _, b, _))) => 16_838u32
                .saturating_sub(t)
                .saturating_sub(b)
                .clamp(9_000, 15_200),
            (SectionOrientation::Portrait, None) => 9_360,
            (SectionOrientation::Landscape, None) => 12_960,
        };

        for block in blocks {
            match block {
                Block::Heading { level, inlines } => {
                    let style = format!("Heading{}", (*level).clamp(1, 6));
                    let (clean_inlines, raw_bm) = extract_heading_bookmark(inlines);
                    let bm_name = deduplicate_bookmark(&raw_bm, &mut seen_bookmarks);
                    let cur_bm = bookmark_id;
                    bookmark_id += 1;
                    body_xml.push_str("<w:p><w:pPr>");
                    body_xml.push_str(&format!(r#"<w:pStyle w:val="{style}"/>"#));
                    body_xml.push_str("<w:keepNext/>");
                    body_xml.push_str("</w:pPr>");
                    if !bm_name.is_empty() {
                        body_xml.push_str(&format!(
                            r#"<w:bookmarkStart w:id="{cur_bm}" w:name="{}"/>"#,
                            xml_escape(&bm_name)
                        ));
                    }
                    write_inlines_ooxml(
                        &clean_inlines,
                        &mut body_xml,
                        &mut comments,
                        &mut ext_links,
                        &mut next_rid,
                        &mut rev_id,
                        author,
                        &opts.date_iso,
                    );
                    if !bm_name.is_empty() {
                        body_xml.push_str(&format!(r#"<w:bookmarkEnd w:id="{cur_bm}"/>"#));
                    }
                    body_xml.push_str("</w:p>\n");
                }
                Block::Paragraph(inlines) => {
                    body_xml.push_str("<w:p><w:pPr><w:widowControl/></w:pPr>");
                    write_inlines_ooxml(
                        inlines,
                        &mut body_xml,
                        &mut comments,
                        &mut ext_links,
                        &mut next_rid,
                        &mut rev_id,
                        author,
                        &opts.date_iso,
                    );
                    body_xml.push_str("</w:p>\n");
                }
                Block::BlockQuote(inlines) => {
                    body_xml.push_str(
                        r#"<w:p><w:pPr><w:pStyle w:val="Quote"/><w:ind w:left="720"/></w:pPr>"#,
                    );
                    write_inlines_ooxml(
                        inlines,
                        &mut body_xml,
                        &mut comments,
                        &mut ext_links,
                        &mut next_rid,
                        &mut rev_id,
                        author,
                        &opts.date_iso,
                    );
                    body_xml.push_str("</w:p>\n");
                }
                Block::CodeBlock { code, .. } => {
                    let mut emitted = false;
                    for line in code.lines() {
                        emitted = true;
                        body_xml.push_str(
                            r#"<w:p><w:pPr><w:pStyle w:val="Code"/><w:spacing w:line="276" w:lineRule="auto"/><w:shd w:val="clear" w:fill="F1F5F9"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t xml:space="preserve">"#,
                        );
                        body_xml.push_str(&xml_escape(line));
                        body_xml.push_str("</w:t></w:r></w:p>\n");
                    }
                    if !emitted {
                        body_xml.push_str(
                            r#"<w:p><w:pPr><w:pStyle w:val="Code"/><w:shd w:val="clear" w:fill="F1F5F9"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t xml:space="preserve"> </w:t></w:r></w:p>"#,
                        );
                        body_xml.push('\n');
                    }
                }
                Block::MathBlock(code) => {
                    let eq_lines = crate::omml::latex_display_to_omml_lines(code, Some(eq_counter));
                    let total_eq_lines = eq_lines.len();
                    for (eq_idx, eq) in eq_lines.iter().enumerate() {
                        eq_counter += eq.auto_numbered_count;
                        let has_number =
                            eq.eq_number.is_some() || eq.row_numbers.iter().any(Option::is_some);
                        let keep_next = eq_idx + 1 < total_eq_lines;
                        if has_number {
                            write_numbered_equation_table(
                                eq,
                                tbl_width_dxa,
                                keep_next,
                                &mut body_xml,
                            );
                        } else {
                            let kn_xml = if keep_next { "<w:keepNext/>" } else { "" };
                            body_xml.push_str(&format!(
                                r#"<w:p><w:pPr><w:widowControl/>{kn_xml}<w:keepLines/><w:jc w:val="center"/><w:spacing w:before="100" w:after="100"/></w:pPr>"#
                            ));
                            body_xml.push_str(&eq.omml_xml);
                            body_xml.push_str("</w:p>\n");
                        }
                    }
                }
                Block::List { ordered, items } => {
                    let num_id = if *ordered { 2 } else { 1 };
                    for item in items {
                        body_xml.push_str(&format!(
                            r#"<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="{num_id}"/></w:numPr></w:pPr>"#
                        ));
                        write_inlines_ooxml(
                            item,
                            &mut body_xml,
                            &mut comments,
                            &mut ext_links,
                            &mut next_rid,
                            &mut rev_id,
                            author,
                            &opts.date_iso,
                        );
                        body_xml.push_str("</w:p>\n");
                    }
                }
                Block::Table(table) => {
                    let has_caption = table.short_caption.is_some() || table.caption.is_some();
                    let tbl_bm = if has_caption {
                        tbl_caption_counter += 1;
                        Some((tbl_caption_counter, format!("_Tbl_{tbl_caption_counter}")))
                    } else {
                        None
                    };
                    write_booktabs_table(
                        table,
                        tbl_width_dxa,
                        tbl_bm.as_ref().map(|(n, b)| (*n, b.as_str())),
                        &mut bookmark_id,
                        &mut body_xml,
                    );
                }
                Block::HorizontalRule => {
                    body_xml.push_str(
                        r#"<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="6" w:space="1" w:color="CCCCCC"/></w:pBdr></w:pPr></w:p>"#,
                    );
                    body_xml.push('\n');
                }
                Block::Image {
                    alt,
                    src,
                    svg_data,
                    short_caption,
                } => {
                    let idx = media.len() + 1;
                    let is_land = sec_state.orientation == SectionOrientation::Landscape;
                    let sec_w_emu = u64::from(tbl_width_dxa).saturating_mul(635);
                    let max_w_emu = if is_land {
                        sec_w_emu.min(8_595_360) // up to 9.40 in landscape
                    } else {
                        sec_w_emu.min(5_669_280) // up to 6.20 in portrait (Gold DOCX parity)
                    };
                    let max_h_emu = if is_land {
                        5_120_640 // 5.60 in landscape (Gold DOCX parity)
                    } else {
                        7_132_320 // 7.80 in portrait (Gold DOCX parity)
                    };
                    let asset = resolve_media_asset(
                        alt,
                        src,
                        svg_data.as_deref(),
                        opts.base_dir.as_deref(),
                        idx,
                        &mut next_rid,
                        max_w_emu,
                        max_h_emu,
                    );
                    write_image_paragraph(idx, alt, &asset, &mut body_xml);
                    if let Some(short) = short_caption {
                        fig_caption_counter += 1;
                        let concise = derive_short_caption(
                            Some(short.as_str()),
                            if alt.is_empty() {
                                None
                            } else {
                                Some(alt.as_str())
                            },
                            &format!("Figure {fig_caption_counter}"),
                        );
                        let tc_label =
                            format_prefixed_caption("Figure", fig_caption_counter, &concise);
                        let visible = if alt.is_empty() {
                            concise.as_str()
                        } else {
                            alt.as_str()
                        };
                        let fig_bm = format!("_Fig_{fig_caption_counter}");
                        write_tc_caption_paragraph(
                            'F',
                            &tc_label,
                            visible,
                            false,
                            Some((&fig_bm, &mut bookmark_id)),
                            &mut body_xml,
                        );
                    }
                    media.push(asset);
                }
                Block::TocField(kind) => {
                    write_toc_field(
                        *kind,
                        &doc_index,
                        tbl_width_dxa,
                        &doc.metadata,
                        &mut body_xml,
                    );
                }
                Block::SectionBreak(_) => {}
            }
        }

        let sect_xml = build_sect_pr(sec_state, margins_dxa);
        if sec_idx + 1 < section_count {
            body_xml.push_str("<w:p><w:pPr>");
            body_xml.push_str(&sect_xml);
            body_xml.push_str("</w:pPr></w:p>\n");
        } else {
            body_xml.push_str(&sect_xml);
            body_xml.push('\n');
        }
    }

    let document_xml = format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            "\n",
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" "#,
            r#"xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math" "#,
            r#"xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" "#,
            r#"xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" "#,
            r#"xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" "#,
            r#"xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">"#,
            "\n<w:body>\n{body}</w:body>\n</w:document>\n"
        ),
        body = body_xml
    );

    let has_png = media.iter().any(|m| {
        matches!(
            m.payload,
            MediaPayload::Png { .. } | MediaPayload::SvgWithPngFallback { .. }
        )
    });
    let has_jpg = media
        .iter()
        .any(|m| matches!(m.payload, MediaPayload::Jpeg { .. }));
    let has_svg = media
        .iter()
        .any(|m| matches!(m.payload, MediaPayload::SvgWithPngFallback { .. }));

    let mut zip = ZipWriter::new();
    zip.add_deflated(
        "[Content_Types].xml",
        build_content_types(!comments.is_empty(), has_png, has_jpg, has_svg).as_bytes(),
    )?;
    zip.add_deflated("_rels/.rels", ROOT_RELS.as_bytes())?;
    zip.add_deflated("word/document.xml", document_xml.as_bytes())?;
    zip.add_deflated(
        "word/_rels/document.xml.rels",
        build_document_rels(!comments.is_empty(), &media, &ext_links).as_bytes(),
    )?;
    let styles_xml = build_styles_xml(line_spacing_twips);
    zip.add_deflated("word/styles.xml", styles_xml.as_bytes())?;
    zip.add_deflated("word/numbering.xml", NUMBERING_XML.as_bytes())?;
    zip.add_deflated("word/settings.xml", SETTINGS_XML.as_bytes())?;
    zip.add_deflated("word/footer1.xml", FOOTER_PAGE_XML.as_bytes())?;
    zip.add_deflated("word/footer_empty.xml", FOOTER_EMPTY_XML.as_bytes())?;
    zip.add_deflated(
        "docProps/core.xml",
        build_core_props(&doc.title, author, &opts.date_iso).as_bytes(),
    )?;
    zip.add_deflated("docProps/app.xml", APP_PROPS_XML.as_bytes())?;

    if !comments.is_empty() {
        zip.add_deflated(
            "word/comments.xml",
            build_comments_xml(&comments, author, &opts.date_iso).as_bytes(),
        )?;
    }
    for asset in &media {
        match &asset.payload {
            MediaPayload::SvgWithPngFallback { svg_xml, png_bytes } => {
                let png_slice = png_bytes.as_deref().unwrap_or(FALLBACK_PNG_1X1);
                zip.add_stored(&format!("word/{}", asset.primary_target), png_slice)?;
                if let Some(svg_t) = &asset.svg_target {
                    zip.add_deflated(&format!("word/{svg_t}"), svg_xml.as_bytes())?;
                }
            }
            MediaPayload::Png { bytes } | MediaPayload::Jpeg { bytes } => {
                zip.add_stored(&format!("word/{}", asset.primary_target), bytes)?;
            }
        }
    }

    zip.finish()
}

/// Atomically writes a verified `.docx` file to `out_path` (verify-before-overwrite).
pub fn write_docx_file(doc: &Document, out_path: &Path, opts: &DocxOptions) -> Result<()> {
    let bytes = export_docx_bytes(doc, opts)?;
    crate::write_verified_archive_file(out_path, &bytes)?;
    Ok(())
}

/// Fail-closed XXE/DTD gate for `.docx` archives: rejects `<!DOCTYPE` and `<!ENTITY`
/// (case-insensitive, across UTF-8, NUL-stripped, UTF-16LE/BE, and UTF-32LE/BE) across ALL
/// XML-family archive members BEFORE any XML parsing occurs.
fn reject_docx_dtd_and_entities(reader: &ZipReader) -> Result<()> {
    for entry in reader.entries() {
        let lower_name = entry.name.to_ascii_lowercase();
        if lower_name.ends_with(".xml")
            || lower_name.ends_with(".rels")
            || lower_name.ends_with(".xhtml")
            || lower_name.ends_with(".opf")
            || lower_name.ends_with(".ncx")
            || lower_name.ends_with(".scrivx")
        {
            reject_xml_dtd_and_entities(&entry.data, &entry.name)?;
        }
    }
    Ok(())
}

/// Imports a `.docx` archive back into a [`Document`], recovering headings, paragraphs
/// (including paragraphs that carry an inline `<w:sectPr>`), nested tables, inline formatting,
/// Track Changes, comments, landscape sections, and `<w:pgNumType>`/`<w:titlePg/>`!
pub fn import_docx_bytes(bytes: &[u8]) -> Result<Document> {
    let reader = ZipReader::from_bytes(bytes)?;
    reject_docx_dtd_and_entities(&reader)?;
    let doc_xml = reader.read_text("word/document.xml")?;
    // Enforce well-formed XML & bounded nesting depth BEFORE scanning paragraphs/tables so
    // malformed or unclosed-tag hostile `.docx` files fail closed in O(N) instead of O(N^2).
    validate_well_formed_xml(&doc_xml)?;

    let mut comment_map: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(comments_xml) = reader.read_text("word/comments.xml") {
        validate_well_formed_xml(&comments_xml)?;
        parse_comments_xml(&comments_xml, &mut comment_map);
    }

    let mut link_rels: BTreeMap<String, String> = BTreeMap::new();
    let mut image_rels: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(rels_xml) = reader.read_text("word/_rels/document.xml.rels") {
        validate_well_formed_xml(&rels_xml)?;
        parse_hyperlink_rels(&rels_xml, &mut link_rels);
        parse_image_rels(&rels_xml, &mut image_rels);
    }

    let mut doc = Document::default();
    if let Ok(core_xml) = reader.read_text("docProps/core.xml") {
        validate_well_formed_xml(&core_xml)?;
        if let Some(title) = extract_tag_text(&core_xml, "dc:title") {
            doc.title = title;
        }
        if let Some(creator) = extract_tag_text(&core_xml, "dc:creator") {
            doc.author = creator;
        }
    }

    let body_content = extract_inner(&doc_xml, "<w:body>", "</w:body>").unwrap_or(&doc_xml);
    let mut pos = 0usize;
    let mut section_blocks: Vec<Block> = Vec::new();
    let mut cur_orientation = SectionOrientation::Portrait;

    let emit_section_if_needed =
        |sect_xml: &str,
         cur_orientation: &mut SectionOrientation,
         doc_blocks: &mut Vec<Block>,
         section_blocks: &mut Vec<Block>| {
            if let Some(dir) = parse_sect_pr(sect_xml) {
                let target_ori = dir.orientation.unwrap_or(SectionOrientation::Portrait);
                let ori_changed = target_ori != *cur_orientation;
                let has_other = dir.page_number.is_some()
                    || dir.page_start.is_some()
                    || dir.different_first_page;
                if ori_changed || has_other {
                    doc_blocks.push(Block::SectionBreak(dir));
                    *cur_orientation = target_ori;
                }
            }
            doc_blocks.append(section_blocks);
        };

    while pos < body_content.len() {
        let rest = &body_content[pos..];
        let next_p = rest.find("<w:p");
        let next_tbl = rest.find("<w:tbl");
        let next_sect = rest.find("<w:sectPr");

        let min_pos = [next_p, next_tbl, next_sect].into_iter().flatten().min();
        let Some(rel) = min_pos else {
            break;
        };
        let abs = pos + rel;

        if Some(rel) == next_tbl && is_element_start(&body_content[abs..], "<w:tbl") {
            if let Some(gt_rel) = body_content[abs..].find('>') {
                let open_end = abs + gt_rel + 1;
                if let Some((_, full_end)) =
                    find_matching_xml_close(body_content, "w:tbl", open_end)
                {
                    let tbl_xml = &body_content[abs..full_end];
                    if let Some(eq_block) = parse_ooxml_equation_table(tbl_xml) {
                        section_blocks.push(eq_block);
                    } else if let Some(table) = parse_ooxml_table(tbl_xml) {
                        section_blocks.push(Block::Table(table));
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_p && is_element_start(&body_content[abs..], "<w:p") {
            if let Some(gt_rel) = body_content[abs..].find('>') {
                let open_end = abs + gt_rel + 1;
                if body_content.as_bytes().get(open_end.saturating_sub(2)) == Some(&b'/') {
                    pos = open_end;
                    continue;
                }
                if let Some((_, full_end)) = find_matching_xml_close(body_content, "w:p", open_end)
                {
                    let p_xml = &body_content[abs..full_end];
                    // Always parse paragraph body runs BEFORE applying any inline `<w:sectPr>`
                    // so paragraphs carrying section breaks NEVER lose their text!
                    section_blocks.extend(parse_ooxml_paragraph_blocks(
                        p_xml,
                        &comment_map,
                        &link_rels,
                        &image_rels,
                        &reader,
                    ));
                    if let Some(sect_xml) = extract_element(p_xml, "<w:sectPr", "</w:sectPr>") {
                        emit_section_if_needed(
                            sect_xml,
                            &mut cur_orientation,
                            &mut doc.blocks,
                            &mut section_blocks,
                        );
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_sect && is_element_start(&body_content[abs..], "<w:sectPr") {
            if let Some(end_rel) = body_content[abs..].find("</w:sectPr>") {
                let sect_xml = &body_content[abs..abs + end_rel + "</w:sectPr>".len()];
                emit_section_if_needed(
                    sect_xml,
                    &mut cur_orientation,
                    &mut doc.blocks,
                    &mut section_blocks,
                );
                pos = abs + end_rel + "</w:sectPr>".len();
                continue;
            }
        }

        pos = abs + 1;
    }

    doc.blocks.append(&mut section_blocks);
    if doc.title.is_empty() {
        doc.title = "Imported Document".to_string();
    }
    Ok(doc)
}

/// Imports `.docx` bytes directly to Markdown.
pub fn import_docx_to_markdown(bytes: &[u8]) -> Result<String> {
    let doc = import_docx_bytes(bytes)?;
    Ok(render_markdown(&doc))
}

fn build_sect_pr(sec: &SectionState, margins_dxa: (u32, u32, u32, u32)) -> String {
    // Emit ISO A4 section orientation (`<w:pgSz>` portrait 11906x16838 DXA vs landscape 16838x11906 DXA)
    // honoring parsed Overleaf `\usepackage[...]{geometry}` margins (or balanced A4 defaults),
    // plus Roman/Arabic `<w:pgNumType>` and `<w:titlePg/>`.
    let (m_top, m_right, m_bottom, m_left) = margins_dxa;
    let mut xml = String::from("<w:sectPr>");
    if sec.page_number == Some(PageNumberFormat::None) {
        xml.push_str(r#"<w:footerReference w:type="default" r:id="rIdFooterEmpty"/>"#);
    } else {
        xml.push_str(r#"<w:footerReference w:type="default" r:id="rIdFooter"/>"#);
    }
    if sec.different_first_page || sec.page_number == Some(PageNumberFormat::None) {
        xml.push_str(r#"<w:footerReference w:type="first" r:id="rIdFooterEmpty"/>"#);
    }
    match sec.orientation {
        SectionOrientation::Portrait => {
            xml.push_str(r#"<w:pgSz w:w="11906" w:h="16838"/>"#);
            xml.push_str(&format!(
                r#"<w:pgMar w:top="{m_top}" w:right="{m_right}" w:bottom="{m_bottom}" w:left="{m_left}" w:header="720" w:footer="720" w:gutter="0"/>"#
            ));
        }
        SectionOrientation::Landscape => {
            xml.push_str(r#"<w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>"#);
            xml.push_str(&format!(
                r#"<w:pgMar w:top="{m_left}" w:right="{m_top}" w:bottom="{m_right}" w:left="{m_bottom}" w:header="720" w:footer="720" w:gutter="0"/>"#
            ));
        }
    }
    if let Some(fmt) = sec.page_number {
        if let Some(ooxml_fmt) = fmt.to_ooxml_fmt() {
            if let Some(start) = sec.page_start {
                xml.push_str(&format!(
                    r#"<w:pgNumType w:fmt="{ooxml_fmt}" w:start="{start}"/>"#
                ));
            } else {
                xml.push_str(&format!(r#"<w:pgNumType w:fmt="{ooxml_fmt}"/>"#));
            }
        }
    } else if let Some(start) = sec.page_start {
        xml.push_str(&format!(
            r#"<w:pgNumType w:fmt="decimal" w:start="{start}"/>"#
        ));
    }
    if sec.different_first_page || sec.page_number == Some(PageNumberFormat::None) {
        xml.push_str("<w:titlePg/>");
    }
    xml.push_str("</w:sectPr>");
    xml
}

#[allow(clippy::too_many_arguments)]
fn write_inlines_ooxml(
    inlines: &[Inline],
    out: &mut String,
    comments: &mut Vec<CommentRecord>,
    ext_links: &mut Vec<(String, String)>,
    next_rid: &mut usize,
    rev_id: &mut usize,
    author: &str,
    date_iso: &str,
) {
    let esc_author = xml_escape(author);
    let esc_date = xml_escape(date_iso);
    for inl in inlines {
        match inl {
            Inline::Text(s) => {
                out.push_str(r#"<w:r><w:t xml:space="preserve">"#);
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Bold(s) => {
                out.push_str(r#"<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">"#);
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Italic(s) => {
                out.push_str(r#"<w:r><w:rPr><w:i/></w:rPr><w:t xml:space="preserve">"#);
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Code(s) => {
                out.push_str(
                    r#"<w:r><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/></w:rPr><w:t xml:space="preserve">"#,
                );
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Strike(s) => {
                out.push_str(r#"<w:r><w:rPr><w:strike/></w:rPr><w:t xml:space="preserve">"#);
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Subscript(s) => {
                out.push_str(
                    r#"<w:r><w:rPr><w:vertAlign w:val="subscript"/></w:rPr><w:t xml:space="preserve">"#,
                );
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Superscript(s) => {
                out.push_str(
                    r#"<w:r><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:t xml:space="preserve">"#,
                );
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
            Inline::Link { text, url } => {
                let trimmed = url.trim();
                let lower = trimmed.to_ascii_lowercase();
                if let Some(anchor) = trimmed.strip_prefix('#') {
                    let clean_anc = sanitize_bookmark_name(anchor);
                    out.push_str(&format!(
                        r#"<w:hyperlink w:anchor="{}" w:history="1"><w:r><w:rPr><w:color w:val="1E3A8A"/><w:u w:val="single"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r></w:hyperlink>"#,
                        xml_escape(&clean_anc),
                        xml_escape(text)
                    ));
                } else if lower.starts_with("https://")
                    || lower.starts_with("http://")
                    || lower.starts_with("mailto:")
                    || lower.starts_with("ftp://")
                {
                    let rid = format!("rId{}", *next_rid);
                    *next_rid += 1;
                    ext_links.push((rid.clone(), trimmed.to_string()));
                    out.push_str(&format!(
                        r#"<w:hyperlink r:id="{rid}" w:history="1"><w:r><w:rPr><w:color w:val="1D4ED8"/><w:u w:val="single"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r></w:hyperlink>"#,
                        xml_escape(text)
                    ));
                } else {
                    out.push_str(r#"<w:r><w:t xml:space="preserve">"#);
                    out.push_str(&xml_escape(text));
                    out.push_str("</w:t></w:r>");
                }
            }
            Inline::Citation(keys) => {
                out.push_str(r#"<w:r><w:t xml:space="preserve">"#);
                out.push_str(&xml_escape(&format!("[{}]", keys.join("; "))));
                out.push_str("</w:t></w:r>");
            }
            Inline::Math(m) => {
                out.push_str(&crate::omml::latex_to_omml(m, false));
            }
            Inline::CriticInsert(s) => {
                let id = *rev_id;
                *rev_id += 1;
                out.push_str(&format!(
                    r#"<w:ins w:id="{id}" w:author="{esc_author}" w:date="{esc_date}"><w:r><w:t xml:space="preserve">{}</w:t></w:r></w:ins>"#,
                    xml_escape(s)
                ));
            }
            Inline::CriticDelete(s) => {
                let id = *rev_id;
                *rev_id += 1;
                out.push_str(&format!(
                    r#"<w:del w:id="{id}" w:author="{esc_author}" w:date="{esc_date}"><w:r><w:delText xml:space="preserve">{}</w:delText></w:r></w:del>"#,
                    xml_escape(s)
                ));
            }
            Inline::CriticSub { old, new } => {
                let id1 = *rev_id;
                let id2 = *rev_id + 1;
                *rev_id += 2;
                out.push_str(&format!(
                    r#"<w:del w:id="{id1}" w:author="{esc_author}" w:date="{esc_date}"><w:r><w:delText xml:space="preserve">{}</w:delText></w:r></w:del>"#,
                    xml_escape(old)
                ));
                out.push_str(&format!(
                    r#"<w:ins w:id="{id2}" w:author="{esc_author}" w:date="{esc_date}"><w:r><w:t xml:space="preserve">{}</w:t></w:r></w:ins>"#,
                    xml_escape(new)
                ));
            }
            Inline::CriticComment(note) => {
                let cid = comments.len() + 1;
                comments.push(CommentRecord {
                    id: cid,
                    text: note.clone(),
                });
                out.push_str(&format!(
                    r#"<w:commentRangeStart w:id="{cid}"/><w:commentRangeEnd w:id="{cid}"/><w:r><w:commentReference w:id="{cid}"/></w:r>"#
                ));
            }
            Inline::CriticHighlight(s) => {
                out.push_str(
                    r#"<w:r><w:rPr><w:highlight w:val="yellow"/></w:rPr><w:t xml:space="preserve">"#,
                );
                out.push_str(&xml_escape(s));
                out.push_str("</w:t></w:r>");
            }
        }
    }
}

/// Derives a concise single-heading short caption for List of Figures (`LOF`) and List of
/// Tables (`LOT`), guaranteeing multi-sentence descriptive captions are never emitted in LOF/LOT.
#[must_use]
pub fn derive_short_caption(
    short_caption: Option<&str>,
    full_caption: Option<&str>,
    fallback: &str,
) -> String {
    let normalize = |raw: &str| -> String { raw.split_whitespace().collect::<Vec<_>>().join(" ") };
    if let Some(s) = short_caption {
        let clean = normalize(s);
        if !clean.is_empty() {
            return trim_to_concise_heading(&clean, 140);
        }
    }
    if let Some(f) = full_caption {
        let clean = normalize(f);
        if !clean.is_empty() {
            return trim_to_concise_heading(&clean, 140);
        }
    }
    normalize(fallback)
}

fn trim_to_concise_heading(text: &str, max_chars: usize) -> String {
    // Extract first sentence (avoiding common abbreviations and decimals)
    let bytes = text.as_bytes();
    let mut sentence_end: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if ch == '.' || ch == '?' || ch == '!' {
            let next_pos = idx + ch.len_utf8();
            let followed_by_space = bytes.get(next_pos).is_some_and(|b| b.is_ascii_whitespace());
            if !followed_by_space {
                continue;
            }
            let prefix = &text[..=idx];
            let lower = prefix.to_ascii_lowercase();
            let is_abbrev = lower.ends_with("et al.")
                || lower.ends_with("fig.")
                || lower.ends_with("figs.")
                || lower.ends_with("tab.")
                || lower.ends_with("e.g.")
                || lower.ends_with("i.e.")
                || lower.ends_with("vs.")
                || lower.ends_with("no.")
                || lower.ends_with("dr.")
                || lower.ends_with("prof.")
                || lower.ends_with("mr.")
                || lower.ends_with("ms.")
                || lower.ends_with("mrs.");
            if !is_abbrev && idx >= 4 {
                sentence_end = Some(next_pos);
                break;
            }
        }
    }
    let first = match sentence_end {
        Some(end) => text[..end].trim(),
        None => text.trim(),
    };
    if first.chars().count() <= max_chars {
        return first.to_string();
    }
    let mut cut = 0usize;
    let mut last_space = 0usize;
    for (count, (byte_i, ch)) in first.char_indices().enumerate() {
        if count >= max_chars {
            break;
        }
        cut = byte_i + ch.len_utf8();
        if ch.is_whitespace() {
            last_space = byte_i;
        }
    }
    let slice_end = if last_space > max_chars / 2 {
        last_space
    } else {
        cut
    };
    format!(
        "{}…",
        first[..slice_end].trim_end_matches([',', ';', ':', '-', ' '])
    )
}

fn format_prefixed_caption(kind_label: &str, num: usize, short_heading: &str) -> String {
    let trimmed = short_heading.trim();
    let lower = trimmed.to_ascii_lowercase();
    let kind_lower = kind_label.to_ascii_lowercase();
    if lower.starts_with(&format!("{kind_lower} "))
        || (kind_lower == "figure" && lower.starts_with("fig."))
        || (kind_lower == "table" && lower.starts_with("tab."))
    {
        trimmed.to_string()
    } else {
        format!("{kind_label} {num}: {trimmed}")
    }
}

struct TocIndexEntry {
    level: u8,
    title: String,
    bookmark: String,
    page_label: String,
}

struct CaptionIndexEntry {
    label: String,
    bookmark: String,
    page_label: String,
}

struct DocIndex {
    headings: Vec<TocIndexEntry>,
    figures: Vec<CaptionIndexEntry>,
    tables: Vec<CaptionIndexEntry>,
}

fn collect_doc_index(sections: &[(SectionState, Vec<&Block>)]) -> DocIndex {
    let mut headings = Vec::new();
    let mut figures = Vec::new();
    let mut tables = Vec::new();
    let mut seen_bookmarks: HashSet<String> = HashSet::new();
    let mut fig_num = 0usize;
    let mut tbl_num = 0usize;

    let mut cur_fmt = PageNumberFormat::Decimal;
    let mut cur_page: u32 = 1;
    let mut word_accum: usize = 0;

    let advance_words = |words: usize, accum: &mut usize, page: &mut u32| {
        *accum += words;
        while *accum >= 360 {
            *accum -= 360;
            *page = page.saturating_add(1);
        }
    };

    for (sec_state, blocks) in sections {
        if let Some(fmt) = sec_state.page_number {
            cur_fmt = fmt;
        }
        if let Some(start) = sec_state.page_start {
            cur_page = start;
            word_accum = 0;
        }
        let fmt_page = |p: u32, fmt: PageNumberFormat| -> String {
            let s = fmt.format_page(p);
            if s.is_empty() {
                p.to_string()
            } else {
                s
            }
        };

        for block in blocks {
            match block {
                Block::Heading { level, inlines } => {
                    let (clean_inlines, raw_bm) = extract_heading_bookmark(inlines);
                    let bm = deduplicate_bookmark(&raw_bm, &mut seen_bookmarks);
                    let title: String = clean_inlines.iter().map(Inline::plain_text).collect();
                    let title_clean = title.split_whitespace().collect::<Vec<_>>().join(" ");
                    if *level <= 3 && !title_clean.is_empty() {
                        headings.push(TocIndexEntry {
                            level: *level,
                            title: title_clean.clone(),
                            bookmark: bm,
                            page_label: fmt_page(cur_page, cur_fmt),
                        });
                    }
                    advance_words(
                        title_clean.split_whitespace().count().max(12),
                        &mut word_accum,
                        &mut cur_page,
                    );
                }
                Block::Image {
                    alt,
                    short_caption: Some(short),
                    ..
                } => {
                    fig_num += 1;
                    let concise = derive_short_caption(
                        Some(short.as_str()),
                        if alt.is_empty() {
                            None
                        } else {
                            Some(alt.as_str())
                        },
                        &format!("Figure {fig_num}"),
                    );
                    let label = format_prefixed_caption("Figure", fig_num, &concise);
                    figures.push(CaptionIndexEntry {
                        label,
                        bookmark: format!("_Fig_{fig_num}"),
                        page_label: fmt_page(cur_page, cur_fmt),
                    });
                    advance_words(180, &mut word_accum, &mut cur_page);
                }
                Block::Table(table) => {
                    if table.short_caption.is_some() || table.caption.is_some() {
                        tbl_num += 1;
                        let concise = derive_short_caption(
                            table.short_caption.as_deref(),
                            table.caption.as_deref(),
                            &format!("Table {tbl_num}"),
                        );
                        let label = format_prefixed_caption("Table", tbl_num, &concise);
                        tables.push(CaptionIndexEntry {
                            label,
                            bookmark: format!("_Tbl_{tbl_num}"),
                            page_label: fmt_page(cur_page, cur_fmt),
                        });
                    }
                    let row_words = 60 + table.rows.len() * 18;
                    advance_words(row_words, &mut word_accum, &mut cur_page);
                }
                Block::Paragraph(inlines) | Block::BlockQuote(inlines) => {
                    let text: String = inlines.iter().map(Inline::plain_text).collect();
                    advance_words(
                        text.split_whitespace().count(),
                        &mut word_accum,
                        &mut cur_page,
                    );
                }
                Block::List { items, .. } => {
                    let w: usize = items
                        .iter()
                        .map(|it| {
                            it.iter()
                                .map(Inline::plain_text)
                                .collect::<String>()
                                .split_whitespace()
                                .count()
                                .max(4)
                        })
                        .sum();
                    advance_words(w, &mut word_accum, &mut cur_page);
                }
                Block::CodeBlock { code, .. } => {
                    advance_words(code.lines().count() * 10, &mut word_accum, &mut cur_page);
                }
                Block::MathBlock(_) => {
                    advance_words(45, &mut word_accum, &mut cur_page);
                }
                Block::TocField(_) => {
                    advance_words(90, &mut word_accum, &mut cur_page);
                }
                Block::Image { .. } | Block::HorizontalRule | Block::SectionBreak(_) => {}
            }
        }
    }

    DocIndex {
        headings,
        figures,
        tables,
    }
}

/// Emits a Caption paragraph carrying a hidden OOXML `TC` field (`\f T` for LOT, `\f F` for LOF)
/// and an optional target bookmark for clickable dot-leader LOF/LOT hyperlinks.
fn write_tc_caption_paragraph(
    flag: char,
    short_caption: &str,
    visible_caption: &str,
    keep_next: bool,
    bookmark: Option<(&str, &mut usize)>,
    out: &mut String,
) {
    let clean_tc = short_caption.replace('"', "'").replace(['\r', '\n'], " ");
    let kn = if keep_next { "<w:keepNext/>" } else { "" };
    out.push_str(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Caption"/>{kn}</w:pPr>"#
    ));
    let bm_id = if let Some((bm_name, counter)) = bookmark {
        let id = *counter;
        *counter += 1;
        out.push_str(&format!(
            r#"<w:bookmarkStart w:id="{id}" w:name="{}"/>"#,
            xml_escape(bm_name)
        ));
        Some(id)
    } else {
        None
    };
    let vis_trimmed = visible_caption.trim();
    let vis_runs = if let Some(colon_idx) = vis_trimmed.find(':') {
        let prefix = &vis_trimmed[..=colon_idx];
        let lower_pre = prefix.to_ascii_lowercase();
        if lower_pre.starts_with("figure ") || lower_pre.starts_with("table ") {
            let rest = vis_trimmed[colon_idx + 1..].trim_start();
            format!(
                concat!(
                    r#"<w:r><w:rPr><w:b/><w:color w:val="000000"/><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr><w:t xml:space="preserve">{pre} </w:t></w:r>"#,
                    r#"<w:r><w:rPr><w:color w:val="000000"/><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr><w:t xml:space="preserve">{rst}</w:t></w:r>"#,
                ),
                pre = xml_escape(prefix),
                rst = xml_escape(rest)
            )
        } else {
            format!(
                r#"<w:r><w:rPr><w:color w:val="000000"/><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                xml_escape(vis_trimmed)
            )
        }
    } else {
        format!(
            r#"<w:r><w:rPr><w:color w:val="000000"/><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
            xml_escape(vis_trimmed)
        )
    };
    out.push_str(&format!(
        concat!(
            r#"<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>"#,
            r#"<w:r><w:rPr><w:vanish/></w:rPr><w:instrText xml:space="preserve"> TC "{tc}" \f {flag} \l 1 </w:instrText></w:r>"#,
            r#"<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>"#,
            r#"{vis_runs}"#,
        ),
        tc = xml_escape(clean_tc.trim()),
        flag = flag,
        vis_runs = vis_runs
    ));
    if let Some(id) = bm_id {
        out.push_str(&format!(r#"<w:bookmarkEnd w:id="{id}"/>"#));
    }
    out.push_str("</w:p>\n");
}

/// Emits a genuine Word Table of Contents (`TOC \o "1-3" \h \z \u`) or zero-reset bookmark-anchored
/// List of Figures / List of Tables (`<w:hyperlink>` + right-aligned dot-leader `<w:tab/>` + live
/// `PAGEREF <bm> \h`).
///
/// NOTE: Microsoft Word's `<w:updateFields w:val="true"/>` resets/overwrites `TOC \f F` / `TOC \f T`
/// fields on open (replacing entries with Heading 1-3 or "No table of contents entries found.").
/// Emitting standalone `hyperlink + dot-leader tab + PAGEREF` paragraphs guarantees Microsoft Word
/// updates every live page number automatically on open while NEVER resetting LOF or LOT entries.
fn write_toc_field(
    kind: TocFieldKind,
    index: &DocIndex,
    tab_pos_dxa: u32,
    metadata: &BTreeMap<String, String>,
    out: &mut String,
) {
    let (heading, default_toc_instr, empty_msg, override_key) = match kind {
        TocFieldKind::TableOfContents => (
            "Table of Contents",
            Some(r#" TOC \o "1-3" \h \z \u "#),
            "No headings in this section.",
            "hh_toc_override",
        ),
        TocFieldKind::ListOfFigures => (
            "List of Figures",
            None,
            "No figures in this section.",
            "hh_lof_override",
        ),
        TocFieldKind::ListOfTables => (
            "List of Tables",
            None,
            "No tables in this section.",
            "hh_lot_override",
        ),
    };
    out.push_str(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="TOCHeading"/><w:keepNext/></w:pPr><w:r><w:t>{}</w:t></w:r></w:p>"#,
        xml_escape(heading)
    ));
    out.push('\n');

    // When a split front-matter document carries full-thesis index overrides (`hh_*_override`),
    // render static formatted right-aligned dot-leader rows with zero cross-file broken bookmarks
    // and no auto-resetting `TOC` field instruction.
    if let Some(raw_override) = metadata.get(override_key) {
        let parsed: Vec<(u8, &str, &str)> = raw_override
            .lines()
            .filter_map(|line| {
                let mut parts = line.splitn(3, '\t');
                let lvl = parts.next()?.trim().parse::<u8>().ok()?;
                let label = parts.next()?.trim();
                let page = parts.next().unwrap_or("").trim();
                if label.is_empty() {
                    None
                } else {
                    Some((lvl, label, page))
                }
            })
            .collect();
        if !parsed.is_empty() {
            let is_float_list = !matches!(kind, TocFieldKind::TableOfContents);
            for (lvl, label, page) in parsed {
                let (style, indent) = if is_float_list {
                    ("TableofFigures", 0u32)
                } else {
                    match lvl {
                        1 => ("TOC1", 0u32),
                        2 => ("TOC2", 240u32),
                        _ => ("TOC3", 480u32),
                    }
                };
                out.push_str(&format!(r#"<w:p><w:pPr><w:pStyle w:val="{style}"/>"#));
                if indent > 0 {
                    out.push_str(&format!(r#"<w:ind w:left="{indent}"/>"#));
                } else if is_float_list {
                    out.push_str(r#"<w:ind w:left="1152" w:hanging="1152"/>"#);
                }
                out.push_str(&format!(
                    r#"<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{tab_pos_dxa}"/></w:tabs><w:spacing w:before="20" w:after="20"/></w:pPr>"#
                ));
                if is_float_list {
                    if let Some(colon_idx) = label.find(':') {
                        let prefix = &label[..=colon_idx];
                        let rest = label[colon_idx + 1..].trim_start();
                        out.push_str(&format!(
                            concat!(
                                r#"<w:r><w:rPr><w:b/><w:color w:val="1E3A8A"/></w:rPr><w:t xml:space="preserve">{pre} </w:t></w:r>"#,
                                r#"<w:r><w:rPr><w:color w:val="1F2937"/></w:rPr><w:t xml:space="preserve">{rst}</w:t></w:r>"#,
                            ),
                            pre = xml_escape(prefix),
                            rst = xml_escape(rest)
                        ));
                    } else {
                        out.push_str(&format!(
                            r#"<w:r><w:rPr><w:color w:val="1F2937"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                            xml_escape(label)
                        ));
                    }
                } else {
                    out.push_str(&format!(
                        r#"<w:r><w:t xml:space="preserve">{}</w:t></w:r>"#,
                        xml_escape(label)
                    ));
                }
                out.push_str(&format!(
                    r#"<w:r><w:tab/></w:r><w:r><w:t>{}</w:t></w:r></w:p>"#,
                    xml_escape(page)
                ));
                out.push('\n');
            }
            return;
        }
    }
    let toc_instr = default_toc_instr;

    // Collect pre-populated display rows: (style_id, indent_dxa, title, bookmark, page_label)
    let mut rows: Vec<(&'static str, u32, &str, &str, &str)> = Vec::new();
    match kind {
        TocFieldKind::TableOfContents => {
            for h in &index.headings {
                let (style, indent) = match h.level {
                    1 => ("TOC1", 0u32),
                    2 => ("TOC2", 240u32),
                    _ => ("TOC3", 480u32),
                };
                rows.push((style, indent, &h.title, &h.bookmark, &h.page_label));
            }
        }
        TocFieldKind::ListOfFigures => {
            for f in &index.figures {
                rows.push(("TableofFigures", 0, &f.label, &f.bookmark, &f.page_label));
            }
        }
        TocFieldKind::ListOfTables => {
            for t in &index.tables {
                rows.push(("TableofFigures", 0, &t.label, &t.bookmark, &t.page_label));
            }
        }
    }

    if rows.is_empty() {
        if let Some(instr) = toc_instr {
            out.push_str(&format!(
                concat!(
                    r#"<w:p><w:pPr><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{tab}"/></w:tabs></w:pPr>"#,
                    r#"<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>"#,
                    r#"<w:r><w:instrText xml:space="preserve">{instr}</w:instrText></w:r>"#,
                    r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#,
                    r#"<w:r><w:rPr><w:i/><w:color w:val="64748B"/></w:rPr><w:t>{empty}</w:t></w:r>"#,
                    r#"<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#,
                    "\n"
                ),
                tab = tab_pos_dxa,
                instr = xml_escape(instr),
                empty = xml_escape(empty_msg)
            ));
        } else {
            out.push_str(&format!(
                r#"<w:p><w:pPr><w:pStyle w:val="TableofFigures"/><w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{tab}"/></w:tabs></w:pPr><w:r><w:rPr><w:i/><w:color w:val="64748B"/></w:rPr><w:t>{empty}</w:t></w:r></w:p>"#,
                tab = tab_pos_dxa,
                empty = xml_escape(empty_msg)
            ));
            out.push('\n');
        }
        return;
    }

    let total = rows.len();
    for (idx, (style, indent, label, bookmark, page)) in rows.into_iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == total;
        out.push_str(&format!(r#"<w:p><w:pPr><w:pStyle w:val="{style}"/>"#,));
        if indent > 0 {
            out.push_str(&format!(r#"<w:ind w:left="{indent}"/>"#));
        } else if toc_instr.is_none() {
            out.push_str(r#"<w:ind w:left="1152" w:hanging="1152"/>"#);
        }
        out.push_str(&format!(
            r#"<w:tabs><w:tab w:val="right" w:leader="dot" w:pos="{tab_pos_dxa}"/></w:tabs><w:spacing w:before="20" w:after="20"/></w:pPr>"#
        ));
        if is_first {
            if let Some(instr) = toc_instr {
                out.push_str(&format!(
                    concat!(
                        r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#,
                        r#"<w:r><w:instrText xml:space="preserve">{instr}</w:instrText></w:r>"#,
                        r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#,
                    ),
                    instr = xml_escape(instr)
                ));
            }
        }
        if !bookmark.is_empty() {
            let esc_bm = xml_escape(bookmark);
            let label_runs = if toc_instr.is_none() {
                if let Some(colon_idx) = label.find(':') {
                    let prefix = &label[..=colon_idx];
                    let rest = label[colon_idx + 1..].trim_start();
                    format!(
                        concat!(
                            r#"<w:r><w:rPr><w:b/><w:color w:val="1E3A8A"/></w:rPr><w:t xml:space="preserve">{pre} </w:t></w:r>"#,
                            r#"<w:r><w:rPr><w:color w:val="1F2937"/></w:rPr><w:t xml:space="preserve">{rst}</w:t></w:r>"#,
                        ),
                        pre = xml_escape(prefix),
                        rst = xml_escape(rest)
                    )
                } else {
                    format!(
                        r#"<w:r><w:rPr><w:color w:val="1F2937"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                        xml_escape(label)
                    )
                }
            } else {
                format!(
                    r#"<w:r><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(label)
                )
            };
            out.push_str(&format!(
                concat!(
                    r#"<w:hyperlink w:anchor="{bm}" w:history="1">"#,
                    r#"{lbl_runs}"#,
                    r#"<w:r><w:tab/></w:r>"#,
                    r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#,
                    r#"<w:r><w:instrText xml:space="preserve"> PAGEREF {bm} \h </w:instrText></w:r>"#,
                    r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#,
                    r#"<w:r><w:t>{pg}</w:t></w:r>"#,
                    r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#,
                    r#"</w:hyperlink>"#,
                ),
                bm = esc_bm,
                lbl_runs = label_runs,
                pg = xml_escape(page)
            ));
        } else {
            out.push_str(&format!(
                r#"<w:r><w:t xml:space="preserve">{}</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t>{}</w:t></w:r>"#,
                xml_escape(label),
                xml_escape(page)
            ));
        }
        if is_last && toc_instr.is_some() {
            out.push_str(r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#);
        }
        out.push_str("</w:p>\n");
    }
}

fn visual_row_width(cells: &[String], spans: &[TableCellSpan]) -> usize {
    cells
        .iter()
        .enumerate()
        .map(|(i, _)| spans.get(i).map(|s| s.col_span.max(1)).unwrap_or(1))
        .sum()
}

fn compute_proportional_col_widths(
    table: &Table,
    col_count: usize,
    total_width_dxa: u32,
) -> Vec<u32> {
    if col_count == 0 {
        return Vec::new();
    }
    // Weight each grid column by observed unspanned text length (clamped 6..48 chars), enforce a
    // readable minimum column width floor, then renormalize so `<w:tblGrid>` sums exactly to `total_width_dxa`.
    let mut weights = vec![8.0f64; col_count];
    let mut observe_row = |cells: &[String], spans: &[TableCellSpan]| {
        let mut grid_col = 0usize;
        for (i, text) in cells.iter().enumerate() {
            let cs = spans.get(i).map(|s| s.col_span.max(1)).unwrap_or(1);
            if cs == 1 && grid_col < col_count {
                let len = (plain_cell_text(text).chars().count() as f64).clamp(6.0, 48.0);
                if len > weights[grid_col] {
                    weights[grid_col] = len;
                }
            }
            grid_col += cs;
        }
    };
    for (sh, sp) in &table.super_headers {
        observe_row(sh, sp);
    }
    observe_row(&table.headers, &table.header_spans);
    for (r_idx, row) in table.rows.iter().enumerate() {
        let sp = table.row_spans.get(r_idx).map(Vec::as_slice).unwrap_or(&[]);
        observe_row(row, sp);
    }

    let sum_w: f64 = weights.iter().sum::<f64>().max(1.0);
    let min_col = ((total_width_dxa / (col_count as u32)) / 2).max(540);
    let mut widths: Vec<u32> = weights
        .iter()
        .map(|w| {
            let prop = ((*w / sum_w) * f64::from(total_width_dxa)).round() as u32;
            prop.max(min_col)
        })
        .collect();

    // Scale back precisely to `total_width_dxa` without shrinking any column below readable floor
    let cur_sum: u32 = widths.iter().sum();
    if cur_sum != total_width_dxa && cur_sum > 0 {
        let scale = f64::from(total_width_dxa) / f64::from(cur_sum);
        for w in &mut widths {
            *w = ((f64::from(*w) * scale).round() as u32).max(360);
        }
        let adjusted_sum: u32 = widths.iter().sum();
        if let Some(widest) = widths.iter_mut().max() {
            if adjusted_sum < total_width_dxa {
                *widest += total_width_dxa - adjusted_sum;
            } else if adjusted_sum > total_width_dxa {
                let excess = adjusted_sum - total_width_dxa;
                *widest = widest.saturating_sub(excess).max(360);
            }
        }
    }
    widths
}

fn plain_cell_text(cell: &str) -> String {
    crate::markdown::parse_inlines(cell)
        .iter()
        .map(Inline::plain_text)
        .collect::<String>()
}

fn is_numeric_table_token(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || matches!(t, "—" | "-" | "–" | "n/a" | "N/A") {
        return false;
    }
    let has_digit = t.chars().any(|c| c.is_ascii_digit());
    if !has_digit {
        return false;
    }
    let clean = t
        .trim_start_matches(['+', '-', '−', '±', '<', '>', '≤', '≥', '~', '≈'])
        .trim_end_matches([
            '%', '×', 'x', '†', '‡', '§', '∗', '*', 'ᵃ', 'ᵇ', 'ᶜ', '⁰', '¹', '²', '³', '⁴', '⁵',
            '⁶', '⁷', '⁸', '⁹',
        ]);
    let alpha_cnt = clean.chars().filter(|c| c.is_ascii_alphabetic()).count();
    alpha_cnt <= 2
        && clean.chars().all(|c| {
            c.is_ascii_digit()
                || matches!(
                    c,
                    '.' | ','
                        | '/'
                        | '-'
                        | '–'
                        | '−'
                        | '+'
                        | '±'
                        | ' '
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '%'
                        | '×'
                        | 'x'
                        | 'e'
                        | 'E'
                        | 'k'
                        | 'b'
                        | 'M'
                        | 'G'
                        | 's'
                        | 'h'
                        | 'm'
                        | '†'
                        | '‡'
                        | '§'
                        | '*'
                        | '∗'
                        | '⁰'
                        | '¹'
                        | '²'
                        | '³'
                        | '⁴'
                        | '⁵'
                        | '⁶'
                        | '⁷'
                        | '⁸'
                        | '⁹'
                        | '⁻'
                        | '⁺'
                )
        })
}

fn detect_numeric_columns(table: &Table, col_count: usize) -> Vec<bool> {
    let mut hits = vec![0usize; col_count];
    let mut totals = vec![0usize; col_count];
    for (r_idx, row) in table.rows.iter().enumerate() {
        let sp = table.row_spans.get(r_idx).map(Vec::as_slice).unwrap_or(&[]);
        let mut grid_col = 0usize;
        for (i, raw) in row.iter().enumerate() {
            let cs = sp.get(i).map(|s| s.col_span.max(1)).unwrap_or(1);
            if cs == 1 && grid_col < col_count {
                let p = plain_cell_text(raw);
                let t = p.trim();
                if !t.is_empty() && !matches!(t, "—" | "-" | "–" | "n/a" | "N/A") {
                    totals[grid_col] += 1;
                    if is_numeric_table_token(t) {
                        hits[grid_col] += 1;
                    }
                }
            }
            grid_col += cs;
        }
    }
    (0..col_count)
        .map(|c| totals[c] > 0 && (hits[c] as f64) / (totals[c] as f64) >= 0.55)
        .collect()
}

fn write_table_cell_inlines(text: &str, sz: u32, force_bold: bool, out: &mut String) {
    let inlines = crate::markdown::parse_inlines(text);
    let mono_sz = sz.saturating_sub(1).max(14);
    for inl in &inlines {
        match inl {
            Inline::Text(s) => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Bold(s) => {
                out.push_str(&format!(
                    r#"<w:r><w:rPr><w:b/><w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Italic(s) => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:i/><w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Code(s) => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:color w:val="000000"/><w:sz w:val="{mono_sz}"/><w:szCs w:val="{mono_sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Subscript(s) => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:vertAlign w:val="subscript"/><w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Superscript(s) => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:vertAlign w:val="superscript"/><w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(s)
                ));
            }
            Inline::Math(m) => {
                out.push_str(&crate::omml::latex_to_omml(m, false));
            }
            other => {
                let b_xml = if force_bold { "<w:b/>" } else { "" };
                out.push_str(&format!(
                    r#"<w:r><w:rPr>{b_xml}<w:color w:val="000000"/><w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r>"#,
                    xml_escape(&other.plain_text())
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_booktabs_row(
    cells: &[String],
    spans: &[TableCellSpan],
    is_header: bool,
    is_last_header: bool,
    col_count: usize,
    col_widths: &[u32],
    col_is_num: &[bool],
    sz: u32,
    out: &mut String,
) {
    out.push_str("<w:tr><w:trPr>");
    // Repeat header rows across page breaks (`<w:tblHeader/>`) and prevent mid-row splits (`<w:cantSplit/>`).
    if is_header {
        out.push_str("<w:tblHeader/>");
    }
    out.push_str("<w:cantSplit/></w:trPr>");

    let is_panel_row = !is_header
        && cells.len() == 1
        && col_count >= 2
        && spans.first().is_some_and(|s| s.col_span >= col_count);
    let pad_lr = if col_count >= 8 { 65 } else { 90 };

    let mut grid_col = 0usize;
    for (idx, text) in cells.iter().enumerate() {
        if grid_col >= col_count {
            break;
        }
        let span = spans.get(idx).copied().unwrap_or_default();
        let col_span = span.col_span.max(1).min(col_count - grid_col);
        let cell_w: u32 = col_widths[grid_col..grid_col + col_span].iter().sum();

        out.push_str("<w:tc><w:tcPr>");
        out.push_str(&format!(r#"<w:tcW w:w="{cell_w}" w:type="dxa"/>"#));
        if col_span > 1 {
            out.push_str(&format!(r#"<w:gridSpan w:val="{col_span}"/>"#));
        }
        match span.v_merge {
            VerticalMerge::Restart => out.push_str(r#"<w:vMerge w:val="restart"/>"#),
            VerticalMerge::Continue => out.push_str("<w:vMerge/>"),
            VerticalMerge::None => {}
        }
        if is_last_header {
            out.push_str(
                r#"<w:tcBorders><w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/></w:tcBorders>"#,
            );
        } else if is_panel_row {
            out.push_str(
                r#"<w:tcBorders><w:top w:val="single" w:sz="6" w:space="0" w:color="000000"/><w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/></w:tcBorders>"#,
            );
        }
        if span.highlighted && !is_header {
            out.push_str(r#"<w:shd w:val="clear" w:fill="E8F5E9"/>"#);
        }
        out.push_str(&format!(
            r#"<w:tcMar><w:top w:w="40" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:left w:w="{pad_lr}" w:type="dxa"/><w:right w:w="{pad_lr}" w:type="dxa"/></w:tcMar><w:vAlign w:val="center"/>"#
        ));
        out.push_str("</w:tcPr>");

        if span.v_merge == VerticalMerge::Continue && text.trim().is_empty() {
            out.push_str("<w:p/>");
        } else {
            let is_num_col = col_span == 1 && col_is_num.get(grid_col).copied().unwrap_or(false);
            let jc_val = if is_panel_row {
                "left"
            } else if is_header {
                if col_span > 1 || is_num_col {
                    "center"
                } else {
                    "left"
                }
            } else if is_num_col {
                "right"
            } else {
                "left"
            };
            out.push_str(&format!(
                r#"<w:p><w:pPr><w:spacing w:before="20" w:after="20"/><w:jc w:val="{jc_val}"/></w:pPr>"#
            ));
            write_table_cell_inlines(text, sz, is_header || is_panel_row, out);
            out.push_str("</w:p>");
        }
        out.push_str("</w:tc>");
        grid_col += col_span;
    }

    while grid_col < col_count {
        let cell_w = col_widths[grid_col];
        out.push_str(&format!(
            r#"<w:tc><w:tcPr><w:tcW w:w="{cell_w}" w:type="dxa"/>"#,
        ));
        if is_last_header {
            out.push_str(
                r#"<w:tcBorders><w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/></w:tcBorders>"#,
            );
        }
        out.push_str("</w:tcPr><w:p/></w:tc>");
        grid_col += 1;
    }

    out.push_str("</w:tr>\n");
}

fn write_booktabs_table(
    table: &Table,
    total_width_dxa: u32,
    tbl_bm: Option<(usize, &str)>,
    bookmark_id: &mut usize,
    out: &mut String,
) {
    if let Some((tbl_num, bm_name)) = tbl_bm {
        let concise = derive_short_caption(
            table.short_caption.as_deref(),
            table.caption.as_deref(),
            &format!("Table {tbl_num}"),
        );
        let tc_label = format_prefixed_caption("Table", tbl_num, &concise);
        let visible = table.caption.as_deref().unwrap_or(concise.as_str());
        write_tc_caption_paragraph(
            'T',
            &tc_label,
            visible,
            true,
            Some((bm_name, bookmark_id)),
            out,
        );
    }

    let mut col_count = visual_row_width(&table.headers, &table.header_spans);
    for (sh, sp) in &table.super_headers {
        col_count = col_count.max(visual_row_width(sh, sp));
    }
    for (r_idx, row) in table.rows.iter().enumerate() {
        let sp = table.row_spans.get(r_idx).map(Vec::as_slice).unwrap_or(&[]);
        col_count = col_count.max(visual_row_width(row, sp));
    }
    col_count = col_count.max(1);
    let col_widths = compute_proportional_col_widths(table, col_count, total_width_dxa);
    let col_is_num = detect_numeric_columns(table, col_count);
    let sz: u32 = if col_count >= 10 {
        15 // 7.5 pt
    } else if col_count >= 7 {
        16 // 8.0 pt
    } else {
        17 // 8.5 pt (exact Overleaf Booktabs / Gold DOCX parity)
    };

    out.push_str("<w:tbl>\n<w:tblPr>");
    out.push_str(&format!(
        r#"<w:tblW w:w="{total_width_dxa}" w:type="dxa"/>"#
    ));
    out.push_str(r#"<w:jc w:val="center"/>"#);
    out.push_str(r#"<w:tblLayout w:type="fixed"/>"#);
    out.push_str(
        r#"<w:tblBorders><w:top w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:bottom w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/><w:insideH w:val="none"/></w:tblBorders>"#,
    );
    out.push_str("</w:tblPr>\n<w:tblGrid>");
    for &w in &col_widths {
        out.push_str(&format!(r#"<w:gridCol w:w="{w}"/>"#));
    }
    out.push_str("</w:tblGrid>\n");

    for (sh_cells, sh_spans) in &table.super_headers {
        emit_booktabs_row(
            sh_cells,
            sh_spans,
            true,
            false,
            col_count,
            &col_widths,
            &col_is_num,
            sz,
            out,
        );
    }
    emit_booktabs_row(
        &table.headers,
        &table.header_spans,
        true,
        true,
        col_count,
        &col_widths,
        &col_is_num,
        sz,
        out,
    );
    for (r_idx, row) in table.rows.iter().enumerate() {
        let sp = table.row_spans.get(r_idx).map(Vec::as_slice).unwrap_or(&[]);
        emit_booktabs_row(
            row,
            sp,
            false,
            false,
            col_count,
            &col_widths,
            &col_is_num,
            sz,
            out,
        );
    }
    out.push_str("</w:tbl>\n");
}

fn write_image_paragraph(id: usize, alt: &str, asset: &MediaAsset, out: &mut String) {
    let esc_alt = xml_escape(alt);
    let cx = asset.cx_emu;
    let cy = asset.cy_emu;
    let r_primary = &asset.r_id_primary;

    let blip_xml = if let Some(r_svg) = &asset.r_id_svg {
        format!(
            concat!(
                r#"<a:blip r:embed="{r_primary}"><a:extLst>"#,
                r#"<a:ext uri="{{96DAC541-7B7A-43D3-8B79-37D633B846F1}}">"#,
                r#"<asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" r:embed="{r_svg}"/>"#,
                r#"</a:ext></a:extLst></a:blip>"#
            ),
            r_primary = r_primary,
            r_svg = r_svg
        )
    } else {
        format!(r#"<a:blip r:embed="{r_primary}"/>"#)
    };

    let media_name = asset
        .svg_target
        .as_deref()
        .unwrap_or(&asset.primary_target)
        .rsplit('/')
        .next()
        .unwrap_or("image.png");

    out.push_str(&format!(
        concat!(
            "<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr><w:r><w:drawing>",
            r#"<wp:inline distT="0" distB="0" distL="0" distR="0">"#,
            r#"<wp:extent cx="{cx}" cy="{cy}"/>"#,
            r#"<wp:docPr id="{id}" name="Figure {id}" descr="{esc_alt}"/>"#,
            r#"<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">"#,
            r#"<pic:pic><pic:nvPicPr><pic:cNvPr id="{id}" name="{media_name}" descr="{esc_alt}"/><pic:cNvPicPr/></pic:nvPicPr>"#,
            r#"<pic:blipFill>{blip}<a:stretch><a:fillRect/></a:stretch></pic:blipFill>"#,
            r#"<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>"#,
            r#"</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#,
            "\n"
        ),
        id = id,
        cx = cx,
        cy = cy,
        esc_alt = esc_alt,
        media_name = xml_escape(media_name),
        blip = blip_xml
    ));
}

fn placeholder_svg(label: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="480" height="240" viewBox="0 0 480 240"><rect width="480" height="240" fill="#f8fafc" stroke="#0072b2" stroke-width="2"/><text x="240" y="125" text-anchor="middle" font-family="sans-serif" font-size="16" fill="#1c2430">{}</text></svg>"##,
        xml_escape(if label.is_empty() {
            "Vector Figure"
        } else {
            label
        })
    )
}

fn build_content_types(has_comments: bool, has_png: bool, has_jpg: bool, has_svg: bool) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
"#,
    );
    if has_png {
        xml.push_str(r#"  <Default Extension="png" ContentType="image/png"/>"#);
        xml.push('\n');
    }
    if has_jpg {
        xml.push_str(r#"  <Default Extension="jpg" ContentType="image/jpeg"/>"#);
        xml.push('\n');
    }
    if has_svg {
        xml.push_str(r#"  <Default Extension="svg" ContentType="image/svg+xml"/>"#);
        xml.push('\n');
    }
    xml.push_str(
        r#"  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>
  <Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/word/footer_empty.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
"#,
    );
    if has_comments {
        xml.push_str(
            r#"  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
"#,
        );
    }
    xml.push_str("</Types>\n");
    xml
}

fn build_document_rels(
    has_comments: bool,
    media: &[MediaAsset],
    ext_links: &[(String, String)],
) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rIdNumbering" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>
  <Relationship Id="rIdSettings" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>
  <Relationship Id="rIdFooter" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
  <Relationship Id="rIdFooterEmpty" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer_empty.xml"/>
"#,
    );
    if has_comments {
        xml.push_str(
            r#"  <Relationship Id="rIdComments" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>
"#,
        );
    }
    for asset in media {
        xml.push_str(&format!(
            r#"  <Relationship Id="{}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="{}"/>"#,
            asset.r_id_primary, asset.primary_target
        ));
        xml.push('\n');
        if let (Some(r_svg), Some(t_svg)) = (&asset.r_id_svg, &asset.svg_target) {
            xml.push_str(&format!(
                r#"  <Relationship Id="{r_svg}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="{t_svg}"/>"#
            ));
            xml.push('\n');
        }
    }
    for (rid, url) in ext_links {
        xml.push_str(&format!(
            r#"  <Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="{}" TargetMode="External"/>"#,
            xml_escape(url)
        ));
        xml.push('\n');
    }
    xml.push_str("</Relationships>\n");
    xml
}

fn sanitize_bookmark_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(if ch == '-' { '_' } else { ch });
        }
    }
    if out.is_empty() {
        return String::new();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out.truncate(40);
    out
}

fn deduplicate_bookmark(base: &str, seen: &mut HashSet<String>) -> String {
    if base.is_empty() {
        return String::new();
    }
    if seen.insert(base.to_ascii_lowercase()) {
        return base.to_string();
    }
    for n in 2..=99_999 {
        let suf = format!("_{n}");
        let prefix_len = 40usize.saturating_sub(suf.len());
        let cand = format!("{}{suf}", &base[..base.len().min(prefix_len)]);
        if seen.insert(cand.to_ascii_lowercase()) {
            return cand;
        }
    }
    base.to_string()
}

fn extract_heading_bookmark(inlines: &[Inline]) -> (Vec<Inline>, String) {
    let plain: String = inlines.iter().map(Inline::plain_text).collect();
    let trimmed = plain.trim_end();
    if let Some(start) = trimmed.rfind("{#") {
        if let Some(end_rel) = trimmed[start + 2..].find('}') {
            let raw_anc = trimmed[start + 2..start + 2 + end_rel].trim();
            let suffix = &trimmed[start..start + 2 + end_rel + 1];
            let mut cleaned = inlines.to_vec();
            if let Some(Inline::Text(last)) = cleaned.last_mut() {
                if let Some(stripped) = last.trim_end().strip_suffix(suffix) {
                    *last = stripped.trim_end().to_string();
                }
            }
            let bm = sanitize_bookmark_name(raw_anc);
            if !bm.is_empty() {
                return (cleaned, bm);
            }
        }
    }
    let slug = sanitize_bookmark_name(&plain.to_ascii_lowercase().replace(' ', "_"));
    (inlines.to_vec(), slug)
}

fn parse_hyperlink_rels(xml: &str, map: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<Relationship ") {
        let start = pos + rel;
        let Some(end_rel) = xml[start..].find('>') else {
            break;
        };
        let tag = &xml[start..start + end_rel + 1];
        if tag.contains("relationships/hyperlink") {
            if let (Some(id), Some(target)) = (extract_attr(tag, "Id"), extract_attr(tag, "Target"))
            {
                map.insert(id, target);
            }
        }
        pos = start + end_rel + 1;
    }
}

fn parse_image_rels(xml: &str, map: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<Relationship ") {
        let start = pos + rel;
        let Some(end_rel) = xml[start..].find('>') else {
            break;
        };
        let tag = &xml[start..start + end_rel + 1];
        if tag.contains("relationships/image") {
            if let (Some(id), Some(target)) = (extract_attr(tag, "Id"), extract_attr(tag, "Target"))
            {
                map.insert(id, target);
            }
        }
        pos = start + end_rel + 1;
    }
}

fn build_comments_xml(comments: &[CommentRecord], author: &str, date_iso: &str) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
"#,
    );
    let esc_author = xml_escape(author);
    let esc_date = xml_escape(date_iso);
    for c in comments {
        xml.push_str(&format!(
            r#"  <w:comment w:id="{}" w:author="{esc_author}" w:date="{esc_date}"><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:comment>"#,
            c.id,
            xml_escape(&c.text)
        ));
        xml.push('\n');
    }
    xml.push_str("</w:comments>\n");
    xml
}

fn build_core_props(title: &str, author: &str, date_iso: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>{}</dc:title>
  <dc:creator>{}</dc:creator>
  <dcterms:created xsi:type="dcterms:W3CDTF">{}</dcterms:created>
</cp:coreProperties>
"#,
        xml_escape(title),
        xml_escape(author),
        xml_escape(date_iso)
    )
}

const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>
"#;

const APP_PROPS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>Hey-Ho Pure Rust</Application>
</Properties>
"#;

const SETTINGS_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">
  <w:updateFields w:val="true"/>
  <m:mathPr>
    <m:mathFont m:val="Cambria Math"/>
    <m:brkBin m:val="before"/>
    <m:brkBinSub m:val="--"/>
    <m:smallFrac m:val="0"/>
    <m:dispDef/>
    <m:lMargin m:val="0"/>
    <m:rMargin m:val="0"/>
    <m:defJc m:val="centerGroup"/>
    <m:wrapIndent m:val="1440"/>
    <m:intLim m:val="subSup"/>
    <m:naryLim m:val="undOvr"/>
  </m:mathPr>
</w:settings>
"#;

const FOOTER_PAGE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p>
</w:ftr>
"#;

const FOOTER_EMPTY_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p/>
</w:ftr>
"#;

fn build_styles_xml(line_spacing_twips: Option<u32>) -> String {
    if let Some(tw) = line_spacing_twips {
        STYLES_XML.replace(
            r#"<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:rPr>"#,
            &format!(
                r#"<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:pPr><w:spacing w:line="{tw}" w:lineRule="auto" w:after="120"/><w:widowControl/></w:pPr><w:rPr>"#
            ),
        )
    } else {
        STYLES_XML.to_string()
    }
}

const STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:keepNext/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:keepNext/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:keepNext/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:pPr><w:keepNext/><w:outlineLvl w:val="3"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading5"><w:name w:val="heading 5"/><w:pPr><w:keepNext/><w:outlineLvl w:val="4"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading6"><w:name w:val="heading 6"/><w:pPr><w:keepNext/><w:outlineLvl w:val="5"/></w:pPr><w:rPr><w:i/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="TOCHeading"><w:name w:val="TOC Heading"/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="100"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="TOC1"><w:name w:val="toc 1"/><w:pPr><w:spacing w:before="40" w:after="40"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="TOC2"><w:name w:val="toc 2"/><w:pPr><w:ind w:left="240"/><w:spacing w:before="20" w:after="20"/></w:pPr><w:rPr><w:sz w:val="21"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="TOC3"><w:name w:val="toc 3"/><w:pPr><w:ind w:left="480"/><w:spacing w:before="20" w:after="20"/></w:pPr><w:rPr><w:sz w:val="20"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="TableofFigures"><w:name w:val="table of figures"/><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr><w:rPr><w:sz w:val="21"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Caption"><w:name w:val="caption"/><w:pPr><w:spacing w:before="80" w:after="120"/></w:pPr><w:rPr><w:i/><w:sz w:val="20"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Quote"><w:name w:val="Quote"/><w:rPr><w:i/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="20"/></w:rPr></w:style>
</w:styles>
"#;

const NUMBERING_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/><w:lvlText w:val="&#x2022;"/></w:lvl></w:abstractNum>
  <w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl></w:abstractNum>
  <w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>
  <w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num>
</w:numbering>
"#;

// --- Importer helpers ---

fn is_element_start(s: &str, prefix: &str) -> bool {
    if !s.starts_with(prefix) {
        return false;
    }
    matches!(
        s.as_bytes().get(prefix.len()),
        Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
    )
}

fn extract_inner<'a>(xml: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let s = xml.find(open)? + open.len();
    let e = xml[s..].rfind(close)?;
    Some(&xml[s..s + e])
}

fn extract_element<'a>(xml: &'a str, start_prefix: &str, close_tag: &str) -> Option<&'a str> {
    let s = xml.find(start_prefix)?;
    let e = xml[s..].find(close_tag)?;
    Some(&xml[s..s + e + close_tag.len()])
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    extract_inner(xml, &open, &close).map(xml_unescape)
}

fn parse_comments_xml(xml: &str, map: &mut BTreeMap<String, String>) {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<w:comment ") {
        let start = pos + rel;
        let Some(end_rel) = xml[start..].find("</w:comment>") else {
            break;
        };
        let chunk = &xml[start..start + end_rel + "</w:comment>".len()];
        if let Some(id) = extract_attr(chunk, "w:id") {
            let text = collect_tag_texts(chunk, "w:t");
            map.insert(id, text);
        }
        pos = start + end_rel + "</w:comment>".len();
    }
}

fn parse_sect_pr(sect_xml: &str) -> Option<SectionDirective> {
    let mut dir = SectionDirective::default();
    if let Some(pgsz_pos) = sect_xml.find("<w:pgSz") {
        if let Some(end) = sect_xml[pgsz_pos..].find('>') {
            let tag = &sect_xml[pgsz_pos..pgsz_pos + end + 1];
            let orient_attr = extract_attr(tag, "w:orient");
            let w_val = extract_attr(tag, "w:w").and_then(|s| s.parse::<u32>().ok());
            let h_val = extract_attr(tag, "w:h").and_then(|s| s.parse::<u32>().ok());
            let is_landscape = orient_attr.as_deref() == Some("landscape")
                || matches!((w_val, h_val), (Some(w), Some(h)) if w > h);
            if is_landscape {
                dir.orientation = Some(SectionOrientation::Landscape);
            } else {
                dir.orientation = Some(SectionOrientation::Portrait);
            }
        }
    }
    if let Some(num_pos) = sect_xml.find("<w:pgNumType") {
        if let Some(end) = sect_xml[num_pos..].find('>') {
            let tag = &sect_xml[num_pos..num_pos + end + 1];
            if let Some(fmt) =
                extract_attr(tag, "w:fmt").and_then(|f| PageNumberFormat::from_ooxml_fmt(&f))
            {
                dir.page_number = Some(fmt);
            }
            if let Some(start) = extract_attr(tag, "w:start").and_then(|s| s.parse::<u32>().ok()) {
                dir.page_start = Some(start);
            }
        }
    }
    if sect_xml.contains("<w:titlePg") {
        dir.different_first_page = true;
        if dir.page_number.is_none() && sect_xml.contains(r#"r:id="rIdFooterEmpty""#) {
            dir.page_number = Some(PageNumberFormat::None);
        }
    }
    if dir.orientation.is_some()
        || dir.page_number.is_some()
        || dir.page_start.is_some()
        || dir.different_first_page
    {
        Some(dir)
    } else {
        None
    }
}

fn has_ooxml_bool_prop(rpr: &str, tag: &str) -> bool {
    let open = format!("<{tag}");
    let mut pos = 0usize;
    while let Some(rel) = rpr[pos..].find(&open) {
        let start = pos + rel;
        if is_element_start(&rpr[start..], &open) {
            if let Some(gt) = rpr[start..].find('>') {
                let frag = &rpr[start..=start + gt];
                if let Some(val) = extract_attr(frag, "w:val") {
                    let lv = val.trim().to_ascii_lowercase();
                    return lv != "0" && lv != "false" && lv != "off";
                }
                return true;
            }
        }
        pos = start + open.len();
    }
    false
}

fn format_display_eq_tag(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('(') && t.ends_with(')')) || (t.starts_with('[') && t.ends_with(']')) {
        t.to_string()
    } else {
        format!("({t})")
    }
}

/// Emits a full-width 2-column borderless OOXML layout table (`avail - 1224 dxa`, `1224 dxa`)
/// placing `<m:oMathPara>` centered in the main column and right-aligned equation tag(s) `(tag)`
/// in the right column (matching Gold DOCX / Overleaf equation layout).
fn write_numbered_equation_table(
    eq: &crate::omml::OmmlEquationLine,
    tbl_width_dxa: u32,
    keep_with_next: bool,
    out: &mut String,
) {
    let num_w = 1224_u32.min(tbl_width_dxa / 4);
    let eq_w = tbl_width_dxa.saturating_sub(num_w).max(3600);
    let kn_xml = if keep_with_next { "<w:keepNext/>" } else { "" };
    let after_sp = if keep_with_next { 20 } else { 80 };

    out.push_str("<w:tbl><w:tblPr>");
    out.push_str(&format!(r#"<w:tblW w:w="{tbl_width_dxa}" w:type="dxa"/>"#));
    out.push_str(r#"<w:tblLayout w:type="fixed"/>"#);
    out.push_str(
        r#"<w:tblBorders><w:top w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:left w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:bottom w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:right w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:insideH w:val="none" w:sz="0" w:space="0" w:color="auto"/><w:insideV w:val="none" w:sz="0" w:space="0" w:color="auto"/></w:tblBorders>"#,
    );
    out.push_str(r#"<w:tblDescription w:val="heyho-equation-layout"/>"#);
    out.push_str("</w:tblPr>");
    out.push_str(&format!(
        r#"<w:tblGrid><w:gridCol w:w="{eq_w}"/><w:gridCol w:w="{num_w}"/></w:tblGrid>"#
    ));
    out.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");

    // Left full-width equation cell with centered native `<m:oMathPara>`
    out.push_str(&format!(
        r#"<w:tc><w:tcPr><w:tcW w:w="{eq_w}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr><w:p><w:pPr><w:widowControl/>{kn_xml}<w:keepLines/><w:jc w:val="center"/><w:spacing w:before="60" w:after="{after_sp}"/></w:pPr>{}</w:p></w:tc>"#,
        eq.omml_xml
    ));

    // Right equation-number cell (Calibri 10 pt #475569 right-aligned)
    out.push_str(&format!(
        r#"<w:tc><w:tcPr><w:tcW w:w="{num_w}" w:type="dxa"/><w:vAlign w:val="center"/></w:tcPr>"#
    ));
    let tag_rpr = r#"<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:color w:val="475569"/><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>"#;
    if eq.row_numbers.len() > 1 {
        for num_opt in &eq.row_numbers {
            if let Some(num) = num_opt {
                let tag = format_display_eq_tag(num);
                out.push_str(&format!(
                    r#"<w:p><w:pPr><w:widowControl/>{kn_xml}<w:jc w:val="right"/><w:spacing w:before="40" w:after="40"/></w:pPr><w:r>{tag_rpr}<w:t xml:space="preserve">{}</w:t></w:r></w:p>"#,
                    xml_escape(&tag)
                ));
            } else {
                out.push_str(&format!(
                    r#"<w:p><w:pPr><w:widowControl/>{kn_xml}<w:jc w:val="right"/><w:spacing w:before="40" w:after="40"/></w:pPr></w:p>"#
                ));
            }
        }
    } else if let Some(num) = eq
        .eq_number
        .as_deref()
        .or_else(|| eq.row_numbers.iter().find_map(|n| n.as_deref()))
    {
        let tag = format_display_eq_tag(num);
        out.push_str(&format!(
            r#"<w:p><w:pPr><w:widowControl/>{kn_xml}<w:jc w:val="right"/><w:spacing w:before="60" w:after="{after_sp}"/></w:pPr><w:r>{tag_rpr}<w:t xml:space="preserve">{}</w:t></w:r></w:p>"#,
            xml_escape(&tag)
        ));
    } else {
        out.push_str("<w:p/>");
    }
    out.push_str("</w:tc></w:tr></w:tbl>\n");
}

fn parse_eq_tag_from_text(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(inner) = t.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        let clean = inner.trim();
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
    }
    Some(t.to_string())
}

/// Detects a borderless 1-row equation layout table (carrying `<m:oMathPara>` and optional
/// right-aligned equation numbers) and imports it back cleanly as [`Block::MathBlock`].
fn parse_ooxml_equation_table(tbl_xml: &str) -> Option<Block> {
    if !tbl_xml.contains("<m:oMathPara") {
        return None;
    }
    let is_explicit = tbl_xml.contains(r#"heyho-equation-layout"#);
    let is_borderless =
        tbl_xml.contains(r#"<w:top w:val="none""#) || !tbl_xml.contains("<w:tblBorders");
    if !is_explicit && !is_borderless {
        return None;
    }

    // Collect top-level `<w:tr>` rows (equation layout table has exactly 1 row)
    let mut rows = Vec::new();
    let mut rpos = tbl_xml.find('>').map(|g| g + 1).unwrap_or(0);
    while let Some(rel) = tbl_xml[rpos..].find("<w:tr") {
        let start = rpos + rel;
        if !is_element_start(&tbl_xml[start..], "<w:tr") {
            rpos = start + 5;
            continue;
        }
        let Some(gt) = tbl_xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((inner_end, full_end)) = find_matching_xml_close(tbl_xml, "w:tr", open_end) else {
            break;
        };
        rows.push(&tbl_xml[open_end..inner_end]);
        rpos = full_end;
    }
    if rows.len() != 1 {
        return None;
    }

    // Collect `<w:tc>` cells inside the single row
    let row_xml = rows[0];
    let mut cells = Vec::new();
    let mut cpos = 0usize;
    while let Some(rel) = row_xml[cpos..].find("<w:tc") {
        let start = cpos + rel;
        if !is_element_start(&row_xml[start..], "<w:tc") {
            cpos = start + 5;
            continue;
        }
        let Some(gt) = row_xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((inner_end, full_end)) = find_matching_xml_close(row_xml, "w:tc", open_end) else {
            break;
        };
        cells.push(&row_xml[open_end..inner_end]);
        cpos = full_end;
    }
    if cells.is_empty() {
        return None;
    }

    let math_cell_idx = cells.iter().position(|c| c.contains("<m:oMathPara"))?;
    let math_cell = cells[math_cell_idx];
    let mp_start = math_cell.find("<m:oMathPara")?;
    let mp_gt = math_cell[mp_start..].find('>')?;
    let mp_open_end = mp_start + mp_gt + 1;
    let (_, mp_full_end) = find_matching_xml_close(math_cell, "m:oMathPara", mp_open_end)?;
    let omath_para_xml = &math_cell[mp_start..mp_full_end];
    let tex = crate::omml::omml_to_latex(omath_para_xml);
    if tex.trim().is_empty() {
        return None;
    }

    // Extract per-paragraph equation tag(s) from the right-hand cell (if present)
    let mut row_tags: Vec<Option<String>> = Vec::new();
    if let Some(tag_cell) = cells.get(math_cell_idx + 1) {
        let mut ppos = 0usize;
        while let Some(prel) = tag_cell[ppos..].find("<w:p") {
            let pstart = ppos + prel;
            if !is_element_start(&tag_cell[pstart..], "<w:p") {
                ppos = pstart + 4;
                continue;
            }
            let Some(pgt) = tag_cell[pstart..].find('>') else {
                break;
            };
            let popen = pstart + pgt + 1;
            if tag_cell.as_bytes().get(pstart + pgt.saturating_sub(1)) == Some(&b'/') {
                row_tags.push(None);
                ppos = popen;
                continue;
            }
            let Some((pend, pfull)) = find_matching_xml_close(tag_cell, "w:p", popen) else {
                break;
            };
            let t = collect_tag_texts(&tag_cell[popen..pend], "w:t");
            row_tags.push(parse_eq_tag_from_text(&t));
            ppos = pfull;
        }
    }

    let combined = crate::omml::attach_row_tags_to_latex(&tex, &row_tags);
    Some(Block::MathBlock(combined))
}

fn extract_ooxml_drawing_image(
    chunk: &str,
    image_rels: &BTreeMap<String, String>,
    reader: &ZipReader,
) -> Option<Block> {
    if !chunk.contains("<w:drawing") {
        return None;
    }
    // Extract alt/descr from `<wp:docPr ...>` or `<pic:cNvPr ...>`
    let mut alt = String::new();
    for tag_prefix in ["<wp:docPr", "<pic:cNvPr"] {
        if let Some(p) = chunk.find(tag_prefix) {
            if let Some(gt) = chunk[p..].find('>') {
                let tag = &chunk[p..=p + gt];
                if let Some(d) = extract_attr(tag, "descr").filter(|s| !s.trim().is_empty()) {
                    alt = xml_unescape(&d);
                    break;
                }
                if alt.is_empty() {
                    if let Some(n) = extract_attr(tag, "name").filter(|s| !s.trim().is_empty()) {
                        alt = xml_unescape(&n);
                    }
                }
            }
        }
    }

    let mut primary_rid: Option<String> = None;
    if let Some(bp) = chunk.find("<a:blip") {
        if let Some(gt) = chunk[bp..].find('>') {
            let tag = &chunk[bp..=bp + gt];
            primary_rid = extract_attr(tag, "r:embed");
        }
    }
    let mut svg_rid: Option<String> = None;
    if let Some(sp) = chunk.find("svgBlip") {
        if let Some(lt) = chunk[..sp].rfind('<') {
            if let Some(gt) = chunk[sp..].find('>') {
                let tag = &chunk[lt..=sp + gt];
                svg_rid = extract_attr(tag, "r:embed");
            }
        }
    }

    let lookup_member = |rid: &str| -> Option<(String, Vec<u8>)> {
        let raw_target = image_rels.get(rid)?;
        let clean = raw_target.trim_start_matches('/').trim_start_matches("../");
        let member = if clean.starts_with("word/") {
            clean.to_string()
        } else {
            format!("word/{clean}")
        };
        let entry = reader.get(&member)?;
        Some((member, entry.data.clone()))
    };

    let mut src = String::new();
    let mut svg_data: Option<String> = None;

    if let Some(ref srid) = svg_rid {
        if let Some((_, bytes)) = lookup_member(srid) {
            if bytes.len() <= MAX_SVG_BYTES {
                if let Ok(svg_text) = String::from_utf8(bytes) {
                    svg_data = sanitize_and_validate_svg(&svg_text);
                }
            }
        }
    }

    if let Some(ref prid) = primary_rid {
        if let Some((member, bytes)) = lookup_member(prid) {
            if is_png_bytes(&bytes) && bytes.len() <= MAX_RASTER_BYTES {
                src = format!("data:image/png;base64,{}", base64_encode(&bytes));
            } else if is_jpeg_bytes(&bytes) && bytes.len() <= MAX_RASTER_BYTES {
                src = format!("data:image/jpeg;base64,{}", base64_encode(&bytes));
            } else if member.to_ascii_lowercase().ends_with(".svg") && bytes.len() <= MAX_SVG_BYTES
            {
                if let Ok(svg_text) = String::from_utf8(bytes) {
                    svg_data = sanitize_and_validate_svg(&svg_text);
                    src = member;
                }
            }
        }
    }

    if src.is_empty() && svg_data.is_none() {
        return None;
    }

    Some(Block::Image {
        alt,
        src,
        svg_data,
        short_caption: None,
    })
}

fn parse_ooxml_paragraph_blocks(
    p_xml: &str,
    comments: &BTreeMap<String, String>,
    link_rels: &BTreeMap<String, String>,
    image_rels: &BTreeMap<String, String>,
    reader: &ZipReader,
) -> Vec<Block> {
    let mut heading_level: Option<u8> = None;
    let mut is_code_para = false;
    let mut is_quote_para = false;
    if let Some(sp) = p_xml.find("<w:pStyle") {
        if let Some(end) = p_xml[sp..].find('>') {
            let tag = &p_xml[sp..sp + end + 1];
            if let Some(val) = extract_attr(tag, "w:val") {
                if let Some(lvl_str) = val
                    .strip_prefix("Heading")
                    .or_else(|| val.strip_prefix("heading"))
                {
                    if let Ok(lvl) = lvl_str.trim().parse::<u8>() {
                        heading_level = Some(lvl);
                    }
                } else if val.eq_ignore_ascii_case("Code") || val.eq_ignore_ascii_case("Verbatim") {
                    is_code_para = true;
                } else if val.eq_ignore_ascii_case("Quote") {
                    is_quote_para = true;
                }
            }
        }
    }

    let make_text_block = |inlines: Vec<Inline>| -> Option<Block> {
        if inlines.is_empty() {
            return None;
        }
        if let Some(level) = heading_level {
            Some(Block::Heading { level, inlines })
        } else if is_code_para {
            let code: String = inlines.iter().map(Inline::plain_text).collect();
            Some(Block::CodeBlock {
                lang: String::new(),
                code,
            })
        } else if is_quote_para {
            Some(Block::BlockQuote(inlines))
        } else {
            Some(Block::Paragraph(inlines))
        }
    };

    let mut blocks: Vec<Block> = Vec::new();
    let mut inlines: Vec<Inline> = Vec::new();
    let mut pos = 0usize;
    while pos < p_xml.len() {
        let rest = &p_xml[pos..];
        let next_hl = rest.find("<w:hyperlink");
        let next_omath_para = rest.find("<m:oMathPara");
        let next_omath = find_next_element_start(rest, "<m:oMath");
        let next_ins = rest.find("<w:ins");
        let next_del = rest.find("<w:del");
        let next_run = rest.find("<w:r>");
        let next_run_attr = rest.find("<w:r ");
        let next_cmt = rest.find("<w:commentReference");

        let min = [
            next_hl,
            next_omath_para,
            next_omath,
            next_ins,
            next_del,
            next_run,
            next_run_attr,
            next_cmt,
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(rel) = min else { break };
        let abs = pos + rel;

        // Display equation `<m:oMathPara>` -> `Block::MathBlock` (never downgraded to inline `$...$`!)
        if Some(rel) == next_omath_para && is_element_start(&p_xml[abs..], "<m:oMathPara") {
            if let Some(gt_rel) = p_xml[abs..].find('>') {
                let open_end = abs + gt_rel + 1;
                if let Some((_, full_end)) = find_matching_xml_close(p_xml, "m:oMathPara", open_end)
                {
                    let chunk = &p_xml[abs..full_end];
                    let tex = crate::omml::omml_to_latex(chunk);
                    if !tex.is_empty() {
                        if let Some(prev) = make_text_block(std::mem::take(&mut inlines)) {
                            blocks.push(prev);
                        }
                        blocks.push(Block::MathBlock(tex));
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        // Inline equation `<m:oMath>` (not `<m:oMathPara>`) -> `Inline::Math` inside paragraph!
        if Some(rel) == next_omath && is_element_start(&p_xml[abs..], "<m:oMath") {
            if let Some(gt_rel) = p_xml[abs..].find('>') {
                let open_end = abs + gt_rel + 1;
                if let Some((_, full_end)) = find_matching_xml_close(p_xml, "m:oMath", open_end) {
                    let chunk = &p_xml[abs..full_end];
                    let tex = crate::omml::omml_to_latex(chunk);
                    if !tex.is_empty() {
                        inlines.push(Inline::Math(tex));
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_hl {
            if let Some(end) = p_xml[abs..].find("</w:hyperlink>") {
                let chunk = &p_xml[abs..abs + end + "</w:hyperlink>".len()];
                let open_tag = chunk.find('>').map(|g| &chunk[..=g]).unwrap_or(chunk);
                let text = collect_tag_texts(chunk, "w:t");
                if !text.is_empty() {
                    if let Some(rid) = extract_attr(open_tag, "r:id") {
                        if let Some(url) = link_rels.get(&rid) {
                            inlines.push(Inline::Link {
                                text,
                                url: url.clone(),
                            });
                        } else {
                            inlines.push(Inline::Text(text));
                        }
                    } else if let Some(anchor) = extract_attr(open_tag, "w:anchor") {
                        inlines.push(Inline::Link {
                            text,
                            url: format!("#{anchor}"),
                        });
                    } else {
                        inlines.push(Inline::Text(text));
                    }
                }
                pos = abs + end + "</w:hyperlink>".len();
                continue;
            }
        }

        if Some(rel) == next_ins {
            if let Some(end) = p_xml[abs..].find("</w:ins>") {
                let chunk = &p_xml[abs..abs + end + "</w:ins>".len()];
                let text = collect_tag_texts(chunk, "w:t");
                if !text.is_empty() {
                    inlines.push(Inline::CriticInsert(text));
                }
                pos = abs + end + "</w:ins>".len();
                continue;
            }
        }
        if Some(rel) == next_del {
            if let Some(end) = p_xml[abs..].find("</w:del>") {
                let chunk = &p_xml[abs..abs + end + "</w:del>".len()];
                let text = collect_tag_texts(chunk, "w:delText");
                if !text.is_empty() {
                    inlines.push(Inline::CriticDelete(text));
                }
                pos = abs + end + "</w:del>".len();
                continue;
            }
        }
        if Some(rel) == next_cmt {
            if let Some(end) = p_xml[abs..].find('>') {
                let tag = &p_xml[abs..abs + end + 1];
                if let Some(cid) = extract_attr(tag, "w:id") {
                    if let Some(text) = comments.get(&cid) {
                        inlines.push(Inline::CriticComment(text.clone()));
                    }
                }
                pos = abs + end + 1;
                continue;
            }
        }
        if Some(rel) == next_run || Some(rel) == next_run_attr {
            if let Some(end) = p_xml[abs..].find("</w:r>") {
                let chunk = &p_xml[abs..abs + end + "</w:r>".len()];
                if let Some(img_block) = extract_ooxml_drawing_image(chunk, image_rels, reader) {
                    if let Some(prev) = make_text_block(std::mem::take(&mut inlines)) {
                        blocks.push(prev);
                    }
                    blocks.push(img_block);
                }
                if let Some(cmt_pos) = chunk.find("<w:commentReference") {
                    if let Some(gt) = chunk[cmt_pos..].find('>') {
                        let tag = &chunk[cmt_pos..cmt_pos + gt + 1];
                        if let Some(cid) = extract_attr(tag, "w:id") {
                            if let Some(text) = comments.get(&cid) {
                                inlines.push(Inline::CriticComment(text.clone()));
                            }
                        }
                    }
                }
                let text = collect_tag_texts(chunk, "w:t");
                if !text.is_empty() {
                    let rpr = extract_element(chunk, "<w:rPr", "</w:rPr>").unwrap_or("");
                    if rpr.contains(r#"w:val="subscript""#) || rpr.contains("w:val='subscript'") {
                        inlines.push(Inline::Subscript(text));
                    } else if rpr.contains(r#"w:val="superscript""#)
                        || rpr.contains("w:val='superscript'")
                    {
                        inlines.push(Inline::Superscript(text));
                    } else if has_ooxml_bool_prop(rpr, "w:b") {
                        inlines.push(Inline::Bold(text));
                    } else if has_ooxml_bool_prop(rpr, "w:i") {
                        inlines.push(Inline::Italic(text));
                    } else if has_ooxml_bool_prop(rpr, "w:strike") {
                        inlines.push(Inline::Strike(text));
                    } else if rpr.contains("Courier New")
                        || rpr.contains("Consolas")
                        || rpr.contains("JetBrains Mono")
                    {
                        inlines.push(Inline::Code(text));
                    } else {
                        inlines.push(Inline::Text(text));
                    }
                }
                pos = abs + end + "</w:r>".len();
                continue;
            }
        }
        pos = abs + 1;
    }

    // If a display `<m:oMathPara>` was followed ONLY by a parenthesised tag run (e.g. from a
    // tab-stop equation paragraph), fold that `(tag)` cleanly into the preceding `MathBlock`.
    if matches!(blocks.last(), Some(Block::MathBlock(_))) && !inlines.is_empty() {
        let trailing: String = inlines.iter().map(Inline::plain_text).collect();
        let trimmed = trailing.trim();
        if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 3 {
            if let Some(tag) = parse_eq_tag_from_text(trimmed) {
                if let Some(Block::MathBlock(prev_tex)) = blocks.last_mut() {
                    *prev_tex = crate::omml::attach_row_tags_to_latex(prev_tex, &[Some(tag)]);
                }
                inlines.clear();
            }
        }
    }

    if let Some(tail) = make_text_block(inlines) {
        blocks.push(tail);
    }
    blocks
}

fn find_next_element_start(xml: &str, prefix: &str) -> Option<usize> {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find(prefix) {
        let abs = pos + rel;
        if is_element_start(&xml[abs..], prefix) {
            return Some(abs);
        }
        pos = abs + prefix.len();
    }
    None
}

fn parse_ooxml_table(tbl_xml: &str) -> Option<Table> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut all_spans: Vec<Vec<TableCellSpan>> = Vec::new();
    let mut pos = tbl_xml.find('>').map(|g| g + 1).unwrap_or(0);
    while let Some(rel) = tbl_xml[pos..].find("<w:tr") {
        let start = pos + rel;
        if !is_element_start(&tbl_xml[start..], "<w:tr") {
            pos = start + 5;
            continue;
        }
        let Some(gt) = tbl_xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((inner_end, full_end)) = find_matching_xml_close(tbl_xml, "w:tr", open_end) else {
            break;
        };
        let row_xml = &tbl_xml[open_end..inner_end];
        let mut cells = Vec::new();
        let mut spans = Vec::new();
        let mut cpos = 0usize;
        while let Some(crel) = row_xml[cpos..].find("<w:tc") {
            let cstart = cpos + crel;
            if !is_element_start(&row_xml[cstart..], "<w:tc") {
                cpos = cstart + 5;
                continue;
            }
            let Some(cgt) = row_xml[cstart..].find('>') else {
                break;
            };
            let copen = cstart + cgt + 1;
            let Some((cend, cfull)) = find_matching_xml_close(row_xml, "w:tc", copen) else {
                break;
            };
            let cell_xml = &row_xml[copen..cend];
            let mut span = TableCellSpan::default();
            if let Some(tcpr) = extract_element(cell_xml, "<w:tcPr", "</w:tcPr>") {
                if let Some(gs_pos) = tcpr.find("<w:gridSpan") {
                    if let Some(gs_gt) = tcpr[gs_pos..].find('>') {
                        let tag = &tcpr[gs_pos..=gs_pos + gs_gt];
                        if let Some(val) =
                            extract_attr(tag, "w:val").and_then(|v| v.parse::<usize>().ok())
                        {
                            span.col_span = val.max(1);
                        }
                    }
                }
                if let Some(vm_pos) = tcpr.find("<w:vMerge") {
                    if let Some(vm_gt) = tcpr[vm_pos..].find('>') {
                        let tag = &tcpr[vm_pos..=vm_pos + vm_gt];
                        span.v_merge = match extract_attr(tag, "w:val").as_deref() {
                            Some("restart") => VerticalMerge::Restart,
                            _ => VerticalMerge::Continue,
                        };
                    }
                }
            }
            cells.push(collect_tag_texts(cell_xml, "w:t"));
            spans.push(span);
            cpos = cfull;
        }
        if !cells.is_empty() {
            rows.push(cells);
            all_spans.push(spans);
        }
        pos = full_end;
    }
    if rows.is_empty() {
        return None;
    }
    let headers = rows.remove(0);
    let header_spans = if all_spans.is_empty() {
        Vec::new()
    } else {
        all_spans.remove(0)
    };
    Some(Table {
        headers,
        rows,
        caption: None,
        short_caption: None,
        header_spans,
        row_spans: all_spans,
        super_headers: Vec::new(),
    })
}

fn collect_tag_texts(xml: &str, tag: &str) -> String {
    let mut out = String::new();
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        if !is_element_start(&xml[start..], &open_prefix) {
            pos = start + open_prefix.len();
            continue;
        }
        let Some(gt) = xml[start..].find('>') else {
            break;
        };
        if xml.as_bytes().get(start + gt - 1) == Some(&b'/') {
            pos = start + gt + 1;
            continue;
        }
        let text_start = start + gt + 1;
        let Some(end_rel) = xml[text_start..].find(&close_tag) else {
            break;
        };
        out.push_str(&xml_unescape(&xml[text_start..text_start + end_rel]));
        pos = text_start + end_rel + close_tag.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::error::HeyHoError;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d =
            std::env::temp_dir().join(format!("heyho_docx_{tag}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn docx_roundtrip_booktabs_svg_track_changes_and_page_numbering() {
        let md = concat!(
            "<!-- section:page-number none -->\n\n",
            "# Title Page\n\nCover text.\n\n",
            "<!-- section:page-number roman start=1 -->\n\n",
            "## Abstract\n\nHello **bold** {++inserted++}{--deleted--}{>>Note 1<<}.\n\n",
            "![Vector Chart](data:image/svg+xml;utf8,<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"50\"></svg>)\n\n",
            "<!-- section:landscape page-number=arabic start=1 -->\n\n",
            "| Metric | Value |\n| --- | --- |\n| F1 | 0.96 |\n"
        );
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();

        assert!(doc_xml.contains(r#"<w:tblW w:w="12960" w:type="dxa"/>"#));
        assert!(doc_xml.contains("<w:tblGrid>"));
        assert!(doc_xml.contains("<w:tblHeader/>"));
        assert!(doc_xml.contains("<w:cantSplit/>"));
        assert!(doc_xml.contains(r#"w:orient="landscape""#));
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="lowerRoman" w:start="1"/>"#));
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="decimal" w:start="1"/>"#));
        assert!(doc_xml.contains("<w:titlePg/>"));
        assert!(doc_xml.contains("asvg:svgBlip"));
        assert!(doc_xml.contains("<w:ins "));
        assert!(doc_xml.contains("<w:del "));
        assert!(zr.get("word/comments.xml").is_some());
        assert!(zr.get("word/media/image1.svg").is_some());

        let imported = import_docx_bytes(&bytes).unwrap();
        assert_eq!(imported.table_count(), 1);
        let roundtrip_md = render_markdown(&imported);
        assert!(roundtrip_md.contains("{++inserted++}"));
        assert!(roundtrip_md.contains("{--deleted--}"));
        assert!(roundtrip_md.contains("{>>Note 1<<}"));
        assert!(roundtrip_md.contains("page-number roman start=1"));
        assert!(roundtrip_md.contains("landscape"));
    }

    #[test]
    fn docx_supports_arbitrary_roman_start_and_upper_letter_formats() {
        let md = "<!-- section:page-number roman start=14 -->\n\n# Front\n\nText.\n\n<!-- section:page-number Roman start=42 -->\n\n# Part XLII\n\nMore.\n\n<!-- section:page-number Alph start=3 -->\n\n# Appendix C\n\nEnd.\n";
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="lowerRoman" w:start="14"/>"#));
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="upperRoman" w:start="42"/>"#));
        assert!(doc_xml.contains(r#"<w:pgNumType w:fmt="upperLetter" w:start="3"/>"#));
    }

    #[test]
    fn docx_emits_clickable_hyperlinks_bookmarks_and_roundtrips_urls() {
        let md = concat!(
            "# Methods {#sec_methods}\n\n",
            "Read [Hey-Ho Docs](https://example.org/docs?a=1&b=2), ",
            "jump to [Methods](#sec_methods), visit <https://rust-lang.org>, ",
            "check https://doi.org/10.1000/xyz, ",
            "and block [Unsafe](javascript:alert(1)).\n"
        );
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        let rels_xml = zr.read_text("word/_rels/document.xml.rels").unwrap();

        assert!(doc_xml.contains(r#"<w:bookmarkStart w:id="1" w:name="sec_methods"/>"#));
        assert!(doc_xml.contains(r#"<w:hyperlink w:anchor="sec_methods" w:history="1">"#));
        assert!(doc_xml.contains(r#"<w:hyperlink r:id="rId10" w:history="1">"#));
        assert!(rels_xml
            .contains(r#"Target="https://example.org/docs?a=1&amp;b=2" TargetMode="External""#));
        assert!(rels_xml.contains(r#"Target="https://rust-lang.org" TargetMode="External""#));
        assert!(rels_xml.contains(r#"Target="https://doi.org/10.1000/xyz" TargetMode="External""#));
        assert!(!doc_xml.contains("javascript:"));
        assert!(!rels_xml.contains("javascript:"));

        let rt = import_docx_to_markdown(&bytes).unwrap();
        assert!(rt.contains("[Hey-Ho Docs](https://example.org/docs?a=1&b=2)"));
        assert!(rt.contains("[Methods](#sec_methods)"));
        assert!(rt.contains("[https://rust-lang.org](https://rust-lang.org)"));
    }

    #[test]
    fn docx_emits_native_omml_and_10pt_code_blocks() {
        let md = "Inline math $\\frac{1}{2}$ and code:\n\n```rust\nfn main() {}\n```\n";
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        assert!(doc_xml.contains("<m:oMath"));
        assert!(doc_xml.contains("<m:f>"));
        assert!(doc_xml.contains(r#"<w:sz w:val="20"/>"#));
        let rt = import_docx_to_markdown(&bytes).unwrap();
        assert!(rt.contains("\\frac{1}{2}"));
    }

    #[test]
    fn docx_blocks_svg_lfi_sanitizes_xss_and_embeds_jailed_png_jpeg() {
        let root = unique_tmp_dir("cb04");
        let outside = unique_tmp_dir("outside");
        let secret_file = outside.join("secret.svg");
        fs::write(&secret_file, "<svg><text>TOP_SECRET_LEAK</text></svg>").unwrap();

        // 1. Without base_dir, even a valid local path MUST NOT be read!
        let md_no_root = format!("![Leak]({})", secret_file.display());
        let b1 = markdown_to_docx_bytes(&md_no_root, &DocxOptions::default()).unwrap();
        let zr1 = ZipReader::from_bytes(&b1).unwrap();
        let svg1 = zr1.read_text("word/media/image1.svg").unwrap();
        assert!(!svg1.contains("TOP_SECRET_LEAK"));
        validate_well_formed_xml(&svg1).unwrap();

        // 2. With base_dir, symlink escaping root & path traversal MUST be blocked!
        #[cfg(unix)]
        {
            let link = root.join("escape.svg");
            std::os::unix::fs::symlink(&secret_file, &link).unwrap();
            let opts = DocxOptions::default().with_base_dir(&root);
            let b2 = markdown_to_docx_bytes(
                "![Sym](escape.svg)\n\n![Trav](../outside/secret.svg)",
                &opts,
            )
            .unwrap();
            let zr2 = ZipReader::from_bytes(&b2).unwrap();
            for entry in zr2.entries() {
                if entry.name.ends_with(".svg") {
                    let s = std::str::from_utf8(&entry.data).unwrap();
                    assert!(!s.contains("TOP_SECRET_LEAK"));
                    validate_well_formed_xml(s).unwrap();
                }
            }
        }

        // 3. XSS / <script> / <foreignObject> / onload / javascript: stripped, corrupt XML falls back
        let xss_svg = r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>evil()</script><foreignObject><div>bad</div></foreignObject><a href="javascript:alert(2)"><rect width="10" height="10"/></a></svg>"#;
        let clean = sanitize_and_validate_svg(xss_svg).unwrap();
        assert!(!clean.contains("<script"));
        assert!(!clean.contains("foreignObject"));
        assert!(!clean.contains("onload"));
        assert!(!clean.contains("javascript:"));
        validate_well_formed_xml(&clean).unwrap();
        assert!(sanitize_and_validate_svg("<svg><broken>").is_none());

        // 4. Real local PNG & JPEG inside base_dir embedded natively
        fs::write(root.join("fig1.png"), FALLBACK_PNG_1X1).unwrap();
        let minimal_jpg = [
            0xFFu8, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0xFF, 0xD9,
        ];
        fs::write(root.join("fig2.jpg"), minimal_jpg).unwrap();
        let opts = DocxOptions::default().with_base_dir(&root);
        let b3 = markdown_to_docx_bytes("![Fig 1](fig1.png)\n\n![Fig 2](fig2.jpg)", &opts).unwrap();
        let zr3 = ZipReader::from_bytes(&b3).unwrap();
        assert!(zr3.get("word/media/image1.png").is_some());
        assert!(zr3.get("word/media/image1.svg").is_none());
        assert!(zr3.get("word/media/image2.jpg").is_some());
        let ct = zr3.read_text("[Content_Types].xml").unwrap();
        assert!(ct.contains(r#"Extension="jpg" ContentType="image/jpeg""#));
        crate::validate_xml_archive_bytes(&b3).unwrap();

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn docx_import_preserves_paragraph_text_with_inline_sectpr_and_respects_b_val_zero() {
        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
  <w:p><w:pPr><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:pPr><w:r><w:rPr><w:b w:val="0"/></w:rPr><w:t>Keep this text!</w:t></w:r></w:p>
  <w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr>
</w:body>
</w:document>"#;
        let mut zip = ZipWriter::new();
        zip.add_deflated("word/document.xml", doc_xml.as_bytes())
            .unwrap();
        let bytes = zip.finish().unwrap();
        let imported = import_docx_bytes(&bytes).unwrap();
        let md = render_markdown(&imported);
        assert!(md.contains("Keep this text!"));
        assert!(!md.contains("**Keep this text!**"));
    }

    #[test]
    fn docx_emits_prepopulated_dot_leader_toc_lof_lot_with_short_headings() {
        let doc = Document {
            title: "Chapter 4 Evaluation".into(),
            author: "Test Author".into(),
            date: String::new(),
            metadata: BTreeMap::new(),
            blocks: vec![
                Block::TocField(TocFieldKind::TableOfContents),
                Block::TocField(TocFieldKind::ListOfFigures),
                Block::TocField(TocFieldKind::ListOfTables),
                Block::Heading {
                    level: 1,
                    inlines: vec![Inline::Text("Chapter 4: Results".into())],
                },
                Block::Heading {
                    level: 2,
                    inlines: vec![Inline::Text("4.1 Precision-Recall Benchmarks".into())],
                },
                Block::Image {
                    alt: "Pipeline architecture overview. This second descriptive sentence explains all 12 stages in exhaustive multi-sentence detail and must NEVER appear in the List of Figures.".into(),
                    src: "fig1.svg".into(),
                    svg_data: Some(
                        r#"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="50"></svg>"#
                            .into(),
                    ),
                    short_caption: Some("Pipeline architecture overview.".into()),
                },
                Block::Table(Table {
                    headers: vec!["Caller".into(), "F1".into()],
                    rows: vec![vec!["Ensemble".into(), "0.95 ± 0.01".into()]],
                    caption: Some(
                        "Stratified caller accuracy. Additional explanatory footnote detail that must not pollute the List of Tables."
                            .into(),
                    ),
                    short_caption: None, // must derive concise first sentence automatically!
                    ..Table::default()
                }),
            ],
        };

        let bytes = export_docx_bytes(&doc, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&bytes).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        let settings_xml = zr.read_text("word/settings.xml").unwrap();

        // Genuine Word OOXML TOC + zero-reset PAGEREF-anchored LOF/LOT + auto-update setting
        assert!(settings_xml.contains(r#"<w:updateFields w:val="true"/>"#));
        assert!(doc_xml.contains(r#"TOC \o &quot;1-3&quot;"#));
        assert!(
            !doc_xml.contains(r#"TOC \f F"#),
            "LOF must never use self-resetting TOC \\f F"
        );
        assert!(
            !doc_xml.contains(r#"TOC \f T"#),
            "LOT must never use self-resetting TOC \\f T"
        );
        assert!(doc_xml.contains(r#"PAGEREF _Fig_1 \h"#));
        assert!(doc_xml.contains(r#"PAGEREF _Tbl_1 \h"#));

        // Immediately visible pre-populated right-aligned dot-leader tabs
        assert!(doc_xml.contains(r#"<w:tab w:val="right" w:leader="dot" w:pos="9360"/>"#));
        assert!(doc_xml.contains("Chapter 4: Results"));
        assert!(doc_xml.contains("4.1 Precision-Recall Benchmarks"));
        assert!(doc_xml.contains("Figure 1: "));
        assert!(doc_xml.contains("Pipeline architecture overview."));
        assert!(doc_xml.contains("Table 1: "));
        assert!(doc_xml.contains("Stratified caller accuracy."));

        // Ensure TC fields and LOF/LOT entries use ONLY short headings, NEVER the 2nd sentence!
        let tc_fig_pos = doc_xml.find(r#"TC "Figure 1:"#).unwrap();
        let tc_fig_end = tc_fig_pos + doc_xml[tc_fig_pos..].find("</w:instrText>").unwrap();
        assert!(!doc_xml[tc_fig_pos..tc_fig_end].contains("exhaustive multi-sentence"));

        let tc_tbl_pos = doc_xml.find(r#"TC "Table 1:"#).unwrap();
        let tc_tbl_end = tc_tbl_pos + doc_xml[tc_tbl_pos..].find("</w:instrText>").unwrap();
        assert!(!doc_xml[tc_tbl_pos..tc_tbl_end].contains("pollute the List of Tables"));
    }

    #[test]
    fn docx_emits_and_roundtrips_gridspan_vmerge_superheaders_without_minification() {
        let tbl = Table {
            super_headers: vec![(
                vec!["Caller".into(), "Deletions".into(), "Duplications".into()],
                vec![
                    TableCellSpan {
                        col_span: 1,
                        v_merge: VerticalMerge::Restart,
                        ..TableCellSpan::default()
                    },
                    TableCellSpan {
                        col_span: 2,
                        v_merge: VerticalMerge::None,
                        ..TableCellSpan::default()
                    },
                    TableCellSpan {
                        col_span: 2,
                        v_merge: VerticalMerge::None,
                        ..TableCellSpan::default()
                    },
                ],
            )],
            headers: vec![
                String::new(),
                "Recall".into(),
                "Precision".into(),
                "Recall".into(),
                "Precision".into(),
            ],
            header_spans: vec![
                TableCellSpan {
                    col_span: 1,
                    v_merge: VerticalMerge::Continue,
                    ..TableCellSpan::default()
                },
                TableCellSpan::default(),
                TableCellSpan::default(),
                TableCellSpan::default(),
                TableCellSpan::default(),
            ],
            rows: vec![
                vec![
                    "Ensemble".into(),
                    "0.94 ± 0.01".into(),
                    "≥ 0.92".into(),
                    "0.89 × 10⁻¹".into(),
                    "≤ 0.05†".into(),
                ],
                vec![
                    String::new(),
                    "0.95".into(),
                    "0.93".into(),
                    "0.90‡".into(),
                    "§ 4.2".into(),
                ],
            ],
            row_spans: vec![
                vec![
                    TableCellSpan {
                        col_span: 1,
                        v_merge: VerticalMerge::Restart,
                        ..TableCellSpan::default()
                    },
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                ],
                vec![
                    TableCellSpan {
                        col_span: 1,
                        v_merge: VerticalMerge::Continue,
                        ..TableCellSpan::default()
                    },
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                    TableCellSpan::default(),
                ],
            ],
            caption: Some("Complex Booktabs summary.".into()),
            short_caption: Some("Complex Booktabs summary.".into()),
        };

        let doc = Document {
            title: "Complex Tables".into(),
            blocks: vec![Block::Table(tbl)],
            ..Document::default()
        };
        let bytes = export_docx_bytes(&doc, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&bytes).unwrap();

        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let doc_xml = zr.read_text("word/document.xml").unwrap();
        assert!(doc_xml.contains(r#"<w:gridSpan w:val="2"/>"#));
        assert!(doc_xml.contains(r#"<w:vMerge w:val="restart"/>"#));
        assert!(doc_xml.contains("<w:vMerge/>"));
        // Adaptive 8.5 pt (sz=17) readable Booktabs cells with zero minification (< 7.5 pt)
        assert!(doc_xml.contains(r#"<w:sz w:val="17"/><w:szCs w:val="17"/>"#));
        assert!(doc_xml.contains("0.94 ± 0.01"));
        assert!(doc_xml.contains("≥ 0.92"));
        assert!(doc_xml.contains("≤ 0.05†"));
        assert!(doc_xml.contains("0.90‡"));
        assert!(doc_xml.contains("§ 4.2"));

        // Verify importer roundtrips gridSpan and vMerge cleanly
        let imported = import_docx_bytes(&bytes).unwrap();
        let t = imported
            .blocks
            .iter()
            .find_map(|b| match b {
                Block::Table(t) => Some(t),
                _ => None,
            })
            .unwrap();
        assert_eq!(t.header_spans[0].v_merge, VerticalMerge::Restart);
        assert_eq!(t.header_spans[1].col_span, 2);
        assert_eq!(t.row_spans[0][0].v_merge, VerticalMerge::Continue);
    }

    #[test]
    fn docx_roundtrip_inline_display_multiline_omml_and_equation_numbers() {
        let doc = Document {
            title: "Bidirectional OMML Parity".into(),
            blocks: vec![
                Block::Paragraph(vec![
                    Inline::Text("Inline ".into()),
                    Inline::Math(r"E = mc^2".into()),
                    Inline::Text(" and ".into()),
                    Inline::Math(r"\frac{a}{b}".into()),
                    Inline::Text(".".into()),
                ]),
                Block::MathBlock(r"x^2 + y^2 = r^2".into()),
                Block::MathBlock("\\begin{equation}\nF = ma \\tag{4.1}\n\\end{equation}".into()),
                Block::MathBlock(
                    "\\begin{align}\na &= b + c \\tag{4.2} \\\\\nd &= e + f \\nonumber \\\\\ng &= h + i\n\\end{align}"
                        .into(),
                ),
                Block::MathBlock(
                    "\\begin{align*}\nf(x) &= \\begin{cases} x^2 & x \\ge 0 \\\\ -x & x < 0 \\end{cases} \\\\\nM &= \\begin{bmatrix} 1 & 0 \\\\ 0 & 1 \\end{bmatrix}\n\\end{align*}"
                        .into(),
                ),
                Block::MathBlock(
                    "\\begin{equation}\n\\begin{split}\nL &= a + b \\\\\n  &= c + d\n\\end{split}\n\\end{equation}"
                        .into(),
                ),
                Block::MathBlock(
                    "\\begin{gather}\np = 1 \\\\\nq = 2\n\\end{gather}".into(),
                ),
                Block::MathBlock(
                    "\\begin{multline}\nx_1 + x_2 \\\\\n+ x_3 + x_4\n\\end{multline}".into(),
                ),
            ],
            ..Document::default()
        };

        let bytes1 = export_docx_bytes(&doc, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&bytes1).unwrap();
        let xml1 = ZipReader::from_bytes(&bytes1)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();

        // Inline equations emit `<m:oMath>` directly (no `<m:oMathPara>`), display emit `<m:oMathPara>`
        assert_eq!(xml1.matches("</m:oMathPara>").count(), 7);
        assert_eq!(xml1.matches("<m:eqArr>").count(), 5);
        assert_eq!(xml1.matches("<m:aln/>").count(), 7); // 3 (align) + 2 (align*) + 2 (split)
                                                         // Right-aligned equation tags inside 2-column borderless layout tables
        assert!(xml1.contains(r#"<w:tblDescription w:val="heyho-equation-layout"/>"#));
        let settings_xml = ZipReader::from_bytes(&bytes1)
            .unwrap()
            .read_text("word/settings.xml")
            .unwrap();
        assert!(settings_xml.contains("<m:mathPr>"));
        assert!(settings_xml.contains(r#"<m:mathFont m:val="Cambria Math"/>"#));
        assert!(xml1.contains("(4.1)"));
        assert!(xml1.contains("(4.2)"));
        assert!(xml1.contains("(1)")); // auto-numbered 3rd row of align
        assert!(xml1.contains("(2)")); // auto-numbered equation+split
        assert!(xml1.contains("(3)")); // gather row 1
        assert!(xml1.contains("(4)")); // gather row 2
        assert!(xml1.contains("(5)")); // multline

        // Import DOCX 1 -> Document: must preserve inline vs display & NEVER emit bogus Block::Table!
        let imported1 = import_docx_bytes(&bytes1).unwrap();
        assert_eq!(imported1.table_count(), 0);
        assert_eq!(imported1.blocks.len(), 8);

        match &imported1.blocks[0] {
            Block::Paragraph(inls) => {
                let maths: Vec<&str> = inls
                    .iter()
                    .filter_map(|i| match i {
                        Inline::Math(m) => Some(m.as_str()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(maths, vec!["E=mc^{2}", "\\frac{a}{b}"]);
            }
            other => panic!("expected Paragraph with inline math, got {other:?}"),
        }

        let math_blocks: Vec<&str> = imported1
            .blocks
            .iter()
            .skip(1)
            .map(|b| match b {
                Block::MathBlock(m) => m.as_str(),
                other => panic!("expected Block::MathBlock, got {other:?}"),
            })
            .collect();
        assert_eq!(math_blocks.len(), 7);
        assert_eq!(math_blocks[0], "x^{2}+y^{2}=r^{2}");
        assert_eq!(math_blocks[1], "F=ma \\tag{4.1}");
        assert!(math_blocks[2].starts_with("\\begin{aligned}"));
        assert!(math_blocks[2].contains("\\tag{4.2}"));
        assert!(math_blocks[2].contains("\\tag{1}"));
        assert!(math_blocks[3].contains("\\begin{cases}"));
        assert!(math_blocks[3].contains("\\begin{bmatrix}"));
        assert!(math_blocks[4].contains("\\begin{aligned}") && math_blocks[4].contains("\\tag{2}"));
        assert!(math_blocks[5].contains("\\tag{3}") && math_blocks[5].contains("\\tag{4}"));
        assert!(math_blocks[6].contains("\\tag{5}"));

        // Re-export imported Document -> DOCX 2 -> re-import and verify full idempotence!
        let bytes2 = export_docx_bytes(&imported1, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&bytes2).unwrap();
        let xml2 = ZipReader::from_bytes(&bytes2)
            .unwrap()
            .read_text("word/document.xml")
            .unwrap();
        assert_eq!(xml2.matches("</m:oMathPara>").count(), 7);
        assert_eq!(xml2.matches("<m:eqArr>").count(), 5);
        assert_eq!(xml2.matches("<m:aln/>").count(), 7);
        assert!(xml2.contains("(4.1)"));
        assert!(xml2.contains("(4.2)"));
        assert!(xml2.contains("(5)"));

        let imported2 = import_docx_bytes(&bytes2).unwrap();
        assert_eq!(imported1.blocks, imported2.blocks);
    }

    #[test]
    fn rt1_svg_sanitizer_blocks_namespaced_script_smil_and_unsafe_uris() {
        // Red-Team #14: Namespace-prefixed `<svg:script>`, SMIL `<set>`/`<animate>`/
        // `<animateTransform>`/`<animateMotion>`/`<handler>`, and unsafe URIs in
        // `href`/`xlink:href`/`to`/`values`/`from`/`by` must ALL be stripped cleanly.
        let evil_svg = concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">"#,
            r#"<svg:script>alert('xss1')</svg:script>"#,
            r#"<SVG:SCRIPT data-x=">">alert('xss2')</SVG:SCRIPT>"#,
            r#"<set attributeName="href" to="javascript:alert(1)"/>"#,
            r#"<svg:animate attributeName="xlink:href" values="ok;javascript:alert(2)"/>"#,
            r#"<animateTransform attributeName="transform" type="rotate" from="0" to="360"/>"#,
            r#"<s:animateMotion path="M0,0 L10,10"></s:animateMotion>"#,
            r#"<svg:handler ev:event="load">alert(3)</svg:handler>"#,
            r#"<a xlink:href="javascript:alert(4)" href="data:text/html,<script>alert(5)</script>" to="vbscript:msgbox(1)" values="a;data:text/html,boom" from="javascript:void(0)" by="vbscript:evil"><rect width="10" height="10"/></a>"#,
            r#"</svg>"#
        );

        let clean = sanitize_and_validate_svg(evil_svg)
            .expect("sanitized SVG should remain valid after stripping active payloads");
        let lower = clean.to_ascii_lowercase();
        for forbidden in [
            "script",
            "alert",
            "<set",
            "<svg:set",
            "<animate",
            "<svg:animate",
            "animatetransform",
            "animatemotion",
            "handler",
            "javascript:",
            "vbscript:",
            "data:text/html",
        ] {
            assert!(
                !lower.contains(forbidden),
                "forbidden payload '{forbidden}' survived SVG sanitization:\n{clean}"
            );
        }
        assert!(clean.contains(r#"<rect width="10" height="10"/>"#));
    }

    #[test]
    fn rt1_import_docx_rejects_doctype_and_entity_across_all_xml_and_rels() {
        // Red-Team #17: `import_docx_bytes` must fail closed with SecurityViolation on any
        // `<!DOCTYPE` or `<!ENTITY` (case-insensitive) in ANY `.xml` or `.rels` archive member.
        let clean_doc = Document {
            title: "Safe Doc".into(),
            blocks: vec![Block::Paragraph(vec![Inline::Text("Hello".into())])],
            ..Document::default()
        };
        let clean_bytes = export_docx_bytes(&clean_doc, &DocxOptions::default()).unwrap();
        let clean_reader = ZipReader::from_bytes(&clean_bytes).unwrap();

        let cases = [
            (
                "word/document.xml",
                r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>"#,
            ),
            (
                "word/comments.xml",
                r#"<?xml version="1.0"?><!doctype comments><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#,
            ),
            (
                "word/_rels/document.xml.rels",
                r#"<?xml version="1.0"?><!ENTITY evil "boom"><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#,
            ),
            (
                "docProps/core.xml",
                r#"<?xml version="1.0"?><!DoCtYpE core><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"/>"#,
            ),
            (
                "[Content_Types].xml",
                r#"<?xml version="1.0"?><!entity x "y"><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
            ),
        ];

        for (target_member, evil_xml) in cases {
            let mut zw = ZipWriter::new();
            let mut replaced = false;
            for entry in clean_reader.entries() {
                if entry.name == target_member {
                    zw.add_deflated(&entry.name, evil_xml.as_bytes()).unwrap();
                    replaced = true;
                } else {
                    zw.add_deflated(&entry.name, &entry.data).unwrap();
                }
            }
            if !replaced {
                zw.add_deflated(target_member, evil_xml.as_bytes()).unwrap();
            }
            let evil_bytes = zw.finish().unwrap();
            let err = import_docx_bytes(&evil_bytes).unwrap_err();
            assert!(
                matches!(err, HeyHoError::SecurityViolation(_)),
                "expected SecurityViolation for XXE/DTD in '{target_member}', got {err:?}"
            );
        }
    }

    #[test]
    fn rt2_svg_sanitizer_blocks_style_smil_css_escapes_double_entities_and_external_refs() {
        let hostile_svg = concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" xmlns:ev="http://www.w3.org/2001/xml-events" xmlns:xlink="http://www.w3.org/1999/xlink">"#,
            r#"<style>@import url("https://evil.example/a.css");</style>"#,
            r#"<svg:style>rect { fill: url(https://evil.example/leak); }</svg:style>"#,
            r##"<ev:listener event="load" handler="#h"/>"##,
            r#"<svg:animateColor attributeName="fill" from="red" to="blue"/>"#,
            r#"<svg:discard begin="0s"/>"#,
            r#"<a href="&amp;#x6a;avascript:alert(1)" xlink:href="data:image/svg+xml;base64,PHN2Zz4="><rect id="keep1" fill="url(#grad1)" width="10" height="10"/></a>"#,
            r#"<rect style="width: ex/*c*/\70 ression(alert(2)); background: \75\72\6c(https://evil.example/bg); background-image: -webkit-image-set(url(https://evil.example/i) 1x); @\69 mport 'x';" fill="url(https://evil.example/f.svg#g)" width="5" height="5"/>"#,
            r#"<use xlink:href="https://evil.example/sprite.svg#icon"/>"#,
            r##"<svg:use href="#keep1"/>"##,
            r#"<image xlink:href="https://evil.example/tracker.png" width="10" height="10"/>"#,
            r#"<svg:feImage href="http://127.0.0.1/ssrf.svg"/>"#,
            r#"</svg>"#
        );

        let clean = sanitize_and_validate_svg(hostile_svg)
            .expect("sanitized SVG should remain well-formed");
        let lower = clean.to_ascii_lowercase();
        for forbidden in [
            "<style",
            "<svg:style",
            "listener",
            "animatecolor",
            "discard",
            "javascript:",
            "data:image/svg+xml",
            "expression",
            "@import",
            "image-set",
            "evil.example",
            "127.0.0.1",
        ] {
            assert!(
                !lower.contains(forbidden),
                "forbidden payload '{forbidden}' survived SVG sanitization:\n{clean}"
            );
        }
        // Legitimate internal references MUST survive intact
        assert!(
            clean.contains(r#"fill="url(#grad1)""#),
            "internal url(#grad1) was lost:\n{clean}"
        );
        assert!(
            clean.contains(r##"href="#keep1""##),
            "internal <use href=\"#keep1\"> was lost:\n{clean}"
        );
    }

    #[test]
    fn rt3_docx_svg_sanitizer_blocks_html5_entities_xhtml_foreign_ns_and_css_funcs() {
        let hostile_svg = concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml" xmlns:xlink="http://www.w3.org/1999/xlink" xml:base="https://evil.test/base/">"#,
            r#"<h:body background="https://evil.test/track.png"><h:img srcset="https://evil.test/s.png 2x"/></h:body>"#,
            r#"<body xmlns="http://www.w3.org/1999/xhtml" background="https://evil.test/b2.png">x</body>"#,
            r#"<h:html manifest="https://evil.test/app.manifest"><h:head profile="https://evil.test/p"/></h:html>"#,
            r#"<g xml:base="https://evil.test/g/" manifest="x" profile="y" srcset="z" poster="p" ping="https://evil.test/ping">"#,
            r#"<a href="java&tab;script&colon;alert(1)" xlink:href="java&newline;script&colon;alert(2)" ping="https://evil.test/p"><rect id="ok" width="10" height="10" fill="url(#grad1)"/></a>"#,
            r#"<a href="data:application/xhtml+xml,&lt;html/&gt;"><rect width="5" height="5"/></a>"#,
            r#"<a href="data:text/xml,&lt;x/&gt;"><rect width="5" height="5"/></a>"#,
            r#"<rect fill="src(https://evil.test/s.svg#g)" stroke="image(https://evil.test/i.png)" style="background: cross-fade(url(https://evil.test/c.png), white);" width="10" height="10"/>"#,
            r#"</g></svg>"#
        );

        let clean = sanitize_and_validate_svg(hostile_svg)
            .expect("sanitized SVG should remain well-formed");
        let lower = clean.to_ascii_lowercase();
        for forbidden in [
            "h:body",
            "<body",
            "h:img",
            "h:html",
            "xml:base",
            "manifest=",
            "profile=",
            "srcset=",
            "poster=",
            "ping=",
            "evil.test",
            "javascript",
            "&colon;",
            "application/xhtml",
            "data:text/xml",
            "src(",
            "image(",
            "cross-fade(",
        ] {
            assert!(
                !lower.contains(forbidden),
                "forbidden H3 payload '{forbidden}' leaked into DOCX SVG:\n{clean}"
            );
        }
        assert!(clean.contains(r#"fill="url(#grad1)""#));
    }
}
