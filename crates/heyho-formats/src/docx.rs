//! Pure-Rust Native OOXML `.docx` Exporter & Importer.
//!
//! Features:
//! - Valid ECMA-376 WordprocessingML ZIP (`[Content_Types].xml`, `_rels/.rels`,
//!   `word/document.xml`, `word/styles.xml`, `word/numbering.xml`, `word/settings.xml`,
//!   `word/footer1.xml`, `word/comments.xml`, `docProps/core.xml`, `docProps/app.xml`).
//! - Booktabs tables with explicit DXA `<w:tblW>`, `<w:tblGrid>`, `<w:tblHeader/>`, `<w:cantSplit/>`,
//!   captions, and `TC \f T` List of Tables fields.
//! - Mid-document Portrait <-> Landscape section breaks.
//! - Per-section page numbering & renumbering (`<w:pgNumType w:fmt="..." w:start="..."/>` + `<w:titlePg/>`).
//! - Jailed local PNG/JPEG/SVG embedding (`safe_join` inside optional `base_dir`, blocking symlink LFI),
//!   SVG XSS sanitization + XML validation, `<asvg:svgBlip>`, and `TC \f F` List of Figures fields.
//! - Track Changes (`<w:ins>` / `<w:del>`) and Comments (`word/comments.xml`).
//! - Depth-aware round-trip `.docx` importer preserving headings, paragraphs with inline `<w:sectPr>`,
//!   tables, Track Changes, comments, landscape sections, and page numbering directives.

use crate::find_matching_xml_close;
use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TocFieldKind,
};
use crate::markdown::{parse_markdown, render_markdown};
use heyho_core::error::Result;
use heyho_core::fs_safe::safe_join;
use heyho_core::xml::{extract_attr, validate_well_formed_xml, xml_escape, xml_unescape};
use heyho_core::zip::{ZipReader, ZipWriter};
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
    SvgWithPngFallback { svg_xml: String },
    Png { bytes: Vec<u8> },
    Jpeg { bytes: Vec<u8> },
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
/// - strips `<!DOCTYPE ...>`, `<script>`, `<foreignObject>`, `<iframe>`, `<object>`, `<embed>`,
/// - strips `on*=` event-handler attributes and `javascript:`/`vbscript:`/`file:`/`data:text/html` hrefs,
/// - verifies `<svg` root presence and well-formed XML via `validate_well_formed_xml`.
#[must_use]
pub fn sanitize_and_validate_svg(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_SVG_BYTES {
        return None;
    }
    let clean_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw).trim();
    let upper = clean_bom.to_ascii_uppercase();
    if upper.contains("<!ENTITY") {
        return None;
    }
    let mut s = strip_doctype_decls(clean_bom);
    for tag in [
        "script",
        "foreignObject",
        "iframe",
        "object",
        "embed",
        "applet",
    ] {
        s = strip_xml_element_ci(&s, tag);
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

fn strip_xml_element_ci(input: &str, tag: &str) -> String {
    let lower_tag = tag.to_ascii_lowercase();
    let open_needle = format!("<{lower_tag}");
    let close_needle = format!("</{lower_tag}>");
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while let Some(rel) = lower[pos..].find(&open_needle) {
        let start = pos + rel;
        let after_name = start + open_needle.len();
        if !matches!(
            bytes.get(after_name),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            out.push_str(&input[pos..after_name]);
            pos = after_name;
            continue;
        }
        out.push_str(&input[pos..start]);
        let Some(gt_rel) = input[start..].find('>') else {
            return out;
        };
        let gt_abs = start + gt_rel;
        if bytes.get(gt_abs.saturating_sub(1)) == Some(&b'/') {
            pos = gt_abs + 1;
            continue;
        }
        if let Some(close_rel) = lower[gt_abs + 1..].find(&close_needle) {
            pos = gt_abs + 1 + close_rel + close_needle.len();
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
        let is_event_handler = lower_name.starts_with("on") && lower_name.len() > 2;
        let is_dangerous_url = matches!(lower_name.as_str(), "href" | "xlink:href" | "src")
            && is_unsafe_svg_uri(val_raw);
        let is_dangerous_style = lower_name == "style" && is_unsafe_svg_uri(val_raw);

        if !is_event_handler && !is_dangerous_url && !is_dangerous_style {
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

fn is_unsafe_svg_uri(val: &str) -> bool {
    let decoded = xml_unescape(val);
    let compact: String = decoded
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.starts_with("data:text/html")
        || compact.starts_with("file:")
}

/// Resolves an image block strictly within `base_dir` (never escaping `base_dir`, never
/// following symlinks outside `base_dir`, and never reading the filesystem when `base_dir` is `None`).
fn resolve_media_asset(
    alt: &str,
    src: &str,
    svg_data: Option<&str>,
    base_dir: Option<&Path>,
    idx: usize,
    next_rid: &mut usize,
) -> MediaAsset {
    if let Some(raw_svg) = svg_data {
        let valid_svg =
            sanitize_and_validate_svg(raw_svg).unwrap_or_else(|| placeholder_svg(alt));
        return make_svg_asset(idx, next_rid, valid_svg);
    }

    if let Some(root) = base_dir {
        let trimmed = src.trim();
        let lower_src = trimmed.to_ascii_lowercase();
        if !trimmed.is_empty()
            && !lower_src.starts_with("http://")
            && !lower_src.starts_with("https://")
            && !lower_src.starts_with("data:")
        {
            if let Some(asset) = try_load_jailed_local_asset(root, trimmed, alt, idx, next_rid) {
                return asset;
            }
        }
    }

    make_svg_asset(idx, next_rid, placeholder_svg(alt))
}

fn try_load_jailed_local_asset(
    root: &Path,
    rel_src: &str,
    alt: &str,
    idx: usize,
    next_rid: &mut usize,
) -> Option<MediaAsset> {
    let mut candidates = vec![rel_src.to_string()];
    let lower = rel_src.to_ascii_lowercase();
    if lower.ends_with(".pdf") {
        let stem = &rel_src[..rel_src.len() - 4];
        candidates.push(format!("{stem}.png"));
        candidates.push(format!("{stem}.jpg"));
        candidates.push(format!("{stem}.jpeg"));
        candidates.push(format!("{stem}.svg"));
    } else if !lower.ends_with(".png")
        && !lower.ends_with(".jpg")
        && !lower.ends_with(".jpeg")
        && !lower.ends_with(".svg")
    {
        candidates.push(format!("{rel_src}.png"));
        candidates.push(format!("{rel_src}.jpg"));
        candidates.push(format!("{rel_src}.jpeg"));
        candidates.push(format!("{rel_src}.svg"));
    }

    let canon_root = fs::canonicalize(root).ok()?;
    for cand in candidates {
        let Ok(joined) = safe_join(&canon_root, &cand) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&joined) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let Ok(resolved) = fs::canonicalize(&joined) else {
                continue;
            };
            if !resolved.starts_with(&canon_root) {
                continue;
            }
        }
        let Ok(file_meta) = fs::metadata(&joined) else {
            continue;
        };
        if !file_meta.is_file() || file_meta.len() as usize > MAX_RASTER_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&joined) else {
            continue;
        };

        let cand_lower = cand.to_ascii_lowercase();
        if cand_lower.ends_with(".png") && is_png_bytes(&bytes) {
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
        if (cand_lower.ends_with(".jpg") || cand_lower.ends_with(".jpeg"))
            && is_jpeg_bytes(&bytes)
        {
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
        if cand_lower.ends_with(".svg") && bytes.len() <= MAX_SVG_BYTES {
            if let Ok(raw_svg) = String::from_utf8(bytes) {
                let valid =
                    sanitize_and_validate_svg(&raw_svg).unwrap_or_else(|| placeholder_svg(alt));
                return Some(make_svg_asset(idx, next_rid, valid));
            }
        }
    }
    None
}

fn make_svg_asset(idx: usize, next_rid: &mut usize, svg_xml: String) -> MediaAsset {
    let r_id_png = format!("rId{}", *next_rid);
    *next_rid += 1;
    let r_id_svg = format!("rId{}", *next_rid);
    *next_rid += 1;
    MediaAsset {
        r_id_primary: r_id_png,
        r_id_svg: Some(r_id_svg),
        primary_target: format!("media/image{idx}.png"),
        svg_target: Some(format!("media/image{idx}.svg")),
        payload: MediaPayload::SvgWithPngFallback { svg_xml },
        cx_emu: DEFAULT_IMG_CX_EMU,
        cy_emu: DEFAULT_IMG_CY_EMU,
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
        if matches!(marker, 0xC0 | 0xC1 | 0xC2) && seg_len >= 7 {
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
    let raw_w = f64::from(px_w.max(1)) * 9525.0;
    let raw_h = f64::from(px_h.max(1)) * 9525.0;
    let scale = ((DEFAULT_IMG_CX_EMU as f64) / raw_w)
        .min((MAX_IMG_CY_EMU as f64) / raw_h)
        .min(1.0);
    let final_w = (raw_w * scale).round().max(457_200.0) as u64;
    let final_h = (raw_h * scale).round().max(457_200.0) as u64;
    (final_w, final_h)
}

/// Exports Markdown directly to `.docx` bytes.
pub fn markdown_to_docx_bytes(md: &str, opts: &DocxOptions) -> Result<Vec<u8>> {
    let doc = parse_markdown(md);
    export_docx_bytes(&doc, opts)
}

/// Exports a [`Document`] to valid native OOXML `.docx` bytes.
pub fn export_docx_bytes(doc: &Document, opts: &DocxOptions) -> Result<Vec<u8>> {
    let mut sections: Vec<(SectionState, Vec<&Block>)> = Vec::new();
    let mut cur_state = SectionState::default();
    let mut cur_blocks: Vec<&Block> = Vec::new();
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

    let mut body_xml = String::new();
    let mut comments: Vec<CommentRecord> = Vec::new();
    let mut media: Vec<MediaAsset> = Vec::new();
    let mut ext_links: Vec<(String, String)> = Vec::new();
    let mut seen_bookmarks: HashSet<String> = HashSet::new();
    let mut bookmark_id = 1usize;
    let mut rev_id = 1usize;
    let mut next_rid = 10usize;
    let author = if !doc.author.is_empty() {
        doc.author.as_str()
    } else {
        opts.author.as_str()
    };

    let section_count = sections.len();
    for (sec_idx, (sec_state, blocks)) in sections.iter().enumerate() {
        let tbl_width_dxa: u32 = match sec_state.orientation {
            SectionOrientation::Portrait => 9_360,
            SectionOrientation::Landscape => 12_960,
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
                    body_xml.push_str("<w:p><w:pPr><w:jc w:val=\"center\"/></w:pPr>");
                    body_xml.push_str(&crate::omml::latex_to_omml(code, true));
                    body_xml.push_str("</w:p>\n");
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
                    write_booktabs_table(table, tbl_width_dxa, &mut body_xml);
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
                    let asset = resolve_media_asset(
                        alt,
                        src,
                        svg_data.as_deref(),
                        opts.base_dir.as_deref(),
                        idx,
                        &mut next_rid,
                    );
                    write_image_paragraph(idx, alt, &asset, &mut body_xml);
                    if let Some(short) = short_caption {
                        let visible = if alt.is_empty() {
                            short.as_str()
                        } else {
                            alt.as_str()
                        };
                        write_tc_caption_paragraph('F', short, visible, false, &mut body_xml);
                    }
                    media.push(asset);
                }
                Block::TocField(kind) => {
                    write_toc_field(*kind, &mut body_xml);
                }
                Block::SectionBreak(_) => {}
            }
        }

        let sect_xml = build_sect_pr(sec_state);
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
    zip.add_deflated("word/styles.xml", STYLES_XML.as_bytes())?;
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
            MediaPayload::SvgWithPngFallback { svg_xml } => {
                zip.add_stored(&format!("word/{}", asset.primary_target), FALLBACK_PNG_1X1)?;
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

/// Imports a `.docx` archive back into a [`Document`], recovering headings, paragraphs
/// (including paragraphs that carry an inline `<w:sectPr>`), nested tables, inline formatting,
/// Track Changes, comments, landscape sections, and `<w:pgNumType>`/`<w:titlePg/>`!
pub fn import_docx_bytes(bytes: &[u8]) -> Result<Document> {
    let reader = ZipReader::from_bytes(bytes)?;
    let doc_xml = reader.read_text("word/document.xml")?;

    let mut comment_map: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(comments_xml) = reader.read_text("word/comments.xml") {
        parse_comments_xml(&comments_xml, &mut comment_map);
    }

    let mut link_rels: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(rels_xml) = reader.read_text("word/_rels/document.xml.rels") {
        parse_hyperlink_rels(&rels_xml, &mut link_rels);
    }

    let mut doc = Document::default();
    if let Ok(core_xml) = reader.read_text("docProps/core.xml") {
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
                    if let Some(table) = parse_ooxml_table(tbl_xml) {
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
                    if let Some(block) = parse_ooxml_paragraph(p_xml, &comment_map, &link_rels) {
                        section_blocks.push(block);
                    }
                    if let Some(sect_xml) = extract_element(p_xml, "<w:sectPr", "</w:sectPr>") {
                        if let Some(dir) = parse_sect_pr(sect_xml) {
                            doc.blocks.push(Block::SectionBreak(dir));
                        }
                        doc.blocks.append(&mut section_blocks);
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_sect && is_element_start(&body_content[abs..], "<w:sectPr") {
            if let Some(end_rel) = body_content[abs..].find("</w:sectPr>") {
                let sect_xml = &body_content[abs..abs + end_rel + "</w:sectPr>".len()];
                if let Some(dir) = parse_sect_pr(sect_xml) {
                    doc.blocks.push(Block::SectionBreak(dir));
                }
                doc.blocks.append(&mut section_blocks);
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

fn build_sect_pr(sec: &SectionState) -> String {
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
            xml.push_str(r#"<w:pgSz w:w="12240" w:h="15840"/>"#);
        }
        SectionOrientation::Landscape => {
            xml.push_str(r#"<w:pgSz w:w="15840" w:h="12240" w:orient="landscape"/>"#);
        }
    }
    xml.push_str(
        r#"<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>"#,
    );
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

/// Emits a Caption paragraph carrying a hidden OOXML `TC` field (`\f T` for LOT, `\f F` for LOF).
fn write_tc_caption_paragraph(
    flag: char,
    short_caption: &str,
    visible_caption: &str,
    keep_next: bool,
    out: &mut String,
) {
    let clean_tc = short_caption.replace('"', "'").replace(['\r', '\n'], " ");
    let kn = if keep_next { "<w:keepNext/>" } else { "" };
    out.push_str(&format!(
        concat!(
            r#"<w:p><w:pPr><w:pStyle w:val="Caption"/>{kn}</w:pPr>"#,
            r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#,
            r#"<w:r><w:instrText xml:space="preserve"> TC "{tc}" \f {flag} \l 1 </w:instrText></w:r>"#,
            r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#,
            r#"<w:r><w:rPr><w:i/></w:rPr><w:t xml:space="preserve">{vis}</w:t></w:r></w:p>"#,
            "\n"
        ),
        kn = kn,
        tc = xml_escape(clean_tc.trim()),
        flag = flag,
        vis = xml_escape(visible_caption.trim())
    ));
}

fn write_toc_field(kind: TocFieldKind, out: &mut String) {
    let (heading, instr, placeholder) = match kind {
        TocFieldKind::TableOfContents => (
            "Table of Contents",
            r#" TOC \o "1-3" \h \z \u "#,
            "Right-click and choose Update Field in Word/LibreOffice to populate Table of Contents.",
        ),
        TocFieldKind::ListOfFigures => (
            "List of Figures",
            r#" TOC \f F \h \z \u "#,
            "Right-click and choose Update Field in Word/LibreOffice to populate List of Figures.",
        ),
        TocFieldKind::ListOfTables => (
            "List of Tables",
            r#" TOC \f T \h \z \u "#,
            "Right-click and choose Update Field in Word/LibreOffice to populate List of Tables.",
        ),
    };
    out.push_str(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/><w:keepNext/></w:pPr><w:r><w:t>{}</w:t></w:r></w:p>"#,
        xml_escape(heading)
    ));
    out.push('\n');
    out.push_str(&format!(
        concat!(
            r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>"#,
            r#"<w:r><w:instrText xml:space="preserve">{instr}</w:instrText></w:r>"#,
            r#"<w:r><w:fldChar w:fldCharType="separate"/></w:r>"#,
            r#"<w:r><w:rPr><w:i/><w:color w:val="64748B"/></w:rPr><w:t>{ph}</w:t></w:r>"#,
            r#"<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#,
            "\n"
        ),
        instr = xml_escape(instr),
        ph = xml_escape(placeholder)
    ));
}

fn write_booktabs_table(table: &Table, total_width_dxa: u32, out: &mut String) {
    if let Some(short) = &table.short_caption {
        let visible = table.caption.as_deref().unwrap_or(short.as_str());
        write_tc_caption_paragraph('T', short, visible, true, out);
    } else if let Some(cap) = &table.caption {
        write_tc_caption_paragraph('T', cap, cap, true, out);
    }

    let max_row_cols = table.rows.iter().map(Vec::len).max().unwrap_or(0);
    let col_count = table.headers.len().max(max_row_cols).max(1);
    let col_w = total_width_dxa / (col_count as u32);

    out.push_str("<w:tbl>\n<w:tblPr>");
    out.push_str(&format!(
        r#"<w:tblW w:w="{total_width_dxa}" w:type="dxa"/>"#
    ));
    out.push_str(r#"<w:tblLayout w:type="fixed"/>"#);
    out.push_str(
        r#"<w:tblBorders><w:top w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:bottom w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/><w:insideH w:val="none"/></w:tblBorders>"#,
    );
    out.push_str("</w:tblPr>\n<w:tblGrid>");
    for _ in 0..col_count {
        out.push_str(&format!(r#"<w:gridCol w:w="{col_w}"/>"#));
    }
    out.push_str("</w:tblGrid>\n");

    out.push_str("<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>");
    for c_idx in 0..col_count {
        let h = table.headers.get(c_idx).map(String::as_str).unwrap_or("");
        out.push_str(&format!(
            r#"<w:tc><w:tcPr><w:tcW w:w="{col_w}" w:type="dxa"/><w:tcBorders><w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/></w:tcBorders></w:tcPr><w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r></w:p></w:tc>"#,
            xml_escape(h)
        ));
    }
    out.push_str("</w:tr>\n");

    for row in &table.rows {
        out.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
        for c_idx in 0..col_count {
            let c = row.get(c_idx).map(String::as_str).unwrap_or("");
            out.push_str(&format!(
                r#"<w:tc><w:tcPr><w:tcW w:w="{col_w}" w:type="dxa"/></w:tcPr><w:p><w:r><w:t xml:space="preserve">{}</w:t></w:r></w:p></w:tc>"#,
                xml_escape(c)
            ));
        }
        out.push_str("</w:tr>\n");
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

fn build_content_types(
    has_comments: bool,
    has_png: bool,
    has_jpg: bool,
    has_svg: bool,
) -> String {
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
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:updateFields w:val="true"/>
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

const STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="30"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading5"><w:name w:val="heading 5"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>
  <w:style w:type="paragraph" w:styleId="Heading6"><w:name w:val="heading 6"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:i/><w:sz w:val="22"/></w:rPr></w:style>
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
            if extract_attr(tag, "w:orient").as_deref() == Some("landscape") {
                dir.orientation = Some(SectionOrientation::Landscape);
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

fn parse_ooxml_paragraph(
    p_xml: &str,
    comments: &BTreeMap<String, String>,
    link_rels: &BTreeMap<String, String>,
) -> Option<Block> {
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
                } else if val.eq_ignore_ascii_case("Code")
                    || val.eq_ignore_ascii_case("Verbatim")
                {
                    is_code_para = true;
                } else if val.eq_ignore_ascii_case("Quote") {
                    is_quote_para = true;
                }
            }
        }
    }

    let mut inlines = Vec::new();
    let mut pos = 0usize;
    while pos < p_xml.len() {
        let rest = &p_xml[pos..];
        let next_hl = rest.find("<w:hyperlink");
        let next_omath = rest.find("<m:oMath");
        let next_ins = rest.find("<w:ins");
        let next_del = rest.find("<w:del");
        let next_run = rest.find("<w:r>");
        let next_run_attr = rest.find("<w:r ");
        let next_cmt = rest.find("<w:commentReference");

        let min = [
            next_hl,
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

        if Some(rel) == next_omath {
            if let Some(end) = p_xml[abs..].find("</m:oMath>") {
                let chunk = &p_xml[abs..abs + end + "</m:oMath>".len()];
                let tex = crate::omml::omml_to_latex(chunk);
                if !tex.is_empty() {
                    inlines.push(Inline::Math(tex));
                }
                pos = abs + end + "</m:oMath>".len();
                continue;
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
                    if has_ooxml_bool_prop(rpr, "w:b") {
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
}

fn parse_ooxml_table(tbl_xml: &str) -> Option<Table> {
    let mut rows: Vec<Vec<String>> = Vec::new();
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
            cells.push(collect_tag_texts(cell_xml, "w:t"));
            cpos = cfull;
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
        pos = full_end;
    }
    if rows.is_empty() {
        return None;
    }
    let headers = rows.remove(0);
    Some(Table {
        headers,
        rows,
        caption: None,
        short_caption: None,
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
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "heyho_docx_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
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
        assert!(rels_xml.contains(
            r#"Target="https://example.org/docs?a=1&amp;b=2" TargetMode="External""#
        ));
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
}
