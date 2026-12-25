//! **PageLens** — Pure-Rust `%PDF-1.4` toolkit, page manipulator, annotator, stamper, and blind-review scrubber.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; fail-closed `SecurityViolation` on `/Encrypt` PDFs and inputs `> 100 MiB` (`MAX_PDF_INPUT_BYTES`); cycle- and depth-guarded (`MAX_PARSE_DEPTH = 64`) object/page-tree/xref traversal; raw-byte `/FlateDecode` pass-through; graphics-state-isolated stamp overlays
//! - **Key Public APIs:** `MAX_PDF_INPUT_BYTES`, `PdfObject`, `PdfPageInfo`, `PageTransform`, `PdfAnnotationKind`, `PdfAnnotationSpec`, `PdfStampOptions`, `PdfMetadata`, `PdfDocument`, `pdf_page_count`, `inspect_pdf_pages`, `read_pdf_metadata`, `parse_page_spec`, `merge_pdfs`, `split_pdf`, `reorder_delete_rotate_pages`, `add_pdf_annotations`, `extract_pdf_annotations`, `stamp_pdf`, `edit_pdf_metadata`, `scrub_pdf_metadata`
//!
//! Parses and rewrites `.pdf` documents cleanly in memory with collision-free indirect object renumbering, inherited `/Pages` tree attribute resolution, ISO 32000-1 `/Text`/`/Highlight` annotations, watermark/header/footer overlays, blind-review `/Info`+XMP+`/PieceInfo`+`/ID` scrubbing, and exact 20-byte `xref`/`startxref`/`%%EOF` serialization.

use heyho_core::deflate::inflate_raw;
use heyho_core::error::{HeyHoError, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

/// Hard upper bound (100 MiB) on any single PDF input or combined merge payload.
pub const MAX_PDF_INPUT_BYTES: usize = 100 * 1024 * 1024;

/// Maximum nesting depth for PDF containers, indirect references, and `/Pages` trees.
const MAX_PARSE_DEPTH: usize = 64;

/// Maximum number of indirect objects permitted in a single parsed PDF.
const MAX_OBJECT_COUNT: usize = 500_000;

/// Maximum number of pages permitted in a parsed or generated PDF.
const MAX_PAGE_COUNT: usize = 100_000;

/// Global traversal visit cap across an entire `/Pages` tree walk (blocks DAG/fan-out DoS).
const MAX_PAGE_TREE_VISITS: usize = MAX_PAGE_COUNT * 4;

/// Maximum absolute `/MediaBox` coordinate in PDF points (1,000,000 pt ≈ 352 m).
const MAX_MEDIA_BOX_COORD: f64 = 1e6;

/// Maximum number of incremental `/Prev` cross-reference updates followed.
const MAX_XREF_UPDATES: usize = 64;

/// Maximum decompressed bytes permitted for a single `/XRef` or `/ObjStm` stream (16 MiB).
const MAX_META_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Cumulative decompressed byte budget across all `/XRef` and `/ObjStm` streams in one PDF (64 MiB).
const MAX_TOTAL_META_STREAM_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of `/ObjStm` compressed object streams decoded per PDF.
const MAX_OBJSTM_COUNT: usize = 8_192;

/// Default A4 portrait MediaBox fallback in PDF points (`[0 0 595.28 841.89]`).
const DEFAULT_MEDIA_BOX: [f64; 4] = [0.0, 0.0, 595.28, 841.89];

/// Adobe AFM widths (in 1/1000 em) for Standard Type-1 `/Helvetica` ASCII `0x20..=0x7E`.
const HELVETICA_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

// ============================================================================
// Public Data Types
// ============================================================================

/// Representation of a parsed ISO 32000-1 PDF object.
#[derive(Clone, Debug, PartialEq)]
pub enum PdfObject {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    /// PDF Name stored without the leading `/`.
    Name(String),
    /// Raw byte payload of a PDF literal `(...)` or hexadecimal `<...>` string.
    String(Vec<u8>),
    Array(Vec<PdfObject>),
    Dict(BTreeMap<String, PdfObject>),
    /// PDF stream object with its dictionary and untouched raw bytes (uncompressed or compressed).
    Stream {
        dict: BTreeMap<String, PdfObject>,
        data: Vec<u8>,
    },
    /// Indirect object reference `obj_num gen_num R`.
    Ref(u32, u16),
}

impl PdfObject {
    #[must_use]
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PdfObject>> {
        match self {
            Self::Dict(d) | Self::Stream { dict: d, .. } => Some(d),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[PdfObject]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_name(&self) -> Option<&str> {
        match self {
            Self::Name(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(v) => Some(*v as f64),
            Self::Real(v) if v.is_finite() => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_ref(&self) -> Option<(u32, u16)> {
        match self {
            Self::Ref(id, gen_num) => Some((*id, *gen_num)),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_string_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::String(b) => Some(b),
            _ => None,
        }
    }
}

/// Summary metadata for a single flattened PDF page.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfPageInfo {
    /// 1-indexed page number.
    pub page_number: usize,
    /// Effective `/MediaBox` (`[llx, lly, urx, ury]`), including inherited values.
    pub media_box: [f64; 4],
    /// Effective `/Rotate` angle normalized to `0 | 90 | 180 | 270`.
    pub rotate: i32,
    /// Number of entries in the page's `/Annots` array (0 if absent).
    pub annotation_count: usize,
}

/// Operation selecting and optionally rotating a 1-indexed source page in
/// [`reorder_delete_rotate_pages`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTransform {
    /// 1-indexed page number in the source PDF (`1..=total_pages`).
    pub source_page: usize,
    /// Optional clockwise rotation in degrees (`0`, `90`, `180`, or `270`).
    /// When `None`, the source page's existing `/Rotate` (if any) is preserved.
    pub rotate_degrees: Option<i32>,
    /// When `true`, adds `rotate_degrees` modulo 360 to the page's existing `/Rotate`;
    /// when `false`, sets `/Rotate` to `rotate_degrees` directly.
    pub relative_rotation: bool,
}

impl PageTransform {
    /// Keeps `source_page` with its existing `/Rotate` value intact.
    #[must_use]
    pub const fn keep(source_page: usize) -> Self {
        Self {
            source_page,
            rotate_degrees: None,
            relative_rotation: false,
        }
    }

    /// Keeps `source_page` and sets `/Rotate` absolutely to `degrees` (`0 | 90 | 180 | 270`).
    #[must_use]
    pub const fn set_rotation(source_page: usize, degrees: i32) -> Self {
        Self {
            source_page,
            rotate_degrees: Some(degrees),
            relative_rotation: false,
        }
    }

    /// Keeps `source_page` and adds `degrees` (`0 | 90 | 180 | 270`) modulo 360 to existing `/Rotate`.
    #[must_use]
    pub const fn add_rotation(source_page: usize, degrees: i32) -> Self {
        Self {
            source_page,
            rotate_degrees: Some(degrees),
            relative_rotation: true,
        }
    }
}

/// Supported ISO 32000-1 PDF annotation subtypes for [`add_pdf_annotations`] and
/// [`extract_pdf_annotations`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfAnnotationKind {
    /// Sticky note annotation (`/Subtype /Text`, ISO 32000-1 §12.5.6.4).
    Text,
    /// Text highlight markup annotation (`/Subtype /Highlight`, ISO 32000-1 §12.5.6.10).
    Highlight,
}

/// Specification for an ISO 32000-1 sticky note (`/Text`) or highlight (`/Highlight`)
/// annotation on a 1-indexed PDF page.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfAnnotationSpec {
    /// 1-indexed target page (`1..=total_pages`).
    pub page: usize,
    /// Annotation subtype (`/Text` or `/Highlight`).
    pub kind: PdfAnnotationKind,
    /// Bounding rectangle `[llx, lly, urx, ury]` in PDF user-space points.
    pub rect: [f64; 4],
    /// Note text or highlight comment (`/Contents`).
    pub contents: String,
    /// Optional reviewer/author label (`/T`).
    pub author: Option<String>,
    /// RGB color `[r, g, b]` in `0.0..=1.0` (`/C`).
    pub color: [f64; 3],
    /// Optional explicit `/QuadPoints` (`8 * k` floats) for `/Highlight`.
    /// When `None` on a `/Highlight`, derived automatically from `rect` as
    /// `[llx, ury, urx, ury, llx, lly, urx, lly]`.
    pub quad_points: Option<Vec<f64>>,
}

impl PdfAnnotationSpec {
    /// Creates a sticky note (`/Subtype /Text`) annotation with a default warm yellow fill.
    #[must_use]
    pub fn sticky_note(
        page: usize,
        rect: [f64; 4],
        contents: impl Into<String>,
        author: Option<String>,
    ) -> Self {
        Self {
            page,
            kind: PdfAnnotationKind::Text,
            rect,
            contents: contents.into(),
            author,
            color: [1.0, 0.92, 0.23],
            quad_points: None,
        }
    }

    /// Creates a text highlight (`/Subtype /Highlight`) annotation with RGB color and
    /// automatic `/QuadPoints` derived from `rect`.
    #[must_use]
    pub fn highlight(
        page: usize,
        rect: [f64; 4],
        contents: impl Into<String>,
        author: Option<String>,
        color: [f64; 3],
    ) -> Self {
        let [llx, lly, urx, ury] = rect;
        Self {
            page,
            kind: PdfAnnotationKind::Highlight,
            rect,
            contents: contents.into(),
            author,
            color,
            quad_points: Some(vec![llx, ury, urx, ury, llx, lly, urx, lly]),
        }
    }
}

/// Configuration for [`stamp_pdf`] (diagonal watermark, custom header/footer, and `"Page X of Y"`).
#[derive(Clone, Debug, PartialEq)]
pub struct PdfStampOptions {
    /// Optional diagonal watermark string (e.g. `"CONFIDENTIAL DRAFT"`).
    pub watermark_text: Option<String>,
    /// Watermark rotation angle in degrees counter-clockwise (default `45.0`).
    pub watermark_angle_deg: f64,
    /// Watermark font size in points (default `48.0`, auto-scaled if wider than page diagonal).
    pub watermark_font_size: f64,
    /// Watermark opacity in `0.0..=1.0` emitted via PDF 1.4 `/ExtGState` `/ca`/`/CA` (default `0.22`).
    pub watermark_opacity: f64,
    /// Watermark RGB color in `0.0..=1.0` (default `[0.75, 0.15, 0.15]`).
    pub watermark_color: [f64; 3],
    /// Optional header text near the top margin (supports `{page}` and `{total}` placeholders).
    pub header_text: Option<String>,
    /// Optional footer text near the bottom margin (supports `{page}` and `{total}` placeholders).
    pub footer_text: Option<String>,
    /// When `true`, stamps `"Page X of Y"` (or `page_number_format`) on every page.
    pub include_page_numbers: bool,
    /// Optional custom page number template (default `"Page {page} of {total}"`).
    pub page_number_format: Option<String>,
    /// Font size in points for header, footer, and page number overlays (default `9.0`).
    pub header_footer_font_size: f64,
    /// RGB color in `0.0..=1.0` for header, footer, and page number text (default `[0.25, 0.25, 0.30]`).
    pub header_footer_color: [f64; 3],
}

impl Default for PdfStampOptions {
    fn default() -> Self {
        Self {
            watermark_text: None,
            watermark_angle_deg: 45.0,
            watermark_font_size: 48.0,
            watermark_opacity: 0.22,
            watermark_color: [0.75, 0.15, 0.15],
            header_text: None,
            footer_text: None,
            include_page_numbers: false,
            page_number_format: None,
            header_footer_font_size: 9.0,
            header_footer_color: [0.25, 0.25, 0.30],
        }
    }
}

/// Standard PDF Document Information Dictionary (`/Info`) fields (ISO 32000-1 §14.3.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PdfMetadata {
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub keywords: Option<String>,
    pub creator: Option<String>,
    pub producer: Option<String>,
}

/// Parsed in-memory PDF document with resolved indirect objects, trailer, and flattened page list.
#[derive(Clone, Debug)]
pub struct PdfDocument {
    pub objects: BTreeMap<(u32, u16), PdfObject>,
    pub trailer: BTreeMap<String, PdfObject>,
    pages: Vec<FlattenedPage>,
}

#[derive(Clone, Debug)]
struct FlattenedPage {
    obj_ref: (u32, u16),
    inherited_media_box: Option<PdfObject>,
    inherited_crop_box: Option<PdfObject>,
    inherited_resources: Option<PdfObject>,
    inherited_rotate: Option<PdfObject>,
}

impl PdfDocument {
    /// Parses a `%PDF-1.x` byte slice into a structured [`PdfDocument`], flattening
    /// `/Root` -> `/Pages` -> `/Kids` with full attribute inheritance.
    ///
    /// Fails closed with [`HeyHoError::SecurityViolation`] on inputs exceeding
    /// [`MAX_PDF_INPUT_BYTES`] (100 MiB) or encrypted PDFs (`/Encrypt`).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        validate_input_size(bytes.len())?;

        let header_pos = find_bytes(&bytes[..bytes.len().min(1024)], b"%PDF-")
            .ok_or_else(|| HeyHoError::InvalidFormat("missing %PDF- header signature".into()))?;
        let data = &bytes[header_pos..];

        // Fail-closed encryption pre-check across raw trailer regions in case an encrypted PDF
        // also uses PDF 1.5+ cross-reference streams or truncated trailers.
        reject_raw_encrypted_trailer(data)?;

        let (xref_entries, uncompressed_offsets, trailer, mut meta_budget) =
            parse_xref_chain(data)?;

        // Second fail-closed `/Encrypt` gate against the merged parsed trailer dictionary.
        if trailer_has_encrypt(&trailer) {
            return Err(HeyHoError::SecurityViolation(
                "encrypted PDF (/Encrypt) is rejected (fail-closed)".into(),
            ));
        }

        if xref_entries.len() > MAX_OBJECT_COUNT {
            return Err(HeyHoError::SecurityViolation(format!(
                "PDF object count {} exceeds safety limit ({MAX_OBJECT_COUNT})",
                xref_entries.len()
            )));
        }

        // Phase 1: Parse all live Type 1 (uncompressed) indirect objects.
        let mut objects: BTreeMap<(u32, u16), PdfObject> = BTreeMap::new();
        let mut objstm_members: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
        for (&obj_num, &loc) in &xref_entries {
            match loc {
                XRefLoc::Uncompressed { offset, gen_num } => {
                    if offset >= data.len() {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "xref offset {offset} for object {obj_num} {gen_num} exceeds file length {}",
                            data.len()
                        )));
                    }
                    let mut visiting_len = BTreeSet::new();
                    let (parsed_id, parsed_gen, obj) = parse_indirect_object_at(
                        data,
                        offset,
                        &uncompressed_offsets,
                        &mut visiting_len,
                    )?;
                    if parsed_id != obj_num || parsed_gen != gen_num {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "xref entry ({obj_num} {gen_num}) points to mismatched object ({parsed_id} {parsed_gen})"
                        )));
                    }
                    objects.insert((obj_num, gen_num), obj);
                }
                XRefLoc::Compressed { objstm_id, index } => {
                    objstm_members
                        .entry(objstm_id)
                        .or_default()
                        .push((obj_num, index));
                }
            }
        }

        // Phase 2: Decode PDF 1.5+ `/Type /ObjStm` compressed object streams safely within budget.
        if objstm_members.len() > MAX_OBJSTM_COUNT {
            return Err(HeyHoError::SecurityViolation(format!(
                "PDF /ObjStm count {} exceeds safety limit ({MAX_OBJSTM_COUNT})",
                objstm_members.len()
            )));
        }
        for (objstm_id, expected_members) in objstm_members {
            // ISO 32000-1 §7.5.7 forbids storing an `/ObjStm` inside another `/ObjStm` (blocks cycles).
            if !matches!(
                xref_entries.get(&objstm_id),
                Some(XRefLoc::Uncompressed { .. })
            ) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "/ObjStm {objstm_id} must be an uncompressed object"
                )));
            }
            let Some(PdfObject::Stream {
                dict,
                data: stm_raw,
            }) = objects.get(&(objstm_id, 0)).cloned()
            else {
                return Err(HeyHoError::InvalidFormat(format!(
                    "missing or non-stream /ObjStm object {objstm_id} 0 R"
                )));
            };
            if dict.get("Type").and_then(PdfObject::as_name) != Some("ObjStm") {
                return Err(HeyHoError::InvalidFormat(format!(
                    "object {objstm_id} 0 R referenced as compressed container is not /Type /ObjStm"
                )));
            }
            let n_objs_i64 = dict
                .get("N")
                .and_then(|o| resolve_simple_int(o, &objects))
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("/ObjStm {objstm_id} missing integer /N"))
                })?;
            let first_i64 = dict
                .get("First")
                .and_then(|o| resolve_simple_int(o, &objects))
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("/ObjStm {objstm_id} missing integer /First"))
                })?;
            if n_objs_i64 < 0 || first_i64 < 0 || (n_objs_i64 as usize) > MAX_OBJECT_COUNT {
                return Err(HeyHoError::InvalidFormat(format!(
                    "/ObjStm {objstm_id} has invalid /N={n_objs_i64} or /First={first_i64}"
                )));
            }
            let n_objs = n_objs_i64 as usize;
            let first = first_i64 as usize;

            let cap = meta_budget.min(MAX_META_STREAM_BYTES);
            let decoded = decode_pdf_meta_stream(&dict, &stm_raw, Some(&objects), cap)?;
            meta_budget = meta_budget.saturating_sub(decoded.len());
            if first > decoded.len() {
                return Err(HeyHoError::InvalidFormat(format!(
                    "/ObjStm {objstm_id} /First ({first}) exceeds decoded stream length ({})",
                    decoded.len()
                )));
            }

            let mut hdr_cur = PdfCursor::new(&decoded[..first], 0);
            let mut entries: Vec<(u32, usize)> = Vec::with_capacity(n_objs.min(4096));
            for _ in 0..n_objs {
                hdr_cur.skip_ws_and_comments();
                let member_id = hdr_cur.parse_u32().ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!(
                        "/ObjStm {objstm_id} truncated object number header"
                    ))
                })?;
                hdr_cur.skip_ws_and_comments();
                let rel_off = hdr_cur.parse_usize().ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!(
                        "/ObjStm {objstm_id} truncated object offset header"
                    ))
                })?;
                entries.push((member_id, rel_off));
            }

            for (want_id, want_idx) in expected_members {
                let Some(&(entry_id, rel_off)) = entries.get(want_idx as usize) else {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "/ObjStm {objstm_id} index {want_idx} out of bounds (N={n_objs})"
                    )));
                };
                if entry_id != want_id {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "/ObjStm {objstm_id} index {want_idx} has object {entry_id}, expected {want_id}"
                    )));
                }
                let abs_off = first.checked_add(rel_off).ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("/ObjStm {objstm_id} offset overflow"))
                })?;
                if abs_off >= decoded.len() {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "/ObjStm {objstm_id} object {want_id} offset {abs_off} exceeds decoded length {}",
                        decoded.len()
                    )));
                }
                let mut obj_cur = PdfCursor::new(&decoded, abs_off);
                let parsed_obj = obj_cur.parse_object(0)?;
                // Per ISO 32000-1 §7.5.8.3 compressed objects always have generation 0.
                objects.insert((want_id, 0), parsed_obj);
            }
        }

        let mut doc = Self {
            objects,
            trailer,
            pages: Vec::new(),
        };
        doc.pages = doc.flatten_pages()?;
        Ok(doc)
    }

    /// Returns the total number of flattened pages in this PDF.
    #[must_use]
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Reads the root `/Pages` dictionary's declared `/Count` entry directly from
    /// `/Root` -> `/Pages` -> `/Count`, if present and non-negative.
    #[must_use]
    pub fn declared_page_count(&self) -> Option<usize> {
        let root_val = self.trailer.get("Root")?;
        let catalog = self.resolve(root_val).ok()?.as_dict()?;
        let pages_val = catalog.get("Pages")?;
        let pages_dict = self.resolve(pages_val).ok()?.as_dict()?;
        let count_val = pages_dict.get("Count")?;
        let n = self.resolve(count_val).ok()?.as_i64()?;
        usize::try_from(n).ok()
    }

    /// Counts all `/Subtype /Type3` bitmap font dictionaries across both uncompressed and
    /// `/ObjStm`-decompressed PDF objects (depth-guarded against cyclic containers).
    #[must_use]
    pub fn type3_bitmap_font_count(&self) -> usize {
        let mut count = 0usize;
        for obj in self.objects.values() {
            count += count_type3_in_object(obj, 0);
        }
        count
    }

    /// Extracts all ISO 32000-1 sticky note (`/Subtype /Text`) and highlight
    /// (`/Subtype /Highlight`) annotations across all pages in 1-indexed page order.
    pub fn annotations(&self) -> Result<Vec<PdfAnnotationSpec>> {
        let mut out = Vec::new();
        for page_idx in 0..self.pages.len() {
            let page_dict = self.resolve_dict_ref(self.pages[page_idx].obj_ref)?;
            let Some(annots_obj) = page_dict.get("Annots") else {
                continue;
            };
            let Some(annot_items) = self.resolve(annots_obj)?.as_array() else {
                continue;
            };
            for item in annot_items {
                let resolved = self.resolve(item)?;
                let Some(adict) = resolved.as_dict() else {
                    continue;
                };
                let subtype = adict
                    .get("Subtype")
                    .map(|v| self.resolve(v))
                    .transpose()?
                    .and_then(PdfObject::as_name);
                let kind = match subtype {
                    Some("Text") => PdfAnnotationKind::Text,
                    Some("Highlight") => PdfAnnotationKind::Highlight,
                    _ => continue,
                };

                let rect = extract_rect(self, adict.get("Rect"))?.unwrap_or([0.0, 0.0, 0.0, 0.0]);
                let contents = match adict.get("Contents") {
                    Some(v) => match self.resolve(v)? {
                        PdfObject::String(bytes) => decode_pdf_text_string(bytes),
                        _ => String::new(),
                    },
                    None => String::new(),
                };
                let author = match adict.get("T") {
                    Some(v) => match self.resolve(v)? {
                        PdfObject::String(bytes) => Some(decode_pdf_text_string(bytes)),
                        _ => None,
                    },
                    None => None,
                };
                let color = extract_rgb_color(self, adict.get("C"))?.unwrap_or([1.0, 0.92, 0.23]);
                let quad_points = extract_f64_vec(self, adict.get("QuadPoints"))?;

                out.push(PdfAnnotationSpec {
                    page: page_idx + 1,
                    kind,
                    rect,
                    contents,
                    author,
                    color,
                    quad_points,
                });
            }
        }
        Ok(out)
    }

    /// Resolves an indirect reference chain (with cycle and depth guards) to the underlying object.
    pub fn resolve<'a>(&'a self, obj: &'a PdfObject) -> Result<&'a PdfObject> {
        let mut cur = obj;
        let mut visited = BTreeSet::new();
        for _ in 0..MAX_PARSE_DEPTH {
            match cur {
                PdfObject::Ref(id, gen_num) => {
                    if !visited.insert((*id, *gen_num)) {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "cyclic indirect reference involving {id} {gen_num} R"
                        )));
                    }
                    match self.objects.get(&(*id, *gen_num)) {
                        Some(target) => cur = target,
                        None => return Ok(&PdfObject::Null),
                    }
                }
                _ => return Ok(cur),
            }
        }
        Err(HeyHoError::InvalidFormat(
            "indirect reference chain exceeded maximum depth".into(),
        ))
    }

    /// Resolves a direct reference `(obj_num, gen_num)` to its dictionary, if any.
    fn resolve_dict_ref(&self, r: (u32, u16)) -> Result<&BTreeMap<String, PdfObject>> {
        let obj = self.objects.get(&r).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("missing indirect object {} {} R", r.0, r.1))
        })?;
        let resolved = self.resolve(obj)?;
        resolved.as_dict().ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("object {} {} R is not a dictionary", r.0, r.1))
        })
    }

    /// Flattens `/Root` -> `/Pages` -> `/Kids` recursively, propagating inheritable attributes.
    fn flatten_pages(&self) -> Result<Vec<FlattenedPage>> {
        let root_val = self.trailer.get("Root").ok_or_else(|| {
            HeyHoError::InvalidFormat("PDF trailer missing /Root catalog reference".into())
        })?;
        let catalog = self.resolve(root_val)?.as_dict().ok_or_else(|| {
            HeyHoError::InvalidFormat("PDF /Root does not resolve to a catalog dictionary".into())
        })?;

        let pages_val = catalog.get("Pages").ok_or_else(|| {
            HeyHoError::InvalidFormat("PDF /Catalog missing /Pages reference".into())
        })?;
        let pages_ref = pages_val.as_ref().ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "PDF /Catalog /Pages entry must be an indirect reference".into(),
            )
        })?;

        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut seen_pages = HashSet::new();
        let mut nodes_visited = 0usize;
        self.walk_page_tree(
            pages_ref,
            InheritedPageAttrs::default(),
            0,
            &mut visited,
            &mut seen_pages,
            &mut nodes_visited,
            &mut out,
        )?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_page_tree(
        &self,
        node_ref: (u32, u16),
        inherited: InheritedPageAttrs,
        depth: usize,
        visited: &mut BTreeSet<(u32, u16)>,
        seen_pages: &mut HashSet<(u32, u16)>,
        nodes_visited: &mut usize,
        out: &mut Vec<FlattenedPage>,
    ) -> Result<()> {
        *nodes_visited = nodes_visited.saturating_add(1);
        if *nodes_visited > MAX_PAGE_TREE_VISITS {
            return Err(HeyHoError::SecurityViolation(format!(
                "PDF /Pages tree traversal exceeded safety visit budget ({MAX_PAGE_TREE_VISITS})"
            )));
        }
        if depth > MAX_PARSE_DEPTH {
            return Err(HeyHoError::InvalidFormat(
                "PDF /Pages tree exceeded maximum recursion depth".into(),
            ));
        }
        if !visited.insert(node_ref) {
            return Err(HeyHoError::InvalidFormat(format!(
                "cyclic /Pages tree detected at object {} {} R",
                node_ref.0, node_ref.1
            )));
        }

        let dict = self.resolve_dict_ref(node_ref)?;
        let node_type = dict
            .get("Type")
            .map(|o| self.resolve(o))
            .transpose()?
            .and_then(PdfObject::as_name);

        // Propagate inheritable `/Pages` attributes downward per ISO 32000-1 §7.7.3.4:
        // child definitions override parent values; missing entries inherit from ancestors.
        let next_inherited = InheritedPageAttrs {
            media_box: dict.get("MediaBox").cloned().or(inherited.media_box),
            crop_box: dict.get("CropBox").cloned().or(inherited.crop_box),
            resources: dict.get("Resources").cloned().or(inherited.resources),
            rotate: dict.get("Rotate").cloned().or(inherited.rotate),
        };

        let is_pages_node =
            node_type == Some("Pages") || (node_type.is_none() && dict.contains_key("Kids"));

        if is_pages_node {
            // ISO 32000-1 §7.7.3 requires `/Pages` to form a strict tree, never a DAG.
            // Permanently tracking seen `/Pages` refs kills exponential 2^N diamond-DAG hangs.
            if !seen_pages.insert(node_ref) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "revisited /Pages node {} {} R violates ISO 32000-1 tree structure (DAG rejected)",
                    node_ref.0, node_ref.1
                )));
            }
            let kids_val = dict.get("Kids").ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "/Pages node {} {} R missing /Kids array",
                    node_ref.0, node_ref.1
                ))
            })?;
            let kids = self.resolve(kids_val)?.as_array().ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "/Pages node {} {} R /Kids is not an array",
                    node_ref.0, node_ref.1
                ))
            })?;
            for kid in kids {
                let kid_ref = kid.as_ref().ok_or_else(|| {
                    HeyHoError::InvalidFormat(
                        "/Kids array entry must be an indirect reference".into(),
                    )
                })?;
                self.walk_page_tree(
                    kid_ref,
                    next_inherited.clone(),
                    depth + 1,
                    visited,
                    seen_pages,
                    nodes_visited,
                    out,
                )?;
            }
        } else if node_type == Some("Page") || node_type.is_none() {
            if out.len() >= MAX_PAGE_COUNT {
                return Err(HeyHoError::SecurityViolation(format!(
                    "PDF page count exceeds safety limit ({MAX_PAGE_COUNT})"
                )));
            }
            out.push(FlattenedPage {
                obj_ref: node_ref,
                inherited_media_box: next_inherited.media_box,
                inherited_crop_box: next_inherited.crop_box,
                inherited_resources: next_inherited.resources,
                inherited_rotate: next_inherited.rotate,
            });
        } else {
            return Err(HeyHoError::InvalidFormat(format!(
                "unexpected /Type /{t} inside /Pages tree at {} {} R",
                node_ref.0,
                node_ref.1,
                t = node_type.unwrap_or("?")
            )));
        }

        // Remove on backtrack so cycle detection tracks only active ancestor chains.
        visited.remove(&node_ref);
        Ok(())
    }

    /// Computes effective `[llx, lly, urx, ury]` `/MediaBox` for a 0-indexed page.
    fn page_media_box(&self, page_idx: usize) -> Result<[f64; 4]> {
        let fp = self.pages.get(page_idx).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("page index {page_idx} out of bounds"))
        })?;
        let page_dict = self.resolve_dict_ref(fp.obj_ref)?;
        let mb_obj = page_dict
            .get("MediaBox")
            .or(fp.inherited_media_box.as_ref());
        if let Some(obj) = mb_obj {
            if let Some(arr) = self.resolve(obj)?.as_array() {
                if arr.len() == 4 {
                    let mut nums = [0.0f64; 4];
                    let mut ok = true;
                    for (i, item) in arr.iter().enumerate() {
                        if let Some(v) = self.resolve(item)?.as_f64() {
                            nums[i] = v;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        return validate_media_box(nums);
                    }
                }
            }
        }
        Ok(DEFAULT_MEDIA_BOX)
    }

    /// Computes effective normalized `/Rotate` (`0 | 90 | 180 | 270`) for a 0-indexed page.
    fn page_rotate(&self, page_idx: usize) -> Result<i32> {
        let fp = self.pages.get(page_idx).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("page index {page_idx} out of bounds"))
        })?;
        let page_dict = self.resolve_dict_ref(fp.obj_ref)?;
        let rot_obj = page_dict.get("Rotate").or(fp.inherited_rotate.as_ref());
        if let Some(obj) = rot_obj {
            if let Some(v) = self.resolve(obj)?.as_i64() {
                return Ok((v.rem_euclid(360)) as i32);
            }
        }
        Ok(0)
    }

    /// Returns metadata extracted from the PDF's `/Info` dictionary (all `None` if absent).
    pub fn metadata(&self) -> Result<PdfMetadata> {
        let Some(info_val) = self.trailer.get("Info") else {
            return Ok(PdfMetadata::default());
        };
        let resolved = self.resolve(info_val)?;
        let Some(dict) = resolved.as_dict() else {
            return Ok(PdfMetadata::default());
        };
        let read_field = |key: &str| -> Result<Option<String>> {
            match dict.get(key) {
                Some(v) => match self.resolve(v)? {
                    PdfObject::String(bytes) => Ok(Some(decode_pdf_text_string(bytes))),
                    _ => Ok(None),
                },
                None => Ok(None),
            }
        };
        Ok(PdfMetadata {
            title: read_field("Title")?,
            author: read_field("Author")?,
            subject: read_field("Subject")?,
            keywords: read_field("Keywords")?,
            creator: read_field("Creator")?,
            producer: read_field("Producer")?,
        })
    }

    /// Returns per-page summaries (`page_number`, `media_box`, `rotate`, `annotation_count`).
    pub fn page_infos(&self) -> Result<Vec<PdfPageInfo>> {
        let mut out = Vec::with_capacity(self.pages.len());
        for idx in 0..self.pages.len() {
            let page_dict = self.resolve_dict_ref(self.pages[idx].obj_ref)?;
            let annot_count = match page_dict.get("Annots") {
                Some(a) => self.resolve(a)?.as_array().map_or(0, <[PdfObject]>::len),
                None => 0,
            };
            out.push(PdfPageInfo {
                page_number: idx + 1,
                media_box: self.page_media_box(idx)?,
                rotate: self.page_rotate(idx)?,
                annotation_count: annot_count,
            });
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Default)]
struct InheritedPageAttrs {
    media_box: Option<PdfObject>,
    crop_box: Option<PdfObject>,
    resources: Option<PdfObject>,
    rotate: Option<PdfObject>,
}

// ============================================================================
// Public Toolkit Operations
// ============================================================================

/// Returns the total number of pages in a PDF buffer.
pub fn pdf_page_count(pdf_bytes: &[u8]) -> Result<usize> {
    Ok(PdfDocument::parse(pdf_bytes)?.page_count())
}

/// Returns per-page geometry, rotation, and annotation counts for every page in `pdf_bytes`.
pub fn inspect_pdf_pages(pdf_bytes: &[u8]) -> Result<Vec<PdfPageInfo>> {
    PdfDocument::parse(pdf_bytes)?.page_infos()
}

/// Reads standard `/Info` metadata (`Title`, `Author`, `Subject`, `Keywords`, `Creator`, `Producer`).
pub fn read_pdf_metadata(pdf_bytes: &[u8]) -> Result<PdfMetadata> {
    PdfDocument::parse(pdf_bytes)?.metadata()
}

/// Parses a 1-indexed page selection string such as `"1,3-5"` or `"2-3"` into an ordered
/// vector of 1-indexed page numbers within `1..=total_pages`.
///
/// Rejects empty specs, page `0`, out-of-range pages, inverted ranges (`"5-3"`), and malformed tokens.
pub fn parse_page_spec(spec: &str, total_pages: usize) -> Result<Vec<usize>> {
    if total_pages == 0 {
        return Err(HeyHoError::InvalidFormat(
            "cannot select pages from a 0-page PDF".into(),
        ));
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "page specification cannot be empty".into(),
        ));
    }

    let mut pages = Vec::new();
    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "malformed empty segment in page specification '{spec}'"
            )));
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if end_s.contains('-') {
                return Err(HeyHoError::InvalidFormat(format!(
                    "malformed range '{part}' in page specification '{spec}'"
                )));
            }
            let start = parse_positive_page_num(start_s.trim(), total_pages, spec)?;
            let end = parse_positive_page_num(end_s.trim(), total_pages, spec)?;
            if start > end {
                return Err(HeyHoError::InvalidFormat(format!(
                    "inverted page range '{part}' ({start} > {end}) in '{spec}'"
                )));
            }
            let span = end - start + 1;
            if pages.len().saturating_add(span) > MAX_PAGE_COUNT {
                return Err(HeyHoError::SecurityViolation(format!(
                    "page selection exceeds safety limit ({MAX_PAGE_COUNT})"
                )));
            }
            for p in start..=end {
                pages.push(p);
            }
        } else {
            let p = parse_positive_page_num(part, total_pages, spec)?;
            if pages.len() >= MAX_PAGE_COUNT {
                return Err(HeyHoError::SecurityViolation(format!(
                    "page selection exceeds safety limit ({MAX_PAGE_COUNT})"
                )));
            }
            pages.push(p);
        }
    }

    if pages.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "page specification selected zero pages".into(),
        ));
    }
    Ok(pages)
}

fn parse_positive_page_num(token: &str, total_pages: usize, full_spec: &str) -> Result<usize> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid page number '{token}' in page specification '{full_spec}'"
        )));
    }
    let num: usize = token.parse().map_err(|_| {
        HeyHoError::InvalidFormat(format!("page number '{token}' overflowed in '{full_spec}'"))
    })?;
    if num == 0 || num > total_pages {
        return Err(HeyHoError::InvalidFormat(format!(
            "page {num} is out of range 1..={total_pages} in '{full_spec}'"
        )));
    }
    Ok(num)
}

/// Merges 2 or more PDFs cleanly into a single `%PDF-1.4` document, renumbering all indirect
/// object references so zero ID collisions occur while preserving every page's `/MediaBox`,
/// `/CropBox`, `/Resources`, `/Contents` (uncompressed or `/FlateDecode`), `/Rotate`, and
/// existing `/Annots`.
pub fn merge_pdfs(inputs: &[&[u8]]) -> Result<Vec<u8>> {
    if inputs.len() < 2 {
        return Err(HeyHoError::InvalidFormat(format!(
            "merge_pdfs requires at least 2 input PDFs (got {})",
            inputs.len()
        )));
    }
    let mut total_bytes = 0usize;
    for buf in inputs {
        validate_input_size(buf.len())?;
        total_bytes = total_bytes.saturating_add(buf.len());
        validate_input_size(total_bytes)?;
    }

    let mut docs = Vec::with_capacity(inputs.len());
    let mut total_pages = 0usize;
    for buf in inputs {
        let doc = PdfDocument::parse(buf)?;
        if doc.page_count() == 0 {
            return Err(HeyHoError::InvalidFormat(
                "cannot merge a PDF with zero pages".into(),
            ));
        }
        total_pages = total_pages.saturating_add(doc.page_count());
        if total_pages > MAX_PAGE_COUNT {
            return Err(HeyHoError::SecurityViolation(format!(
                "merged PDF page count {total_pages} exceeds safety limit ({MAX_PAGE_COUNT})"
            )));
        }
        docs.push(doc);
    }

    let mut builder = PdfBuilder::new();
    let mut info_imported = false;

    for doc in &docs {
        let mut remap = BTreeMap::new();
        if !info_imported {
            if let Some(info_id) = builder.import_info_dict(doc, &mut remap)? {
                builder.info_obj_id = Some(info_id);
                info_imported = true;
            }
        }
        for page_idx in 0..doc.page_count() {
            builder.import_page(doc, page_idx, &mut remap, false)?;
        }
    }

    builder.serialize()
}

/// Extracts pages specified by `page_spec` (1-indexed ranges like `"1,3-5"`) into a new `%PDF-1.4`.
pub fn split_pdf(pdf_bytes: &[u8], page_spec: &str) -> Result<Vec<u8>> {
    let doc = PdfDocument::parse(pdf_bytes)?;
    let selected = parse_page_spec(page_spec, doc.page_count())?;

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();
    builder.info_obj_id = builder.import_info_dict(&doc, &mut remap)?;

    for page_num in selected {
        builder.import_page(&doc, page_num - 1, &mut remap, false)?;
    }
    builder.serialize()
}

/// Reorders pages, deletes omitted pages, and sets or adds `/Rotate` (`0 | 90 | 180 | 270`).
///
/// Rejects empty `page_ops`, out-of-range page numbers, and any rotation angle outside
/// `{0, 90, 180, 270}`.
pub fn reorder_delete_rotate_pages(
    pdf_bytes: &[u8],
    page_ops: &[PageTransform],
) -> Result<Vec<u8>> {
    let doc = PdfDocument::parse(pdf_bytes)?;
    if page_ops.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "page_ops cannot be empty (PDF must retain at least 1 page)".into(),
        ));
    }
    if page_ops.len() > MAX_PAGE_COUNT {
        return Err(HeyHoError::SecurityViolation(format!(
            "output page count {} exceeds safety limit ({MAX_PAGE_COUNT})",
            page_ops.len()
        )));
    }

    let total = doc.page_count();
    for op in page_ops {
        if op.source_page == 0 || op.source_page > total {
            return Err(HeyHoError::InvalidFormat(format!(
                "source_page {} is out of range 1..={total}",
                op.source_page
            )));
        }
        if let Some(deg) = op.rotate_degrees {
            if !matches!(deg, 0 | 90 | 180 | 270) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid /Rotate angle {deg}; must be 0, 90, 180, or 270"
                )));
            }
        }
    }

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();
    builder.info_obj_id = builder.import_info_dict(&doc, &mut remap)?;

    for op in page_ops {
        let src_idx = op.source_page - 1;
        let page_id = builder.import_page(&doc, src_idx, &mut remap, false)?;
        if let Some(deg) = op.rotate_degrees {
            let new_angle = if op.relative_rotation {
                let existing = doc.page_rotate(src_idx)?;
                (existing + deg).rem_euclid(360)
            } else {
                deg
            };
            if let Some(PdfObject::Dict(ref mut page_dict)) = builder.objects.get_mut(&page_id) {
                page_dict.insert("Rotate".into(), PdfObject::Int(i64::from(new_angle)));
            }
        }
    }

    builder.serialize()
}

/// Adds standard ISO 32000-1 `/Annots` sticky notes (`/Subtype /Text`) and highlights
/// (`/Subtype /Highlight` with `/QuadPoints` and `/C` RGB color) onto 1-indexed pages,
/// preserving all existing page annotations.
pub fn add_pdf_annotations(pdf_bytes: &[u8], annots: &[PdfAnnotationSpec]) -> Result<Vec<u8>> {
    let doc = PdfDocument::parse(pdf_bytes)?;
    let total = doc.page_count();

    // Validate all annotation specs before mutating/writing anything.
    let mut by_page: BTreeMap<usize, Vec<&PdfAnnotationSpec>> = BTreeMap::new();
    for spec in annots {
        validate_annotation_spec(spec, total)?;
        by_page.entry(spec.page).or_default().push(spec);
    }

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();
    builder.info_obj_id = builder.import_info_dict(&doc, &mut remap)?;

    for page_idx in 0..total {
        let page_id = builder.import_page(&doc, page_idx, &mut remap, false)?;
        let page_num = page_idx + 1;
        if let Some(specs) = by_page.get(&page_num) {
            let mut new_annot_refs = Vec::with_capacity(specs.len());
            for spec in specs {
                let annot_dict = build_annotation_dict(spec, page_id);
                let annot_id = builder.add_object(PdfObject::Dict(annot_dict));
                new_annot_refs.push(PdfObject::Ref(annot_id, 0));
            }

            // Append to existing /Annots array (direct or indirect) or create a new one.
            let existing_annots = match builder.objects.get(&page_id) {
                Some(PdfObject::Dict(d)) => d.get("Annots").cloned(),
                _ => None,
            };
            let mut combined = match existing_annots {
                Some(PdfObject::Array(arr)) => arr,
                Some(PdfObject::Ref(arr_id, _)) => match builder.objects.get(&arr_id) {
                    Some(PdfObject::Array(arr)) => arr.clone(),
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            combined.extend(new_annot_refs);

            if let Some(PdfObject::Dict(ref mut page_dict)) = builder.objects.get_mut(&page_id) {
                page_dict.insert("Annots".into(), PdfObject::Array(combined));
            }
        }
    }

    builder.serialize()
}

/// Counts all `/Subtype /Type3` bitmap font dictionaries across both uncompressed and
/// PDF 1.5+ `/ObjStm`-compressed objects in `pdf_bytes`.
pub fn count_pdf_type3_fonts(pdf_bytes: &[u8]) -> Result<usize> {
    Ok(PdfDocument::parse(pdf_bytes)?.type3_bitmap_font_count())
}

/// Extracts all ISO 32000-1 sticky note (`/Subtype /Text`) and highlight (`/Subtype /Highlight`)
/// annotations from `pdf_bytes` across all pages in 1-indexed page order.
pub fn extract_pdf_annotations(pdf_bytes: &[u8]) -> Result<Vec<PdfAnnotationSpec>> {
    PdfDocument::parse(pdf_bytes)?.annotations()
}

/// Stamps diagonal watermark text, custom header/footer text, and/or `"Page X of Y"`
/// pagination onto every page by appending a graphics-state-isolated overlay content stream
/// and non-colliding Type-1 `/Font` (and optional `/ExtGState`) resources, leaving all
/// existing page streams (including compressed `/FlateDecode` streams) byte-for-byte intact.
pub fn stamp_pdf(pdf_bytes: &[u8], stamp: &PdfStampOptions) -> Result<Vec<u8>> {
    validate_stamp_options(stamp)?;
    let doc = PdfDocument::parse(pdf_bytes)?;
    let total = doc.page_count();
    if total == 0 {
        return Err(HeyHoError::InvalidFormat(
            "cannot stamp a PDF with zero pages".into(),
        ));
    }

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();
    builder.info_obj_id = builder.import_info_dict(&doc, &mut remap)?;

    let has_watermark = stamp
        .watermark_text
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_header = stamp
        .header_text
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_footer = stamp
        .footer_text
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_any_stamp = has_watermark || has_header || has_footer || stamp.include_page_numbers;

    // Shared helper objects emitted once for the entire stamped document.
    // Graphics-state isolation: prepend a `q` stream before existing page `/Contents` and open
    // the appended overlay with `Q\nq\n` so unbalanced CTM/color state in original streams cannot
    // distort watermark/header/footer overlays, while keeping original `/FlateDecode` bytes untouched.
    let q_prefix_id = if has_any_stamp {
        let mut d = BTreeMap::new();
        d.insert("Length".into(), PdfObject::Int(2));
        Some(builder.add_object(PdfObject::Stream {
            dict: d,
            data: b"q\n".to_vec(),
        }))
    } else {
        None
    };

    let bold_font_id = if has_watermark {
        let mut d = BTreeMap::new();
        d.insert("Type".into(), PdfObject::Name("Font".into()));
        d.insert("Subtype".into(), PdfObject::Name("Type1".into()));
        d.insert("BaseFont".into(), PdfObject::Name("Helvetica-Bold".into()));
        d.insert("Encoding".into(), PdfObject::Name("WinAnsiEncoding".into()));
        Some(builder.add_object(PdfObject::Dict(d)))
    } else {
        None
    };

    let regular_font_id = if has_header || has_footer || stamp.include_page_numbers {
        let mut d = BTreeMap::new();
        d.insert("Type".into(), PdfObject::Name("Font".into()));
        d.insert("Subtype".into(), PdfObject::Name("Type1".into()));
        d.insert("BaseFont".into(), PdfObject::Name("Helvetica".into()));
        d.insert("Encoding".into(), PdfObject::Name("WinAnsiEncoding".into()));
        Some(builder.add_object(PdfObject::Dict(d)))
    } else {
        None
    };

    let ext_gstate_id = if has_watermark {
        let mut d = BTreeMap::new();
        d.insert("Type".into(), PdfObject::Name("ExtGState".into()));
        d.insert("ca".into(), PdfObject::Real(stamp.watermark_opacity));
        d.insert("CA".into(), PdfObject::Real(stamp.watermark_opacity));
        Some(builder.add_object(PdfObject::Dict(d)))
    } else {
        None
    };

    for page_idx in 0..total {
        let page_id = builder.import_page(&doc, page_idx, &mut remap, false)?;
        if !has_any_stamp {
            continue;
        }
        let media_box = doc.page_media_box(page_idx)?;
        let page_num = page_idx + 1;

        // Clone and augment page's /Resources dictionary without colliding with existing aliases.
        let mut res_dict = clone_page_resources(&builder, page_id);
        let mut font_dict = clone_subdict(&builder, res_dict.get("Font"));

        let wm_font_name = if let Some(fid) = bold_font_id {
            let alias = unique_dict_key(&font_dict, "HHStampF1");
            font_dict.insert(alias.clone(), PdfObject::Ref(fid, 0));
            Some(alias)
        } else {
            None
        };
        let hf_font_name = if let Some(fid) = regular_font_id {
            let alias = unique_dict_key(&font_dict, "HHStampF2");
            font_dict.insert(alias.clone(), PdfObject::Ref(fid, 0));
            Some(alias)
        } else {
            None
        };
        if !font_dict.is_empty() {
            res_dict.insert("Font".into(), PdfObject::Dict(font_dict));
        }

        let gs_name = if let Some(gsid) = ext_gstate_id {
            let mut gs_dict = clone_subdict(&builder, res_dict.get("ExtGState"));
            let alias = unique_dict_key(&gs_dict, "HHStampGS1");
            gs_dict.insert(alias.clone(), PdfObject::Ref(gsid, 0));
            res_dict.insert("ExtGState".into(), PdfObject::Dict(gs_dict));
            Some(alias)
        } else {
            None
        };

        // Ensure /ProcSet includes /PDF and /Text if present.
        if let Some(ps_obj) = res_dict.get("ProcSet").cloned() {
            let mut ps_arr = match ps_obj {
                PdfObject::Array(a) => a,
                PdfObject::Ref(id, _) => match builder.objects.get(&id) {
                    Some(PdfObject::Array(a)) => a.clone(),
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            if !ps_arr.iter().any(|x| x.as_name() == Some("PDF")) {
                ps_arr.push(PdfObject::Name("PDF".into()));
            }
            if !ps_arr.iter().any(|x| x.as_name() == Some("Text")) {
                ps_arr.push(PdfObject::Name("Text".into()));
            }
            res_dict.insert("ProcSet".into(), PdfObject::Array(ps_arr));
        }

        // Gather existing content stream refs so we wrap them with q ... Q without touching bytes.
        let existing_streams = extract_builder_content_refs(&builder, page_id);
        let has_existing = !existing_streams.is_empty();

        let overlay_text = build_stamp_overlay_stream(
            stamp,
            media_box,
            page_num,
            total,
            has_existing,
            wm_font_name.as_deref(),
            hf_font_name.as_deref(),
            gs_name.as_deref(),
        )?;
        let overlay_bytes = overlay_text.into_bytes();
        let mut overlay_dict = BTreeMap::new();
        overlay_dict.insert("Length".into(), PdfObject::Int(overlay_bytes.len() as i64));
        let overlay_id = builder.add_object(PdfObject::Stream {
            dict: overlay_dict,
            data: overlay_bytes,
        });

        let new_contents = if has_existing {
            let mut arr = Vec::with_capacity(existing_streams.len() + 2);
            if let Some(qid) = q_prefix_id {
                arr.push(PdfObject::Ref(qid, 0));
            }
            arr.extend(existing_streams);
            arr.push(PdfObject::Ref(overlay_id, 0));
            PdfObject::Array(arr)
        } else {
            PdfObject::Ref(overlay_id, 0)
        };

        if let Some(PdfObject::Dict(ref mut page_dict)) = builder.objects.get_mut(&page_id) {
            page_dict.insert("Resources".into(), PdfObject::Dict(res_dict));
            page_dict.insert("Contents".into(), new_contents);
        }
    }

    builder.serialize()
}

/// Updates standard `/Info` metadata fields (`Title`, `Author`, `Subject`, `Keywords`,
/// `Creator`, `Producer`). Any `Some(...)` field in `meta` overwrites the corresponding
/// `/Info` key; `None` fields retain existing `/Info` values (if present).
pub fn edit_pdf_metadata(pdf_bytes: &[u8], meta: &PdfMetadata) -> Result<Vec<u8>> {
    let doc = PdfDocument::parse(pdf_bytes)?;

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();

    // Start from existing /Info dictionary if present, then apply requested updates.
    let mut info_dict: BTreeMap<String, PdfObject> = match doc.trailer.get("Info") {
        Some(v) => match doc.resolve(v)? {
            PdfObject::Dict(d) => {
                let mut cloned = BTreeMap::new();
                for (k, val) in d {
                    let resolved_val = builder.import_object(&doc, val, &mut remap, 0, false)?;
                    cloned.insert(k.clone(), resolved_val);
                }
                cloned
            }
            _ => BTreeMap::new(),
        },
        None => BTreeMap::new(),
    };

    let apply_field = |dict: &mut BTreeMap<String, PdfObject>, key: &str, val: &Option<String>| {
        if let Some(text) = val {
            dict.insert(
                key.to_string(),
                PdfObject::String(encode_pdf_text_string(text)),
            );
        }
    };
    apply_field(&mut info_dict, "Title", &meta.title);
    apply_field(&mut info_dict, "Author", &meta.author);
    apply_field(&mut info_dict, "Subject", &meta.subject);
    apply_field(&mut info_dict, "Keywords", &meta.keywords);
    apply_field(&mut info_dict, "Creator", &meta.creator);
    apply_field(&mut info_dict, "Producer", &meta.producer);

    if !info_dict.is_empty() {
        let info_id = builder.add_object(PdfObject::Dict(info_dict));
        builder.info_obj_id = Some(info_id);
    }

    for page_idx in 0..doc.page_count() {
        builder.import_page(&doc, page_idx, &mut remap, false)?;
    }

    builder.serialize()
}

/// Scrubs ALL `/Info`, `/Metadata` (XMP streams at catalog, page, and resource level),
/// `/PieceInfo`, and `/ID` metadata leaks from a PDF for blind peer review and POPIA hygiene.
pub fn scrub_pdf_metadata(pdf_bytes: &[u8]) -> Result<Vec<u8>> {
    let doc = PdfDocument::parse(pdf_bytes)?;

    let mut builder = PdfBuilder::new();
    let mut remap = BTreeMap::new();
    // Explicitly omit `/Info` (and trailer `/ID`, never emitted by `PdfBuilder::serialize`) while
    // recursively stripping `/Metadata` (XMP) and `/PieceInfo` from every imported dict/stream.
    builder.info_obj_id = None;

    for page_idx in 0..doc.page_count() {
        builder.import_page(&doc, page_idx, &mut remap, true)?;
    }

    builder.serialize()
}

// ============================================================================
// Validation & Helper Builders
// ============================================================================

fn validate_input_size(len: usize) -> Result<()> {
    if len > MAX_PDF_INPUT_BYTES {
        return Err(HeyHoError::SecurityViolation(format!(
            "PDF input size {len} bytes exceeds 100 MiB ({MAX_PDF_INPUT_BYTES} bytes) fail-closed limit"
        )));
    }
    Ok(())
}

fn validate_annotation_spec(spec: &PdfAnnotationSpec, total_pages: usize) -> Result<()> {
    if spec.page == 0 || spec.page > total_pages {
        return Err(HeyHoError::InvalidFormat(format!(
            "annotation page {} is out of range 1..={total_pages}",
            spec.page
        )));
    }
    if spec.rect.iter().any(|v| !v.is_finite()) {
        return Err(HeyHoError::InvalidFormat(
            "annotation rect coordinates must be finite".into(),
        ));
    }
    if spec.rect[0] > spec.rect[2] || spec.rect[1] > spec.rect[3] {
        return Err(HeyHoError::InvalidFormat(format!(
            "annotation rect {:?} must satisfy llx <= urx and lly <= ury",
            spec.rect
        )));
    }
    if spec
        .color
        .iter()
        .any(|&c| !c.is_finite() || !(0.0..=1.0).contains(&c))
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "annotation RGB color {:?} components must be finite and in 0.0..=1.0",
            spec.color
        )));
    }
    if let Some(ref qp) = spec.quad_points {
        if qp.is_empty() || qp.len() % 8 != 0 || qp.iter().any(|v| !v.is_finite()) {
            return Err(HeyHoError::InvalidFormat(
                "annotation /QuadPoints must be a non-empty multiple of 8 finite coordinates"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn build_annotation_dict(
    spec: &PdfAnnotationSpec,
    page_obj_id: u32,
) -> BTreeMap<String, PdfObject> {
    let mut d = BTreeMap::new();
    d.insert("Type".into(), PdfObject::Name("Annot".into()));
    d.insert("P".into(), PdfObject::Ref(page_obj_id, 0));
    d.insert(
        "Rect".into(),
        PdfObject::Array(spec.rect.iter().map(|&v| PdfObject::Real(v)).collect()),
    );
    d.insert(
        "Contents".into(),
        PdfObject::String(encode_pdf_text_string(&spec.contents)),
    );
    d.insert(
        "C".into(),
        PdfObject::Array(spec.color.iter().map(|&v| PdfObject::Real(v)).collect()),
    );
    // Bit 3 (value 4) = Print flag per ISO 32000-1 Table 165.
    d.insert("F".into(), PdfObject::Int(4));
    d.insert(
        "Border".into(),
        PdfObject::Array(vec![
            PdfObject::Int(0),
            PdfObject::Int(0),
            PdfObject::Int(0),
        ]),
    );
    if let Some(ref author) = spec.author {
        d.insert(
            "T".into(),
            PdfObject::String(encode_pdf_text_string(author)),
        );
    }

    match spec.kind {
        PdfAnnotationKind::Text => {
            d.insert("Subtype".into(), PdfObject::Name("Text".into()));
            d.insert("Name".into(), PdfObject::Name("Comment".into()));
            d.insert("Open".into(), PdfObject::Bool(false));
        }
        PdfAnnotationKind::Highlight => {
            d.insert("Subtype".into(), PdfObject::Name("Highlight".into()));
            let [llx, lly, urx, ury] = spec.rect;
            let qp = spec
                .quad_points
                .clone()
                .unwrap_or_else(|| vec![llx, ury, urx, ury, llx, lly, urx, lly]);
            d.insert(
                "QuadPoints".into(),
                PdfObject::Array(qp.into_iter().map(PdfObject::Real).collect()),
            );
        }
    }
    d
}

fn validate_stamp_options(opt: &PdfStampOptions) -> Result<()> {
    if !opt.watermark_angle_deg.is_finite() {
        return Err(HeyHoError::InvalidFormat(
            "watermark_angle_deg must be finite".into(),
        ));
    }
    if !opt.watermark_font_size.is_finite()
        || opt.watermark_font_size <= 0.0
        || opt.watermark_font_size > 400.0
    {
        return Err(HeyHoError::InvalidFormat(
            "watermark_font_size must be finite and in (0, 400]".into(),
        ));
    }
    if !opt.watermark_opacity.is_finite() || !(0.0..=1.0).contains(&opt.watermark_opacity) {
        return Err(HeyHoError::InvalidFormat(
            "watermark_opacity must be finite and in 0.0..=1.0".into(),
        ));
    }
    if opt
        .watermark_color
        .iter()
        .any(|&c| !c.is_finite() || !(0.0..=1.0).contains(&c))
    {
        return Err(HeyHoError::InvalidFormat(
            "watermark_color RGB channels must be finite and in 0.0..=1.0".into(),
        ));
    }
    if !opt.header_footer_font_size.is_finite()
        || opt.header_footer_font_size <= 0.0
        || opt.header_footer_font_size > 144.0
    {
        return Err(HeyHoError::InvalidFormat(
            "header_footer_font_size must be finite and in (0, 144]".into(),
        ));
    }
    if opt
        .header_footer_color
        .iter()
        .any(|&c| !c.is_finite() || !(0.0..=1.0).contains(&c))
    {
        return Err(HeyHoError::InvalidFormat(
            "header_footer_color RGB channels must be finite and in 0.0..=1.0".into(),
        ));
    }
    Ok(())
}

fn validate_media_box(media_box: [f64; 4]) -> Result<[f64; 4]> {
    let [llx, lly, urx, ury] = media_box;
    if media_box
        .iter()
        .any(|v| !v.is_finite() || v.abs() > MAX_MEDIA_BOX_COORD)
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "PDF /MediaBox {media_box:?} coordinates must be finite and within ±{MAX_MEDIA_BOX_COORD} pt"
        )));
    }
    let min_x = llx.min(urx);
    let max_x = llx.max(urx);
    let min_y = lly.min(ury);
    let max_y = lly.max(ury);
    let width = max_x - min_x;
    let height = max_y - min_y;
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "PDF /MediaBox {media_box:?} has non-positive or non-finite dimensions ({width} x {height})"
        )));
    }
    Ok([min_x, min_y, max_x, max_y])
}

#[allow(clippy::too_many_arguments)]
fn build_stamp_overlay_stream(
    stamp: &PdfStampOptions,
    media_box: [f64; 4],
    page_num: usize,
    total_pages: usize,
    closes_prefix_q: bool,
    wm_font: Option<&str>,
    hf_font: Option<&str>,
    gs_name: Option<&str>,
) -> Result<String> {
    let [llx, lly, urx, ury] = validate_media_box(media_box)?;
    let width = (urx - llx).max(72.0);
    let height = (ury - lly).max(72.0);
    let cx = llx + width * 0.5;
    let cy = lly + height * 0.5;
    if !width.is_finite() || !height.is_finite() || !cx.is_finite() || !cy.is_finite() {
        return Err(HeyHoError::InvalidFormat(
            "PDF /MediaBox geometry overflowed finite f64 bounds".into(),
        ));
    }

    let mut s = String::with_capacity(512);
    if closes_prefix_q {
        s.push_str("Q\n");
    }
    s.push_str("q\n");

    // 1. Diagonal watermark
    if let (Some(wm_raw), Some(fname)) = (stamp.watermark_text.as_deref(), wm_font) {
        let wm = expand_stamp_placeholders(wm_raw.trim(), page_num, total_pages);
        if !wm.is_empty() {
            let diag = width.hypot(height) * 0.78;
            if !diag.is_finite() || diag <= 0.0 {
                return Err(HeyHoError::InvalidFormat(
                    "PDF /MediaBox diagonal overflowed finite f64 bounds".into(),
                ));
            }
            let raw_w = measure_helvetica_width(&wm, stamp.watermark_font_size, true).max(1.0);
            let eff_size = if raw_w > diag {
                (stamp.watermark_font_size * (diag / raw_w)).max(10.0)
            } else {
                stamp.watermark_font_size
            };
            let text_w = measure_helvetica_width(&wm, eff_size, true);
            let rad = stamp.watermark_angle_deg.to_radians();
            let cos_a = rad.cos();
            let sin_a = rad.sin();
            let [r, g, b] = stamp.watermark_color;
            let escaped = encode_pdf_winansi_literal(&wm);

            s.push_str("q\n");
            if let Some(gs) = gs_name {
                let _ = writeln!(s, "/{gs} gs");
            }
            let _ = writeln!(
                s,
                "{r:.3} {g:.3} {b:.3} rg\n1 0 0 1 {cx:.2} {cy:.2} cm\n{cos_a:.5} {sin_a:.5} {neg_sin:.5} {cos_a:.5} 0 0 cm\nBT /{fname} {eff_size:.2} Tf 1 0 0 1 {tx:.2} {ty:.2} Tm ({escaped}) Tj ET\nQ",
                neg_sin = -sin_a,
                tx = -text_w * 0.5,
                ty = -eff_size * 0.35,
            );
        }
    }

    // 2. Header / Footer / Page X of Y
    if let Some(fname) = hf_font {
        let fsize = stamp.header_footer_font_size;
        let [r, g, b] = stamp.header_footer_color;
        let margin_x = (width * 0.06).clamp(24.0, 56.0);

        if let Some(hdr_raw) = stamp.header_text.as_deref() {
            let hdr = expand_stamp_placeholders(hdr_raw.trim(), page_num, total_pages);
            if !hdr.is_empty() {
                let tw = measure_helvetica_width(&hdr, fsize, false);
                let x = (llx + (width - tw) * 0.5).max(llx + margin_x);
                let y = (ury - 24.0).max(lly + 12.0);
                let escaped = encode_pdf_winansi_literal(&hdr);
                let _ = writeln!(
                    s,
                    "BT {r:.3} {g:.3} {b:.3} rg /{fname} {fsize:.2} Tf 1 0 0 1 {x:.2} {y:.2} Tm ({escaped}) Tj ET"
                );
            }
        }

        let footer_str = stamp
            .footer_text
            .as_deref()
            .map(|t| expand_stamp_placeholders(t.trim(), page_num, total_pages))
            .filter(|t| !t.is_empty());

        let page_num_str = if stamp.include_page_numbers {
            let tpl = stamp
                .page_number_format
                .as_deref()
                .unwrap_or("Page {page} of {total}");
            let rendered = expand_stamp_placeholders(tpl, page_num, total_pages);
            (!rendered.is_empty()).then_some(rendered)
        } else {
            None
        };

        let footer_y = lly + 16.0;
        match (footer_str, page_num_str) {
            (Some(ft), Some(pn)) => {
                // Place custom footer left-aligned and "Page X of Y" right-aligned so they never collide.
                let ft_esc = encode_pdf_winansi_literal(&ft);
                let pn_w = measure_helvetica_width(&pn, fsize, false);
                let pn_x = (urx - margin_x - pn_w).max(llx + margin_x);
                let pn_esc = encode_pdf_winansi_literal(&pn);
                let _ = writeln!(
                    s,
                    "BT {r:.3} {g:.3} {b:.3} rg /{fname} {fsize:.2} Tf 1 0 0 1 {fx:.2} {footer_y:.2} Tm ({ft_esc}) Tj ET",
                    fx = llx + margin_x,
                );
                let _ = writeln!(
                    s,
                    "BT {r:.3} {g:.3} {b:.3} rg /{fname} {fsize:.2} Tf 1 0 0 1 {pn_x:.2} {footer_y:.2} Tm ({pn_esc}) Tj ET"
                );
            }
            (Some(ft), None) => {
                let tw = measure_helvetica_width(&ft, fsize, false);
                let x = (llx + (width - tw) * 0.5).max(llx + margin_x);
                let ft_esc = encode_pdf_winansi_literal(&ft);
                let _ = writeln!(
                    s,
                    "BT {r:.3} {g:.3} {b:.3} rg /{fname} {fsize:.2} Tf 1 0 0 1 {x:.2} {footer_y:.2} Tm ({ft_esc}) Tj ET"
                );
            }
            (None, Some(pn)) => {
                let tw = measure_helvetica_width(&pn, fsize, false);
                let x = (llx + (width - tw) * 0.5).max(llx + margin_x);
                let pn_esc = encode_pdf_winansi_literal(&pn);
                let _ = writeln!(
                    s,
                    "BT {r:.3} {g:.3} {b:.3} rg /{fname} {fsize:.2} Tf 1 0 0 1 {x:.2} {footer_y:.2} Tm ({pn_esc}) Tj ET"
                );
            }
            (None, None) => {}
        }
    }

    s.push_str("Q\n");
    Ok(s)
}

fn expand_stamp_placeholders(template: &str, page: usize, total: usize) -> String {
    template
        .replace("{page}", &page.to_string())
        .replace("{total}", &total.to_string())
}

fn measure_helvetica_width(text: &str, size: f64, bold: bool) -> f64 {
    let bold_factor = if bold { 1.05 } else { 1.0 };
    let mut total = 0.0f64;
    for ch in text.chars() {
        let code = ch as u32;
        let units = if (0x20..=0x7E).contains(&code) {
            f64::from(HELVETICA_WIDTHS[(code - 0x20) as usize])
        } else {
            556.0
        };
        total += (units / 1000.0) * size * bold_factor;
    }
    total
}

fn clone_page_resources(builder: &PdfBuilder, page_id: u32) -> BTreeMap<String, PdfObject> {
    let Some(PdfObject::Dict(page_dict)) = builder.objects.get(&page_id) else {
        return BTreeMap::new();
    };
    clone_subdict(builder, page_dict.get("Resources"))
}

fn clone_subdict(builder: &PdfBuilder, obj: Option<&PdfObject>) -> BTreeMap<String, PdfObject> {
    match obj {
        Some(PdfObject::Dict(d)) => d.clone(),
        Some(PdfObject::Ref(id, _)) => match builder.objects.get(id) {
            Some(PdfObject::Dict(d)) => d.clone(),
            _ => BTreeMap::new(),
        },
        _ => BTreeMap::new(),
    }
}

fn unique_dict_key(dict: &BTreeMap<String, PdfObject>, base: &str) -> String {
    if !dict.contains_key(base) {
        return base.to_string();
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base}_{n}");
        if !dict.contains_key(&cand) {
            return cand;
        }
        n += 1;
    }
}

fn extract_builder_content_refs(builder: &PdfBuilder, page_id: u32) -> Vec<PdfObject> {
    let Some(PdfObject::Dict(page_dict)) = builder.objects.get(&page_id) else {
        return Vec::new();
    };
    match page_dict.get("Contents") {
        Some(PdfObject::Ref(cid, _)) => match builder.objects.get(cid) {
            Some(PdfObject::Array(arr)) => arr.clone(),
            Some(PdfObject::Stream { .. }) => vec![PdfObject::Ref(*cid, 0)],
            _ => Vec::new(),
        },
        Some(PdfObject::Array(arr)) => arr.clone(),
        _ => Vec::new(),
    }
}

fn extract_rect(doc: &PdfDocument, obj: Option<&PdfObject>) -> Result<Option<[f64; 4]>> {
    let Some(v) = extract_f64_vec(doc, obj)? else {
        return Ok(None);
    };
    if v.len() == 4 {
        Ok(Some([v[0], v[1], v[2], v[3]]))
    } else {
        Ok(None)
    }
}

fn extract_rgb_color(doc: &PdfDocument, obj: Option<&PdfObject>) -> Result<Option<[f64; 3]>> {
    let Some(v) = extract_f64_vec(doc, obj)? else {
        return Ok(None);
    };
    match v.len() {
        3 => Ok(Some([v[0], v[1], v[2]])),
        1 => Ok(Some([v[0], v[0], v[0]])),
        4 => {
            // CMYK -> RGB conversion per ISO 32000-1 §10.3.5
            let (c, m, y, k) = (v[0], v[1], v[2], v[3]);
            Ok(Some([
                1.0 - (c + k).min(1.0),
                1.0 - (m + k).min(1.0),
                1.0 - (y + k).min(1.0),
            ]))
        }
        _ => Ok(None),
    }
}

fn extract_f64_vec(doc: &PdfDocument, obj: Option<&PdfObject>) -> Result<Option<Vec<f64>>> {
    let Some(o) = obj else {
        return Ok(None);
    };
    let Some(arr) = doc.resolve(o)?.as_array() else {
        return Ok(None);
    };
    let mut vals = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(num) = doc.resolve(item)?.as_f64() else {
            return Ok(None);
        };
        vals.push(num);
    }
    Ok(Some(vals))
}

// ============================================================================
// Pure-Rust PDF Builder & Serializer (%PDF-1.4, Exact 20-Byte xref)
// ============================================================================

struct PdfBuilder {
    next_id: u32,
    objects: BTreeMap<u32, PdfObject>,
    page_ids: Vec<u32>,
    info_obj_id: Option<u32>,
}

impl PdfBuilder {
    fn new() -> Self {
        // Reserve 1 = /Catalog, 2 = /Pages root.
        Self {
            next_id: 3,
            objects: BTreeMap::new(),
            page_ids: Vec::new(),
            info_obj_id: None,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn add_object(&mut self, obj: PdfObject) -> u32 {
        let id = self.alloc_id();
        self.objects.insert(id, obj);
        id
    }

    /// Imports `/Info` dictionary from `src` (if present), returning its new object ID.
    fn import_info_dict(
        &mut self,
        src: &PdfDocument,
        remap: &mut BTreeMap<(u32, u16), u32>,
    ) -> Result<Option<u32>> {
        let Some(info_val) = src.trailer.get("Info") else {
            return Ok(None);
        };
        let resolved = src.resolve(info_val)?;
        let Some(dict) = resolved.as_dict() else {
            return Ok(None);
        };
        let mut new_dict = BTreeMap::new();
        for (k, v) in dict {
            let imported = self.import_object(src, v, remap, 0, false)?;
            new_dict.insert(k.clone(), imported);
        }
        if new_dict.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.add_object(PdfObject::Dict(new_dict))))
    }

    /// Imports a single page `page_idx` from `src`, materializing inherited `/MediaBox`,
    /// `/CropBox`, `/Resources`, and `/Rotate`, renumbering all transitive object references,
    /// rewiring `/Parent` -> `2 0 R` and annotation `/P` -> `new_page_id`, and optionally
    /// stripping `/Metadata` and `/PieceInfo` everywhere when `scrub_metadata` is `true`.
    fn import_page(
        &mut self,
        src: &PdfDocument,
        page_idx: usize,
        remap: &mut BTreeMap<(u32, u16), u32>,
        scrub_metadata: bool,
    ) -> Result<u32> {
        let fp = src.pages.get(page_idx).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("page index {page_idx} out of bounds"))
        })?;
        let src_page_dict = src.resolve_dict_ref(fp.obj_ref)?;
        let new_page_id = self.alloc_id();

        let mut new_dict = BTreeMap::new();
        new_dict.insert("Type".into(), PdfObject::Name("Page".into()));
        new_dict.insert("Parent".into(), PdfObject::Ref(2, 0));

        for (k, v) in src_page_dict {
            if matches!(
                k.as_str(),
                "Type" | "Parent" | "Annots" | "B" | "StructParents"
            ) {
                continue;
            }
            if scrub_metadata && matches!(k.as_str(), "Metadata" | "PieceInfo") {
                continue;
            }
            let imported = self.import_object(src, v, remap, 0, scrub_metadata)?;
            new_dict.insert(k.clone(), imported);
        }

        // Materialize inherited attributes if not directly set on this leaf page.
        if !new_dict.contains_key("MediaBox") {
            let mb = match fp.inherited_media_box {
                Some(ref o) => self.import_object(src, o, remap, 0, scrub_metadata)?,
                None => PdfObject::Array(
                    DEFAULT_MEDIA_BOX
                        .iter()
                        .map(|&v| PdfObject::Real(v))
                        .collect(),
                ),
            };
            new_dict.insert("MediaBox".into(), mb);
        }
        if !new_dict.contains_key("CropBox") {
            if let Some(ref cb) = fp.inherited_crop_box {
                let imported = self.import_object(src, cb, remap, 0, scrub_metadata)?;
                new_dict.insert("CropBox".into(), imported);
            }
        }
        if !new_dict.contains_key("Resources") {
            let res = match fp.inherited_resources {
                Some(ref r) => self.import_object(src, r, remap, 0, scrub_metadata)?,
                None => PdfObject::Dict(BTreeMap::new()),
            };
            new_dict.insert("Resources".into(), res);
        }
        if !new_dict.contains_key("Rotate") {
            if let Some(ref rot) = fp.inherited_rotate {
                let imported = self.import_object(src, rot, remap, 0, scrub_metadata)?;
                new_dict.insert("Rotate".into(), imported);
            }
        }

        // Clone page annotations freshly per page instance so duplicate page copies stay
        // independent and every annotation's `/P` points strictly to `new_page_id`.
        if let Some(annots_obj) = src_page_dict.get("Annots") {
            if let Some(annot_items) = src.resolve(annots_obj)?.as_array() {
                let mut cloned_annots = Vec::with_capacity(annot_items.len());
                for item in annot_items {
                    let resolved = src.resolve(item)?;
                    if let Some(adict) = resolved.as_dict() {
                        let mut new_adict = BTreeMap::new();
                        for (ak, av) in adict {
                            if ak == "P" {
                                new_adict.insert("P".into(), PdfObject::Ref(new_page_id, 0));
                                continue;
                            }
                            if scrub_metadata && matches!(ak.as_str(), "Metadata" | "PieceInfo") {
                                continue;
                            }
                            let imp_val = self.import_object(src, av, remap, 0, scrub_metadata)?;
                            new_adict.insert(ak.clone(), imp_val);
                        }
                        let aid = self.add_object(PdfObject::Dict(new_adict));
                        cloned_annots.push(PdfObject::Ref(aid, 0));
                    }
                }
                if !cloned_annots.is_empty() {
                    new_dict.insert("Annots".into(), PdfObject::Array(cloned_annots));
                }
            }
        }

        self.objects.insert(new_page_id, PdfObject::Dict(new_dict));
        self.page_ids.push(new_page_id);
        Ok(new_page_id)
    }

    fn import_object(
        &mut self,
        src: &PdfDocument,
        obj: &PdfObject,
        remap: &mut BTreeMap<(u32, u16), u32>,
        depth: usize,
        scrub_metadata: bool,
    ) -> Result<PdfObject> {
        if depth > MAX_PARSE_DEPTH {
            return Err(HeyHoError::InvalidFormat(
                "PDF object graph exceeded maximum nesting depth during rewrite".into(),
            ));
        }
        match obj {
            PdfObject::Null
            | PdfObject::Bool(_)
            | PdfObject::Int(_)
            | PdfObject::Real(_)
            | PdfObject::Name(_)
            | PdfObject::String(_) => Ok(obj.clone()),
            PdfObject::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.import_object(src, item, remap, depth + 1, scrub_metadata)?);
                }
                Ok(PdfObject::Array(out))
            }
            PdfObject::Dict(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    if scrub_metadata && matches!(k.as_str(), "Metadata" | "PieceInfo") {
                        continue;
                    }
                    // Prevent stray /Parent pointers from pulling unrelated /Pages subtrees.
                    if k == "Parent"
                        && map
                            .get("Type")
                            .and_then(PdfObject::as_name)
                            .is_some_and(|t| t == "Page" || t == "Pages")
                    {
                        continue;
                    }
                    out.insert(
                        k.clone(),
                        self.import_object(src, v, remap, depth + 1, scrub_metadata)?,
                    );
                }
                Ok(PdfObject::Dict(out))
            }
            PdfObject::Stream { dict, data } => {
                // Transparent raw-byte pass-through: keep compressed `/FlateDecode` (or uncompressed)
                // bytes verbatim without recompression while recomputing exact direct `/Length`.
                let mut new_dict = BTreeMap::new();
                for (k, v) in dict {
                    if k == "Length" {
                        continue;
                    }
                    if scrub_metadata && matches!(k.as_str(), "Metadata" | "PieceInfo") {
                        continue;
                    }
                    new_dict.insert(
                        k.clone(),
                        self.import_object(src, v, remap, depth + 1, scrub_metadata)?,
                    );
                }
                new_dict.insert("Length".into(), PdfObject::Int(data.len() as i64));
                Ok(PdfObject::Stream {
                    dict: new_dict,
                    data: data.clone(),
                })
            }
            PdfObject::Ref(old_id, old_gen) => {
                // Collision-free indirect object renumbering: insert the freshly allocated `new_id`
                // into `remap` BEFORE recursing so cyclic or shared references converge onto one ID.
                if let Some(&new_id) = remap.get(&(*old_id, *old_gen)) {
                    return Ok(PdfObject::Ref(new_id, 0));
                }
                let new_id = self.alloc_id();
                remap.insert((*old_id, *old_gen), new_id);
                let imported = match src.objects.get(&(*old_id, *old_gen)) {
                    Some(target) => {
                        self.import_object(src, target, remap, depth + 1, scrub_metadata)?
                    }
                    None => PdfObject::Null,
                };
                self.objects.insert(new_id, imported);
                Ok(PdfObject::Ref(new_id, 0))
            }
        }
    }

    fn serialize(mut self) -> Result<Vec<u8>> {
        if self.page_ids.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "cannot serialize a PDF with zero pages".into(),
            ));
        }

        // 1 = /Catalog
        let mut catalog = BTreeMap::new();
        catalog.insert("Type".into(), PdfObject::Name("Catalog".into()));
        catalog.insert("Pages".into(), PdfObject::Ref(2, 0));
        self.objects.insert(1, PdfObject::Dict(catalog));

        // 2 = /Pages
        let kids: Vec<PdfObject> = self
            .page_ids
            .iter()
            .map(|&pid| PdfObject::Ref(pid, 0))
            .collect();
        let mut pages = BTreeMap::new();
        pages.insert("Type".into(), PdfObject::Name("Pages".into()));
        pages.insert("Kids".into(), PdfObject::Array(kids));
        pages.insert("Count".into(), PdfObject::Int(self.page_ids.len() as i64));
        self.objects.insert(2, PdfObject::Dict(pages));

        let total_objects = (self.next_id - 1) as usize;
        let mut out = Vec::with_capacity(16 * 1024);
        // %PDF-1.4 header + 4 high-bit binary comment bytes per ISO 32000-1 §7.5.2.
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets = vec![0usize; total_objects + 1];
        for (id, slot) in offsets.iter_mut().enumerate().skip(1).take(total_objects) {
            *slot = out.len();
            let hdr = format!("{id} 0 obj\n");
            out.extend_from_slice(hdr.as_bytes());
            let obj = self.objects.get(&(id as u32)).unwrap_or(&PdfObject::Null);
            serialize_pdf_object(obj, &mut out);
            out.extend_from_slice(b"\nendobj\n");
        }

        // Exact 20-byte xref table entries per ISO 32000-1 §7.5.4 (`%010d 00000 n \n`),
        // followed by `/Size`, `/Root`, optional `/Info` (omitting `/ID`), `startxref`, and `%%EOF`.
        let xref_offset = out.len();
        let xref_hdr = format!("xref\n0 {}\n", total_objects + 1);
        out.extend_from_slice(xref_hdr.as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for &off in offsets.iter().skip(1) {
            let line = format!("{off:010} 00000 n \n");
            out.extend_from_slice(line.as_bytes());
        }

        // Trailer + startxref + %%EOF.
        out.extend_from_slice(b"trailer\n<< /Size ");
        out.extend_from_slice((total_objects + 1).to_string().as_bytes());
        out.extend_from_slice(b" /Root 1 0 R");
        if let Some(info_id) = self.info_obj_id {
            let info_ref = format!(" /Info {info_id} 0 R");
            out.extend_from_slice(info_ref.as_bytes());
        }
        let tail = format!(" >>\nstartxref\n{xref_offset}\n%%EOF\n");
        out.extend_from_slice(tail.as_bytes());
        Ok(out)
    }
}

fn serialize_pdf_object(obj: &PdfObject, out: &mut Vec<u8>) {
    match obj {
        PdfObject::Null => out.extend_from_slice(b"null"),
        PdfObject::Bool(true) => out.extend_from_slice(b"true"),
        PdfObject::Bool(false) => out.extend_from_slice(b"false"),
        PdfObject::Int(v) => out.extend_from_slice(v.to_string().as_bytes()),
        PdfObject::Real(v) => out.extend_from_slice(format_pdf_real(*v).as_bytes()),
        PdfObject::Name(name) => {
            out.push(b'/');
            for &b in name.as_bytes() {
                if (0x21..=0x7E).contains(&b) && !is_pdf_delimiter(b) && b != b'#' {
                    out.push(b);
                } else {
                    let esc = format!("#{b:02X}");
                    out.extend_from_slice(esc.as_bytes());
                }
            }
        }
        PdfObject::String(bytes) => {
            out.push(b'(');
            for &b in bytes {
                match b {
                    b'(' => out.extend_from_slice(b"\\("),
                    b')' => out.extend_from_slice(b"\\)"),
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    0x20..=0x7E => out.push(b),
                    other => {
                        let oct = format!("\\{other:03o}");
                        out.extend_from_slice(oct.as_bytes());
                    }
                }
            }
            out.push(b')');
        }
        PdfObject::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                serialize_pdf_object(item, out);
            }
            out.push(b']');
        }
        PdfObject::Dict(map) => {
            out.extend_from_slice(b"<< ");
            for (k, v) in map {
                serialize_pdf_object(&PdfObject::Name(k.clone()), out);
                out.push(b' ');
                serialize_pdf_object(v, out);
                out.push(b' ');
            }
            out.extend_from_slice(b">>");
        }
        PdfObject::Stream { dict, data } => {
            let mut d = dict.clone();
            d.insert("Length".into(), PdfObject::Int(data.len() as i64));
            serialize_pdf_object(&PdfObject::Dict(d), out);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\nendstream");
        }
        PdfObject::Ref(id, gen_num) => {
            let s = format!("{id} {gen_num} R");
            out.extend_from_slice(s.as_bytes());
        }
    }
}

fn format_pdf_real(v: f64) -> String {
    if !v.is_finite() {
        return "0".to_string();
    }
    let mut s = format!("{v:.6}");
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    if s == "-0" || s.is_empty() {
        "0".to_string()
    } else {
        s
    }
}

// ============================================================================
// Pure-Rust Binary-Safe PDF Lexer, XRef & Indirect Object Parser
// ============================================================================

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn trailer_has_encrypt(trailer: &BTreeMap<String, PdfObject>) -> bool {
    matches!(trailer.get("Encrypt"), Some(obj) if !matches!(obj, PdfObject::Null))
}

/// Scans trailing `trailer` dictionaries for `/Encrypt` as a fail-closed pre-check before
/// structural xref errors can mask an encrypted PDF.
fn reject_raw_encrypted_trailer(data: &[u8]) -> Result<()> {
    let mut search_end = data.len();
    let mut checks = 0usize;
    while checks < 16 {
        let Some(pos) = rfind_bytes(&data[..search_end], b"trailer") else {
            break;
        };
        let after = pos + b"trailer".len();
        let before_ok = pos == 0 || is_pdf_whitespace(data[pos - 1]);
        let after_ok = after < data.len()
            && (is_pdf_whitespace(data[after]) || data[after] == b'<' || data[after] == b'%');
        if before_ok && after_ok {
            let mut cur = PdfCursor::new(data, after);
            if let Ok(PdfObject::Dict(d)) = cur.parse_object(0) {
                if trailer_has_encrypt(&d) {
                    return Err(HeyHoError::SecurityViolation(
                        "encrypted PDF (/Encrypt) is rejected (fail-closed)".into(),
                    ));
                }
            }
        }
        if pos == 0 {
            break;
        }
        search_end = pos;
        checks += 1;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XRefLoc {
    /// Type 1: uncompressed indirect object at byte `offset` with generation `gen_num`.
    Uncompressed { offset: usize, gen_num: u16 },
    /// Type 2: compressed object (generation 0) stored in `/ObjStm` `objstm_id` at `index`.
    Compressed { objstm_id: u32, index: u32 },
}

fn count_type3_in_object(obj: &PdfObject, depth: usize) -> usize {
    if depth > MAX_PARSE_DEPTH {
        return 0;
    }
    match obj {
        PdfObject::Dict(d) | PdfObject::Stream { dict: d, .. } => {
            let mut n = usize::from(d.get("Subtype").and_then(PdfObject::as_name) == Some("Type3"));
            for v in d.values() {
                n += count_type3_in_object(v, depth + 1);
            }
            n
        }
        PdfObject::Array(items) => items
            .iter()
            .map(|v| count_type3_in_object(v, depth + 1))
            .sum(),
        _ => 0,
    }
}

fn resolve_simple_int(obj: &PdfObject, objects: &BTreeMap<(u32, u16), PdfObject>) -> Option<i64> {
    match obj {
        PdfObject::Int(v) => Some(*v),
        PdfObject::Ref(id, gen_num) => match objects.get(&(*id, *gen_num)) {
            Some(PdfObject::Int(v)) => Some(*v),
            _ => None,
        },
        _ => None,
    }
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ai = i32::from(a);
    let bi = i32::from(b);
    let ci = i32::from(c);
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decodes an `/XRef` or `/ObjStm` stream (uncompressed or `/FlateDecode` with optional
/// `/DecodeParms` PNG Predictor 10–15 including `/Predictor 12` Up filter and TIFF Predictor 2),
/// strictly bounded by `max_bytes` to prevent Zip-Bomb DoS.
fn decode_pdf_meta_stream(
    dict: &BTreeMap<String, PdfObject>,
    raw: &[u8],
    objects: Option<&BTreeMap<(u32, u16), PdfObject>>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let filter_name: Option<&str> = match dict.get("Filter") {
        None | Some(PdfObject::Null) => None,
        Some(PdfObject::Name(n)) => Some(n.as_str()),
        Some(PdfObject::Array(arr)) if arr.is_empty() => None,
        Some(PdfObject::Array(arr)) if arr.len() == 1 => arr[0].as_name(),
        Some(_) => {
            return Err(HeyHoError::InvalidFormat(
                "unsupported multi-stage or non-name /Filter on PDF metadata stream".into(),
            ))
        }
    };

    let inflated = match filter_name {
        None => {
            if raw.len() > max_bytes {
                return Err(HeyHoError::SecurityViolation(format!(
                    "PDF metadata stream length {} exceeds safety budget ({max_bytes} bytes)",
                    raw.len()
                )));
            }
            raw.to_vec()
        }
        Some("FlateDecode" | "Fl") => inflate_pdf_flate(raw, max_bytes)?,
        Some(other) => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported /Filter /{other} on PDF metadata stream"
            )))
        }
    };

    // Resolve optional `/DecodeParms` (direct dict, 1-element array, or indirect reference).
    let parms_dict: Option<&BTreeMap<String, PdfObject>> = match dict.get("DecodeParms") {
        None | Some(PdfObject::Null) => None,
        Some(PdfObject::Dict(d)) => Some(d),
        Some(PdfObject::Ref(id, gen_num)) => objects
            .and_then(|m| m.get(&(*id, *gen_num)))
            .and_then(PdfObject::as_dict),
        Some(PdfObject::Array(arr)) => arr.first().and_then(|first| match first {
            PdfObject::Dict(d) => Some(d),
            PdfObject::Ref(id, gen_num) => objects
                .and_then(|m| m.get(&(*id, *gen_num)))
                .and_then(PdfObject::as_dict),
            _ => None,
        }),
        Some(_) => None,
    };

    let Some(parms) = parms_dict else {
        return Ok(inflated);
    };
    let predictor = parms
        .get("Predictor")
        .and_then(PdfObject::as_i64)
        .unwrap_or(1);
    if predictor <= 1 {
        return Ok(inflated);
    }

    let columns_i64 = parms
        .get("Columns")
        .and_then(PdfObject::as_i64)
        .unwrap_or(1);
    let colors_i64 = parms.get("Colors").and_then(PdfObject::as_i64).unwrap_or(1);
    let bpc_i64 = parms
        .get("BitsPerComponent")
        .and_then(PdfObject::as_i64)
        .unwrap_or(8);

    if !(1..=65_536).contains(&columns_i64)
        || !(1..=16).contains(&colors_i64)
        || !matches!(bpc_i64, 1 | 2 | 4 | 8 | 16)
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid /DecodeParms (Predictor={predictor}, Columns={columns_i64}, Colors={colors_i64}, BPC={bpc_i64})"
        )));
    }
    let columns = columns_i64 as usize;
    let colors = colors_i64 as usize;
    let bpc = bpc_i64 as usize;
    let row_bits = columns
        .checked_mul(colors)
        .and_then(|v| v.checked_mul(bpc))
        .ok_or_else(|| HeyHoError::InvalidFormat("/DecodeParms row size overflow".into()))?;
    let row_bytes = row_bits.div_ceil(8);
    let bpp = (colors * bpc).div_ceil(8).max(1);
    if row_bytes == 0 || row_bytes > max_bytes {
        return Err(HeyHoError::InvalidFormat(
            "/DecodeParms row_bytes out of bounds".into(),
        ));
    }

    if predictor == 2 {
        if bpc != 8 {
            return Err(HeyHoError::InvalidFormat(
                "TIFF Predictor 2 only supported for 8-bit components".into(),
            ));
        }
        if inflated.len() % row_bytes != 0 {
            return Err(HeyHoError::InvalidFormat(
                "TIFF Predictor 2 stream length is not a multiple of row_bytes".into(),
            ));
        }
        let mut out = inflated;
        for row in out.chunks_exact_mut(row_bytes) {
            for i in bpp..row_bytes {
                row[i] = row[i].wrapping_add(row[i - bpp]);
            }
        }
        return Ok(out);
    }

    if (10..=15).contains(&predictor) {
        let stride = row_bytes
            .checked_add(1)
            .ok_or_else(|| HeyHoError::InvalidFormat("PNG predictor stride overflow".into()))?;
        if inflated.len() % stride != 0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "PNG predictor stream length {} is not a multiple of stride {stride}",
                inflated.len()
            )));
        }
        let n_rows = inflated.len() / stride;
        let out_len = n_rows.checked_mul(row_bytes).ok_or_else(|| {
            HeyHoError::InvalidFormat("PNG predictor output length overflow".into())
        })?;
        if out_len > max_bytes {
            return Err(HeyHoError::SecurityViolation(format!(
                "PNG predictor output {out_len} bytes exceeds safety cap ({max_bytes} bytes)"
            )));
        }
        let mut out = Vec::with_capacity(out_len);
        let mut prev = vec![0u8; row_bytes];
        let mut cur = vec![0u8; row_bytes];
        for chunk in inflated.chunks_exact(stride) {
            let filter_byte = chunk[0];
            let src = &chunk[1..];
            match filter_byte {
                0 => cur.copy_from_slice(src),
                1 => {
                    for i in 0..row_bytes {
                        let left = if i >= bpp { cur[i - bpp] } else { 0 };
                        cur[i] = src[i].wrapping_add(left);
                    }
                }
                2 => {
                    for i in 0..row_bytes {
                        cur[i] = src[i].wrapping_add(prev[i]);
                    }
                }
                3 => {
                    for i in 0..row_bytes {
                        let left = if i >= bpp { cur[i - bpp] } else { 0 };
                        let up = prev[i];
                        cur[i] = src[i].wrapping_add(((u16::from(left) + u16::from(up)) / 2) as u8);
                    }
                }
                4 => {
                    for i in 0..row_bytes {
                        let a = if i >= bpp { cur[i - bpp] } else { 0 };
                        let b = prev[i];
                        let c = if i >= bpp { prev[i - bpp] } else { 0 };
                        cur[i] = src[i].wrapping_add(paeth_predictor(a, b, c));
                    }
                }
                other => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "invalid PNG predictor row filter byte {other}"
                    )));
                }
            }
            out.extend_from_slice(&cur);
            prev.copy_from_slice(&cur);
        }
        return Ok(out);
    }

    Err(HeyHoError::InvalidFormat(format!(
        "unsupported PDF stream /Predictor {predictor}"
    )))
}

fn inflate_pdf_flate(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if raw.len() >= 2
        && (raw[0] & 0x0F) == 8
        && ((u16::from(raw[0]) * 256 + u16::from(raw[1])) % 31 == 0)
    {
        let hdr_len = if (raw[1] & 0x20) != 0 { 6 } else { 2 };
        if raw.len() >= hdr_len {
            if let Ok(decoded) = inflate_raw(&raw[hdr_len..], max_bytes) {
                return Ok(decoded);
            }
        }
    }
    inflate_raw(raw, max_bytes)
}

fn read_be_u64(slice: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    val
}

/// Parses a PDF 1.5+ cross-reference stream object (`N G obj << /Type /XRef ... >> stream ...`)
/// at `offset`, populating `active_entries` and `uncompressed_offsets` while enforcing `/Encrypt`
/// fail-closed rejection and strict DoS bounds.
#[allow(clippy::too_many_arguments)]
fn parse_xref_stream_section(
    data: &[u8],
    offset: usize,
    active_entries: &mut BTreeMap<u32, XRefLoc>,
    uncompressed_offsets: &mut BTreeMap<(u32, u16), usize>,
    seen_ids: &mut BTreeSet<u32>,
    meta_budget: &mut usize,
) -> Result<BTreeMap<String, PdfObject>> {
    let mut visiting_len = BTreeSet::new();
    let (_, _, obj) =
        parse_indirect_object_at(data, offset, uncompressed_offsets, &mut visiting_len)?;
    let PdfObject::Stream {
        dict,
        data: raw_stream,
    } = obj
    else {
        return Err(HeyHoError::InvalidFormat(format!(
            "expected classic 'xref' table or /Type /XRef stream at byte offset {offset}"
        )));
    };
    if trailer_has_encrypt(&dict) {
        return Err(HeyHoError::SecurityViolation(
            "encrypted PDF (/Encrypt) is rejected (fail-closed)".into(),
        ));
    }
    if dict.get("Type").and_then(PdfObject::as_name) != Some("XRef") {
        return Err(HeyHoError::InvalidFormat(format!(
            "indirect stream at byte offset {offset} is not /Type /XRef"
        )));
    }

    let size_i64 = dict
        .get("Size")
        .and_then(PdfObject::as_i64)
        .ok_or_else(|| HeyHoError::InvalidFormat("/XRef stream missing integer /Size".into()))?;
    if size_i64 < 0 || (size_i64 as usize) > MAX_OBJECT_COUNT {
        return Err(HeyHoError::SecurityViolation(format!(
            "/XRef /Size {size_i64} out of safe bounds (0..={MAX_OBJECT_COUNT})"
        )));
    }

    let w_arr = dict
        .get("W")
        .and_then(PdfObject::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("/XRef stream missing /W array".into()))?;
    if w_arr.len() != 3 {
        return Err(HeyHoError::InvalidFormat(format!(
            "/XRef /W array must have 3 elements (got {})",
            w_arr.len()
        )));
    }
    let mut w = [0usize; 3];
    for (idx, item) in w_arr.iter().enumerate() {
        let wi = item
            .as_i64()
            .ok_or_else(|| HeyHoError::InvalidFormat("/XRef /W entries must be integers".into()))?;
        if !(0..=8).contains(&wi) {
            return Err(HeyHoError::InvalidFormat(format!(
                "/XRef /W[{idx}] = {wi} out of valid range 0..=8"
            )));
        }
        w[idx] = wi as usize;
    }
    let row_len = w[0] + w[1] + w[2];
    if row_len == 0 {
        return Err(HeyHoError::InvalidFormat(
            "/XRef /W widths cannot all be zero".into(),
        ));
    }

    let subsections: Vec<(u32, u32)> = match dict.get("Index") {
        None => vec![(0, size_i64 as u32)],
        Some(PdfObject::Array(arr)) => {
            if arr.is_empty() || arr.len() % 2 != 0 {
                return Err(HeyHoError::InvalidFormat(
                    "/XRef /Index must be a non-empty even-length integer array".into(),
                ));
            }
            let mut subs = Vec::with_capacity(arr.len() / 2);
            for pair in arr.chunks_exact(2) {
                let first_i = pair[0].as_i64().ok_or_else(|| {
                    HeyHoError::InvalidFormat("/XRef /Index start must be integer".into())
                })?;
                let count_i = pair[1].as_i64().ok_or_else(|| {
                    HeyHoError::InvalidFormat("/XRef /Index count must be integer".into())
                })?;
                if first_i < 0 || count_i < 0 {
                    return Err(HeyHoError::InvalidFormat(
                        "/XRef /Index contains negative value".into(),
                    ));
                }
                let first_u32 = u32::try_from(first_i)
                    .map_err(|_| HeyHoError::InvalidFormat("/XRef /Index start overflow".into()))?;
                let count_u32 = u32::try_from(count_i)
                    .map_err(|_| HeyHoError::InvalidFormat("/XRef /Index count overflow".into()))?;
                subs.push((first_u32, count_u32));
            }
            subs
        }
        Some(_) => {
            return Err(HeyHoError::InvalidFormat(
                "/XRef /Index must be an array".into(),
            ))
        }
    };

    let mut total_entries = 0usize;
    for &(_, cnt) in &subsections {
        total_entries = total_entries.saturating_add(cnt as usize);
        if total_entries > MAX_OBJECT_COUNT {
            return Err(HeyHoError::SecurityViolation(format!(
                "/XRef total entries {total_entries} exceeds safety limit ({MAX_OBJECT_COUNT})"
            )));
        }
    }

    let cap = (*meta_budget).min(MAX_META_STREAM_BYTES);
    let decoded = decode_pdf_meta_stream(&dict, &raw_stream, None, cap)?;
    *meta_budget = meta_budget.saturating_sub(decoded.len());

    let expected_bytes = total_entries
        .checked_mul(row_len)
        .ok_or_else(|| HeyHoError::InvalidFormat("/XRef byte size overflow".into()))?;
    if decoded.len() < expected_bytes {
        return Err(HeyHoError::InvalidFormat(format!(
            "/XRef decoded stream length {} is smaller than expected {} bytes",
            decoded.len(),
            expected_bytes
        )));
    }

    let mut cursor = 0usize;
    for (first_obj, count) in subsections {
        for idx in 0..count {
            let obj_num = first_obj
                .checked_add(idx)
                .ok_or_else(|| HeyHoError::InvalidFormat("/XRef object number overflow".into()))?;
            // Per ISO 32000-1 Table 18: if w[0] == 0, default entry type is 1.
            let entry_type = if w[0] == 0 {
                1u64
            } else {
                read_be_u64(&decoded[cursor..cursor + w[0]])
            };
            cursor += w[0];
            let f2 = read_be_u64(&decoded[cursor..cursor + w[1]]);
            cursor += w[1];
            let f3 = read_be_u64(&decoded[cursor..cursor + w[2]]);
            cursor += w[2];

            match entry_type {
                0 => {
                    seen_ids.insert(obj_num);
                }
                1 => {
                    if obj_num > 0 && seen_ids.insert(obj_num) {
                        let off = usize::try_from(f2).map_err(|_| {
                            HeyHoError::InvalidFormat("/XRef offset overflow".into())
                        })?;
                        let gen_num = u16::try_from(f3).unwrap_or(0);
                        active_entries.insert(
                            obj_num,
                            XRefLoc::Uncompressed {
                                offset: off,
                                gen_num,
                            },
                        );
                        uncompressed_offsets.insert((obj_num, gen_num), off);
                    }
                }
                2 => {
                    if obj_num > 0 && seen_ids.insert(obj_num) {
                        let objstm_id = u32::try_from(f2).map_err(|_| {
                            HeyHoError::InvalidFormat("/XRef /ObjStm object ID overflow".into())
                        })?;
                        let member_index = u32::try_from(f3).map_err(|_| {
                            HeyHoError::InvalidFormat("/XRef /ObjStm member index overflow".into())
                        })?;
                        active_entries.insert(
                            obj_num,
                            XRefLoc::Compressed {
                                objstm_id,
                                index: member_index,
                            },
                        );
                    }
                }
                _ => {
                    // Per ISO 32000-1 §7.5.8.3, unrecognized xref entry types represent null objects.
                    seen_ids.insert(obj_num);
                }
            }
        }
    }

    Ok(dict)
}

type ParsedXRefChain = (
    BTreeMap<u32, XRefLoc>,
    BTreeMap<(u32, u16), usize>,
    BTreeMap<String, PdfObject>,
    usize,
);

/// Parses the cross-reference table or PDF 1.5+ cross-reference stream chain starting from
/// the last `startxref` and following any `/Prev` incremental update (or `/XRefStm` hybrid) pointers.
fn parse_xref_chain(data: &[u8]) -> Result<ParsedXRefChain> {
    let startxref_pos = rfind_bytes(data, b"startxref")
        .ok_or_else(|| HeyHoError::InvalidFormat("missing startxref marker".into()))?;

    let mut cur = PdfCursor::new(data, startxref_pos + b"startxref".len());
    cur.skip_ws_and_comments();
    let initial_offset_i64 = cur.parse_i64().ok_or_else(|| {
        HeyHoError::InvalidFormat("invalid or missing byte offset after startxref".into())
    })?;
    if initial_offset_i64 < 0 {
        return Err(HeyHoError::InvalidFormat(
            "negative startxref byte offset".into(),
        ));
    }

    let mut active_entries: BTreeMap<u32, XRefLoc> = BTreeMap::new();
    let mut uncompressed_offsets: BTreeMap<(u32, u16), usize> = BTreeMap::new();
    let mut seen_ids: BTreeSet<u32> = BTreeSet::new();
    let mut merged_trailer: BTreeMap<String, PdfObject> = BTreeMap::new();
    let mut visited_xrefs: BTreeSet<usize> = BTreeSet::new();
    let mut meta_budget: usize = MAX_TOTAL_META_STREAM_BYTES;
    let mut next_offset = Some(initial_offset_i64 as usize);
    let mut updates = 0usize;

    while let Some(offset) = next_offset {
        updates += 1;
        if updates > MAX_XREF_UPDATES {
            return Err(HeyHoError::InvalidFormat(
                "PDF /Prev cross-reference chain exceeded maximum update limit".into(),
            ));
        }
        if !visited_xrefs.insert(offset) {
            return Err(HeyHoError::InvalidFormat(format!(
                "cyclic /Prev cross-reference offset {offset}"
            )));
        }
        if offset >= data.len() {
            return Err(HeyHoError::InvalidFormat(format!(
                "xref offset {offset} exceeds file length {}",
                data.len()
            )));
        }

        let mut xcur = PdfCursor::new(data, offset);
        xcur.skip_ws_and_comments();

        if xcur.consume_keyword(b"xref") {
            let trailer_dict = parse_classic_xref_section(
                &mut xcur,
                &mut active_entries,
                &mut uncompressed_offsets,
                &mut seen_ids,
            )?;
            if trailer_has_encrypt(&trailer_dict) {
                return Err(HeyHoError::SecurityViolation(
                    "encrypted PDF (/Encrypt) is rejected (fail-closed)".into(),
                ));
            }
            // Support hybrid-reference PDFs carrying a companion `/XRefStm` stream alongside classic xref.
            if let Some(xref_stm_off_i64) = trailer_dict.get("XRefStm").and_then(PdfObject::as_i64)
            {
                if xref_stm_off_i64 < 0 {
                    return Err(HeyHoError::InvalidFormat(
                        "negative /XRefStm byte offset".into(),
                    ));
                }
                let stm_off = xref_stm_off_i64 as usize;
                if stm_off < data.len() && visited_xrefs.insert(stm_off) {
                    updates += 1;
                    if updates > MAX_XREF_UPDATES {
                        return Err(HeyHoError::InvalidFormat(
                            "PDF cross-reference chain exceeded maximum update limit".into(),
                        ));
                    }
                    let _ = parse_xref_stream_section(
                        data,
                        stm_off,
                        &mut active_entries,
                        &mut uncompressed_offsets,
                        &mut seen_ids,
                        &mut meta_budget,
                    )?;
                }
            }
            let prev = trailer_dict.get("Prev").and_then(PdfObject::as_i64);
            for (k, v) in trailer_dict {
                merged_trailer.entry(k).or_insert(v);
            }
            next_offset = match prev {
                Some(p) if p >= 0 => Some(p as usize),
                Some(_) => {
                    return Err(HeyHoError::InvalidFormat(
                        "negative /Prev xref offset".into(),
                    ))
                }
                None => None,
            };
        } else {
            let saved = xcur.pos;
            let xref_dict = parse_xref_stream_section(
                data,
                saved,
                &mut active_entries,
                &mut uncompressed_offsets,
                &mut seen_ids,
                &mut meta_budget,
            )?;
            let prev = xref_dict.get("Prev").and_then(PdfObject::as_i64);
            for (k, v) in xref_dict {
                if !matches!(
                    k.as_str(),
                    "Type" | "W" | "Index" | "Length" | "Filter" | "DecodeParms"
                ) {
                    merged_trailer.entry(k).or_insert(v);
                }
            }
            next_offset = match prev {
                Some(p) if p >= 0 => Some(p as usize),
                Some(_) => {
                    return Err(HeyHoError::InvalidFormat(
                        "negative /Prev xref offset".into(),
                    ))
                }
                None => None,
            };
        }
    }

    Ok((
        active_entries,
        uncompressed_offsets,
        merged_trailer,
        meta_budget,
    ))
}

fn parse_classic_xref_section(
    cur: &mut PdfCursor<'_>,
    active_entries: &mut BTreeMap<u32, XRefLoc>,
    uncompressed_offsets: &mut BTreeMap<(u32, u16), usize>,
    seen_ids: &mut BTreeSet<u32>,
) -> Result<BTreeMap<String, PdfObject>> {
    loop {
        cur.skip_ws_and_comments();
        if cur.consume_keyword(b"trailer") {
            break;
        }
        let first_obj = cur.parse_u32().ok_or_else(|| {
            HeyHoError::InvalidFormat("expected subsection start object number in xref".into())
        })?;
        cur.skip_ws_and_comments();
        let count = cur.parse_u32().ok_or_else(|| {
            HeyHoError::InvalidFormat("expected subsection object count in xref".into())
        })?;
        if count as usize > MAX_OBJECT_COUNT {
            return Err(HeyHoError::SecurityViolation(format!(
                "xref subsection count {count} exceeds safety limit"
            )));
        }

        for idx in 0..count {
            cur.skip_ws_and_comments();
            let obj_offset = cur.parse_usize().ok_or_else(|| {
                HeyHoError::InvalidFormat("malformed xref entry byte offset".into())
            })?;
            cur.skip_ws_and_comments();
            let gen_num = cur.parse_u16().ok_or_else(|| {
                HeyHoError::InvalidFormat("malformed xref entry generation number".into())
            })?;
            cur.skip_ws_and_comments();
            let status = cur.next_byte().ok_or_else(|| {
                HeyHoError::InvalidFormat("truncated xref entry status flag".into())
            })?;
            let obj_num = first_obj
                .checked_add(idx)
                .ok_or_else(|| HeyHoError::InvalidFormat("xref object number overflow".into()))?;
            match status {
                b'n' => {
                    if obj_num > 0 && seen_ids.insert(obj_num) {
                        active_entries.insert(
                            obj_num,
                            XRefLoc::Uncompressed {
                                offset: obj_offset,
                                gen_num,
                            },
                        );
                        uncompressed_offsets.insert((obj_num, gen_num), obj_offset);
                    }
                }
                b'f' => {
                    // Record newer free entries so older revisions don't resurrect deleted objects.
                    seen_ids.insert(obj_num);
                }
                other => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "invalid xref entry status byte 0x{other:02X}"
                    )));
                }
            }
        }
    }

    let trailer_obj = cur.parse_object(0)?;
    match trailer_obj {
        PdfObject::Dict(d) => Ok(d),
        _ => Err(HeyHoError::InvalidFormat(
            "expected dictionary after 'trailer' keyword".into(),
        )),
    }
}

fn parse_indirect_object_at(
    data: &[u8],
    offset: usize,
    xref_offsets: &BTreeMap<(u32, u16), usize>,
    visiting_len: &mut BTreeSet<(u32, u16)>,
) -> Result<(u32, u16, PdfObject)> {
    if offset >= data.len() {
        return Err(HeyHoError::InvalidFormat(format!(
            "indirect object offset {offset} exceeds file length {}",
            data.len()
        )));
    }
    if visiting_len.len() > MAX_PARSE_DEPTH {
        return Err(HeyHoError::InvalidFormat(
            "indirect /Length reference chain exceeded maximum depth".into(),
        ));
    }
    let mut cur = PdfCursor::new(data, offset);
    cur.skip_ws_and_comments();
    let obj_num = cur.parse_u32().ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("expected object number at offset {offset}"))
    })?;
    cur.skip_ws_and_comments();
    let gen_num = cur.parse_u16().ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("expected generation number at offset {offset}"))
    })?;
    cur.skip_ws_and_comments();
    if !cur.consume_keyword(b"obj") {
        return Err(HeyHoError::InvalidFormat(format!(
            "expected 'obj' keyword for {obj_num} {gen_num} at offset {offset}"
        )));
    }

    let value = cur.parse_object(0)?;
    cur.skip_ws_and_comments();

    let final_obj = if let PdfObject::Dict(dict) = value {
        if cur.consume_keyword(b"stream") {
            // ISO 32000-1 §7.3.8.1: `stream` followed by CRLF or LF (tolerate lone CR fallback).
            if cur.peek_byte() == Some(b'\r') {
                cur.pos += 1;
                if cur.peek_byte() == Some(b'\n') {
                    cur.pos += 1;
                }
            } else if cur.peek_byte() == Some(b'\n') {
                cur.pos += 1;
            } else {
                return Err(HeyHoError::InvalidFormat(format!(
                    "missing end-of-line after 'stream' in object {obj_num} {gen_num}"
                )));
            }

            let data_start = cur.pos;
            let declared_len = resolve_stream_length(&dict, data, xref_offsets, visiting_len)?;

            let stream_bytes = if let Some(len) = declared_len {
                if let Some(end_pos) = data_start.checked_add(len) {
                    if end_pos <= data.len() && is_followed_by_endstream(data, end_pos) {
                        cur.pos = skip_to_after_endstream(data, end_pos);
                        data[data_start..end_pos].to_vec()
                    } else {
                        extract_stream_by_scan(data, &mut cur, data_start, obj_num)?
                    }
                } else {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "stream /Length overflow in object {obj_num}"
                    )));
                }
            } else {
                extract_stream_by_scan(data, &mut cur, data_start, obj_num)?
            };

            PdfObject::Stream {
                dict,
                data: stream_bytes,
            }
        } else {
            PdfObject::Dict(dict)
        }
    } else {
        value
    };

    cur.skip_ws_and_comments();
    if !cur.consume_keyword(b"endobj") {
        return Err(HeyHoError::InvalidFormat(format!(
            "missing 'endobj' terminator for object {obj_num} {gen_num}"
        )));
    }
    Ok((obj_num, gen_num, final_obj))
}

fn resolve_stream_length(
    dict: &BTreeMap<String, PdfObject>,
    data: &[u8],
    xref_offsets: &BTreeMap<(u32, u16), usize>,
    visiting_len: &mut BTreeSet<(u32, u16)>,
) -> Result<Option<usize>> {
    match dict.get("Length") {
        Some(PdfObject::Int(n)) if *n >= 0 => Ok(Some(*n as usize)),
        Some(PdfObject::Ref(lid, lgen)) => {
            if visiting_len.len() >= MAX_PARSE_DEPTH {
                return Err(HeyHoError::InvalidFormat(
                    "indirect /Length reference chain exceeded maximum depth".into(),
                ));
            }
            if !visiting_len.insert((*lid, *lgen)) {
                return Err(HeyHoError::InvalidFormat(
                    "cyclic indirect /Length reference".into(),
                ));
            }
            let res = if let Some(&off) = xref_offsets.get(&(*lid, *lgen)) {
                if off >= data.len() {
                    visiting_len.remove(&(*lid, *lgen));
                    return Err(HeyHoError::InvalidFormat(format!(
                        "indirect /Length object {lid} {lgen} offset {off} exceeds file length {}",
                        data.len()
                    )));
                }
                match parse_indirect_object_at(data, off, xref_offsets, visiting_len) {
                    Ok((_, _, PdfObject::Int(n))) if n >= 0 => Some(n as usize),
                    Ok(_) => None,
                    Err(e) => {
                        visiting_len.remove(&(*lid, *lgen));
                        return Err(e);
                    }
                }
            } else {
                None
            };
            visiting_len.remove(&(*lid, *lgen));
            Ok(res)
        }
        _ => Ok(None),
    }
}

fn is_followed_by_endstream(data: &[u8], mut pos: usize) -> bool {
    while pos < data.len() && matches!(data[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    data.get(pos..).is_some_and(|s| s.starts_with(b"endstream"))
}

fn skip_to_after_endstream(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() && matches!(data[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    if data.get(pos..).is_some_and(|s| s.starts_with(b"endstream")) {
        pos + b"endstream".len()
    } else {
        pos
    }
}

fn extract_stream_by_scan(
    data: &[u8],
    cur: &mut PdfCursor<'_>,
    data_start: usize,
    obj_num: u32,
) -> Result<Vec<u8>> {
    let rel = find_bytes(&data[data_start..], b"endstream").ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("unterminated stream in object {obj_num}"))
    })?;
    let mut data_end = data_start + rel;
    if data_end >= data_start + 2 && data[data_end - 2] == b'\r' && data[data_end - 1] == b'\n' {
        data_end -= 2;
    } else if data_end > data_start && (data[data_end - 1] == b'\n' || data[data_end - 1] == b'\r')
    {
        data_end -= 1;
    }
    cur.pos = data_start + rel + b"endstream".len();
    Ok(data[data_start..data_end].to_vec())
}

struct PdfCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PdfCursor<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn peek_byte(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.data.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek_byte() {
            if is_pdf_whitespace(b) {
                self.pos += 1;
            } else if b == b'%' {
                self.pos += 1;
                while let Some(c) = self.peek_byte() {
                    self.pos += 1;
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn consume_keyword(&mut self, kw: &[u8]) -> bool {
        if self.data.get(self.pos..).is_some_and(|s| s.starts_with(kw)) {
            let end = self.pos + kw.len();
            let boundary = end == self.data.len()
                || is_pdf_whitespace(self.data[end])
                || is_pdf_delimiter(self.data[end]);
            if boundary {
                self.pos = end;
                return true;
            }
        }
        false
    }

    fn read_regular_token(&mut self) -> &'a [u8] {
        if self.pos >= self.data.len() {
            return &[];
        }
        let start = self.pos;
        while let Some(b) = self.peek_byte() {
            if is_pdf_whitespace(b) || is_pdf_delimiter(b) {
                break;
            }
            self.pos += 1;
        }
        &self.data[start..self.pos]
    }

    fn parse_u32(&mut self) -> Option<u32> {
        let saved = self.pos;
        let tok = self.read_regular_token();
        if tok.is_empty() || !tok.iter().all(u8::is_ascii_digit) {
            self.pos = saved;
            return None;
        }
        std::str::from_utf8(tok)
            .ok()?
            .parse::<u32>()
            .ok()
            .or_else(|| {
                self.pos = saved;
                None
            })
    }

    fn parse_u16(&mut self) -> Option<u16> {
        let saved = self.pos;
        let tok = self.read_regular_token();
        if tok.is_empty() || !tok.iter().all(u8::is_ascii_digit) {
            self.pos = saved;
            return None;
        }
        std::str::from_utf8(tok)
            .ok()?
            .parse::<u16>()
            .ok()
            .or_else(|| {
                self.pos = saved;
                None
            })
    }

    fn parse_usize(&mut self) -> Option<usize> {
        let saved = self.pos;
        let tok = self.read_regular_token();
        if tok.is_empty() || !tok.iter().all(u8::is_ascii_digit) {
            self.pos = saved;
            return None;
        }
        std::str::from_utf8(tok)
            .ok()?
            .parse::<usize>()
            .ok()
            .or_else(|| {
                self.pos = saved;
                None
            })
    }

    fn parse_i64(&mut self) -> Option<i64> {
        let saved = self.pos;
        let tok = self.read_regular_token();
        if tok.is_empty() {
            self.pos = saved;
            return None;
        }
        let s = std::str::from_utf8(tok).ok()?;
        s.parse::<i64>().ok().or_else(|| {
            self.pos = saved;
            None
        })
    }

    fn parse_object(&mut self, depth: usize) -> Result<PdfObject> {
        if depth > MAX_PARSE_DEPTH {
            return Err(HeyHoError::InvalidFormat(
                "PDF object nesting exceeded maximum depth".into(),
            ));
        }
        self.skip_ws_and_comments();
        let b = self.peek_byte().ok_or_else(|| {
            HeyHoError::InvalidFormat("unexpected EOF while parsing PDF object".into())
        })?;

        match b {
            b'(' => self.parse_literal_string(),
            b'<' => {
                if self
                    .data
                    .get(self.pos..)
                    .is_some_and(|s| s.starts_with(b"<<"))
                {
                    self.parse_dict(depth + 1)
                } else {
                    self.parse_hex_string()
                }
            }
            b'[' => self.parse_array(depth + 1),
            b'/' => self.parse_name(),
            _ => self.parse_atom_or_ref(),
        }
    }

    fn parse_literal_string(&mut self) -> Result<PdfObject> {
        self.pos += 1; // skip '('
        let mut out = Vec::new();
        let mut paren_depth = 1usize;

        while let Some(b) = self.next_byte() {
            match b {
                b'(' => {
                    paren_depth += 1;
                    out.push(b'(');
                }
                b')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        return Ok(PdfObject::String(out));
                    }
                    out.push(b')');
                }
                b'\r' => {
                    if self.peek_byte() == Some(b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                b'\\' => {
                    let esc = self.next_byte().ok_or_else(|| {
                        HeyHoError::InvalidFormat("unterminated escape in PDF string".into())
                    })?;
                    match esc {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'(' => out.push(b'('),
                        b')' => out.push(b')'),
                        b'\\' => out.push(b'\\'),
                        b'\n' => {}
                        b'\r' => {
                            if self.peek_byte() == Some(b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'0'..=b'7' => {
                            let mut val = u32::from(esc - b'0');
                            for _ in 0..2 {
                                if let Some(d @ b'0'..=b'7') = self.peek_byte() {
                                    self.pos += 1;
                                    val = (val << 3) | u32::from(d - b'0');
                                } else {
                                    break;
                                }
                            }
                            out.push((val & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        Err(HeyHoError::InvalidFormat(
            "unterminated PDF literal string".into(),
        ))
    }

    fn parse_hex_string(&mut self) -> Result<PdfObject> {
        self.pos += 1; // skip '<'
        let mut nibbles = Vec::new();
        while let Some(b) = self.next_byte() {
            if b == b'>' {
                if nibbles.len() % 2 == 1 {
                    nibbles.push(0);
                }
                let mut out = Vec::with_capacity(nibbles.len() / 2);
                for pair in nibbles.chunks_exact(2) {
                    out.push((pair[0] << 4) | pair[1]);
                }
                return Ok(PdfObject::String(out));
            }
            if is_pdf_whitespace(b) {
                continue;
            }
            let nib = hex_nibble(b).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("invalid hex digit 0x{b:02X} in PDF hex string"))
            })?;
            nibbles.push(nib);
        }
        Err(HeyHoError::InvalidFormat(
            "unterminated PDF hex string".into(),
        ))
    }

    fn parse_name(&mut self) -> Result<PdfObject> {
        self.pos += 1; // skip '/'
        let mut raw = Vec::new();
        while let Some(b) = self.peek_byte() {
            if is_pdf_whitespace(b) || is_pdf_delimiter(b) {
                break;
            }
            self.pos += 1;
            if b == b'#' {
                if let (Some(h1), Some(h2)) = (
                    self.peek_byte().and_then(hex_nibble),
                    self.data.get(self.pos + 1).copied().and_then(hex_nibble),
                ) {
                    self.pos += 2;
                    raw.push((h1 << 4) | h2);
                    continue;
                }
            }
            raw.push(b);
        }
        let name = String::from_utf8_lossy(&raw).into_owned();
        Ok(PdfObject::Name(name))
    }

    fn parse_array(&mut self, depth: usize) -> Result<PdfObject> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            match self.peek_byte() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(PdfObject::Array(items));
                }
                Some(_) => {
                    items.push(self.parse_object(depth)?);
                }
                None => return Err(HeyHoError::InvalidFormat("unterminated PDF array".into())),
            }
        }
    }

    fn parse_dict(&mut self, depth: usize) -> Result<PdfObject> {
        self.pos += 2; // skip '<<'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self
                .data
                .get(self.pos..)
                .is_some_and(|s| s.starts_with(b">>"))
            {
                self.pos += 2;
                return Ok(PdfObject::Dict(map));
            }
            if self.peek_byte().is_none() {
                return Err(HeyHoError::InvalidFormat(
                    "unterminated PDF dictionary".into(),
                ));
            }
            let key_obj = self.parse_object(depth)?;
            let PdfObject::Name(key) = key_obj else {
                return Err(HeyHoError::InvalidFormat(
                    "PDF dictionary key must be a /Name".into(),
                ));
            };
            let val = self.parse_object(depth)?;
            map.insert(key, val);
        }
    }

    fn parse_atom_or_ref(&mut self) -> Result<PdfObject> {
        let tok = self.read_regular_token();
        if tok.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "unexpected delimiter byte 0x{:02X} at offset {}",
                self.peek_byte().unwrap_or(0),
                self.pos
            )));
        }
        match tok {
            b"null" => return Ok(PdfObject::Null),
            b"true" => return Ok(PdfObject::Bool(true)),
            b"false" => return Ok(PdfObject::Bool(false)),
            _ => {}
        }

        let s = std::str::from_utf8(tok)
            .map_err(|_| HeyHoError::InvalidFormat("non-UTF-8 token in PDF object body".into()))?;

        if let Ok(int_val) = s.parse::<i64>() {
            // Look ahead for `N G R` indirect reference (positive N, non-negative G, unsigned digits).
            if int_val > 0 && tok.iter().all(u8::is_ascii_digit) {
                let saved = self.pos;
                self.skip_ws_and_comments();
                if let Some(gen_num) = self.parse_u16() {
                    self.skip_ws_and_comments();
                    if self.consume_keyword(b"R") {
                        if let Ok(obj_num) = u32::try_from(int_val) {
                            return Ok(PdfObject::Ref(obj_num, gen_num));
                        }
                    }
                }
                self.pos = saved;
            }
            return Ok(PdfObject::Int(int_val));
        }

        if let Ok(real_val) = s.parse::<f64>() {
            if real_val.is_finite() {
                return Ok(PdfObject::Real(real_val));
            }
        }

        Err(HeyHoError::InvalidFormat(format!(
            "unrecognized PDF token '{s}' at offset {}",
            self.pos
        )))
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// PDF Text String & WinAnsi Stream Encoding / Decoding
// ============================================================================

/// Encodes a Rust string for PDF metadata/annotation text strings (`/Info`, `/Contents`, `/T`):
/// clean ASCII when all characters are printable ASCII/whitespace, else ISO 32000-1 §7.9.2.2
/// UTF-16BE with BOM (`0xFE 0xFF`) for lossless Unicode round-trips.
fn encode_pdf_text_string(s: &str) -> Vec<u8> {
    if s.bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
    {
        return s.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(2 + s.len() * 2);
    out.push(0xFE);
    out.push(0xFF);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

/// Decodes a PDF text string (UTF-16BE with BOM, UTF-8 with BOM, or PDFDocEncoding/WinAnsi)
/// into a Rust `String`.
fn decode_pdf_text_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(winansi_byte_to_char(b));
    }
    out
}

fn winansi_byte_to_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        other => char::from(other),
    }
}

/// Encodes text for a Standard Type-1 WinAnsi content-stream literal `(...) Tj`.
fn encode_pdf_winansi_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let push_byte = |out: &mut String, b: u8| match b {
        b'(' => out.push_str("\\("),
        b')' => out.push_str("\\)"),
        b'\\' => out.push_str("\\\\"),
        0x20..=0x7E => out.push(b as char),
        other => {
            let _ = write!(out, "\\{other:03o}");
        }
    };
    for ch in s.chars() {
        let cp = ch as u32;
        if (0x20..=0x7E).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
            push_byte(&mut out, cp as u8);
        } else {
            let mapped = match ch {
                '\u{20AC}' => Some(0x80),
                '\u{2018}' => Some(0x91),
                '\u{2019}' => Some(0x92),
                '\u{201C}' => Some(0x93),
                '\u{201D}' => Some(0x94),
                '\u{2022}' => Some(0x95),
                '\u{2013}' => Some(0x96),
                '\u{2014}' => Some(0x97),
                '\u{2122}' => Some(0x99),
                '\t' | '\n' | '\r' => Some(b' '),
                _ => None,
            };
            if let Some(b) = mapped {
                push_byte(&mut out, b);
            } else {
                out.push('?');
            }
        }
    }
    out
}

// ============================================================================
// Comprehensive Unit & Live Ghostscript Verification Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf_native::markdown_to_native_pdf_bytes;
    use crate::preflight::{find_ghostscript, inspect_pdf_bytes};
    use heyho_core::deflate::deflate_raw;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TMP_PDF_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_multipage_markdown(label: &str, paragraphs: usize) -> String {
        make_multipage_markdown_with_orientation(label, paragraphs, false)
    }

    fn make_multipage_markdown_with_orientation(
        label: &str,
        paragraphs: usize,
        landscape: bool,
    ) -> String {
        let mut md = format!("---\ntitle: {label} Manuscript\nauthor: Dr. Elena Vance\n---\n\n");
        if landscape {
            md.push_str("<!-- section:landscape -->\n\n");
        }
        let _ = writeln!(md, "# {label}: Introduction\n");
        for i in 1..=paragraphs {
            let _ = writeln!(
                md,
                "{label} paragraph {i}: Pure-Rust PDF processing preserves exact vector typography, page boundaries, and Booktabs layout across multi-page scholarly manuscripts.\n"
            );
        }
        md.push_str("## Metrics Summary\n\n| Metric | Value | Notes |\n| --- | --- | --- |\n");
        for r in 1..=30 {
            let _ = writeln!(
                md,
                "| Metric_{r:02} | 0.9{d}5 | Verified benchmark row {r} in {label} |",
                d = r % 10
            );
        }
        md
    }

    fn verify_pdf_14_and_exact_xref(bytes: &[u8]) {
        assert!(
            bytes.starts_with(b"%PDF-1.4\n"),
            "output must start with %PDF-1.4\\n"
        );
        let text = String::from_utf8_lossy(bytes);
        assert!(text.ends_with("%%EOF\n"), "output must end with %%EOF\\n");

        let startxref_pos = rfind_bytes(bytes, b"startxref\n").expect("missing startxref\\n");
        let after = std::str::from_utf8(&bytes[startxref_pos + b"startxref\n".len()..])
            .expect("startxref tail must be ASCII");
        let xref_offset: usize = after
            .lines()
            .next()
            .expect("missing xref offset")
            .trim()
            .parse()
            .expect("invalid xref offset");
        assert_eq!(
            &bytes[xref_offset..xref_offset + 5],
            b"xref\n",
            "startxref must point to exact xref byte offset"
        );

        let xref_section = std::str::from_utf8(&bytes[xref_offset..startxref_pos])
            .expect("xref section must be ASCII");
        let mut lines = xref_section.split_inclusive('\n');
        assert_eq!(lines.next(), Some("xref\n"));
        let header = lines.next().expect("missing xref range header");
        let parts: Vec<&str> = header.split_whitespace().collect();
        assert_eq!(parts[0], "0");
        let total: usize = parts[1].parse().unwrap();

        let mut idx = 0usize;
        for line in lines {
            if line.starts_with("trailer") {
                break;
            }
            assert_eq!(
                line.len(),
                20,
                "every xref entry must be strictly 20 bytes (got {line:?})"
            );
            if idx == 0 {
                assert_eq!(line, "0000000000 65535 f \n");
            } else {
                let off: usize = line[..10].parse().expect("10-digit xref offset");
                let expected = format!("{idx} 0 obj\n");
                assert_eq!(
                    &bytes[off..off + expected.len()],
                    expected.as_bytes(),
                    "xref entry {idx} does not point to exact object header"
                );
            }
            idx += 1;
        }
        assert_eq!(idx, total, "xref entry count must match /Size");

        let report = inspect_pdf_bytes(bytes);
        assert!(report.passed, "preflight failed: {:?}", report.issues);
        assert_eq!(report.type3_bitmap_fonts, 0);
    }

    fn verify_with_ghostscript(bytes: &[u8], tag: &str) {
        let Some(gs) = find_ghostscript() else {
            return;
        };
        let seq = TMP_PDF_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_pdf = std::env::temp_dir().join(format!(
            "heyho_pagelens_{tag}_{}_{}_{}.pdf",
            std::process::id(),
            seq,
            nanos
        ));
        fs::write(&tmp_pdf, bytes).expect("failed to write temp PDF for Ghostscript");

        let output = Command::new(gs)
            .args(["-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=nullpage"])
            .arg(&tmp_pdf)
            .output()
            .expect("failed to execute Ghostscript");

        let _ = fs::remove_file(&tmp_pdf);

        assert!(
            output.status.success(),
            "Ghostscript failed on '{tag}' (exit {:?}): stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "Ghostscript emitted warnings/errors on '{tag}': {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn zlib_compress(raw: &[u8]) -> Vec<u8> {
        let deflated = deflate_raw(raw);
        let mut out = Vec::with_capacity(deflated.len() + 6);
        // Standard zlib header (CMF=0x78, FLG=0x9C; (0x78*256+0x9C) % 31 == 0)
        out.push(0x78);
        out.push(0x9C);
        out.extend_from_slice(&deflated);
        // Adler-32 checksum (big-endian)
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &b in raw {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        let adler = (s2 << 16) | s1;
        out.extend_from_slice(&adler.to_be_bytes());
        out
    }

    #[test]
    fn parse_page_spec_valid_and_invalid_ranges() {
        assert_eq!(parse_page_spec("1,3-5", 5).unwrap(), vec![1, 3, 4, 5]);
        assert_eq!(parse_page_spec("2-3", 4).unwrap(), vec![2, 3]);
        assert_eq!(parse_page_spec("1,4", 4).unwrap(), vec![1, 4]);
        assert_eq!(parse_page_spec(" 1 , 2 - 4 ", 6).unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(parse_page_spec("3-3", 5).unwrap(), vec![3]);

        // Out-of-range and malformed specifications rejected cleanly
        for bad in [
            "", "   ", "0", "0-2", "1-6", "6", "4-2", "1-2-3", "1,", ",1", "1,,2", "-1", "1-",
            "abc", "1,foo",
        ] {
            assert!(
                parse_page_spec(bad, 5).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        assert!(parse_page_spec("1", 0).is_err());
    }

    #[test]
    fn merge_pdfs_preserves_geometry_rotation_annots_and_passes_gs() {
        let pdf_a_raw =
            markdown_to_native_pdf_bytes(&make_multipage_markdown("CohortA", 36), "CohortA")
                .unwrap();
        let pdf_b_raw = markdown_to_native_pdf_bytes(
            &make_multipage_markdown_with_orientation("CohortB", 18, true),
            "CohortB",
        )
        .unwrap();

        let pages_a = pdf_page_count(&pdf_a_raw).unwrap();
        let pages_b = pdf_page_count(&pdf_b_raw).unwrap();
        assert!(pages_a >= 3);
        assert!(pages_b >= 2);

        // Attach an annotation to PDF A page 1 and rotate PDF B page 1 before merging.
        let pdf_a = add_pdf_annotations(
            &pdf_a_raw,
            &[PdfAnnotationSpec::sticky_note(
                1,
                [72.0, 720.0, 96.0, 744.0],
                "Pre-merge note on A1",
                Some("Reviewer 1".into()),
            )],
        )
        .unwrap();
        let b_ops: Vec<PageTransform> = (1..=pages_b)
            .map(|p| {
                if p == 1 {
                    PageTransform::set_rotation(p, 90)
                } else {
                    PageTransform::keep(p)
                }
            })
            .collect();
        let pdf_b = reorder_delete_rotate_pages(&pdf_b_raw, &b_ops).unwrap();

        let merged = merge_pdfs(&[&pdf_a, &pdf_b]).unwrap();
        verify_pdf_14_and_exact_xref(&merged);
        verify_with_ghostscript(&merged, "merged");

        assert_eq!(pdf_page_count(&merged).unwrap(), pages_a + pages_b);

        let infos = inspect_pdf_pages(&merged).unwrap();
        // Page 1 is portrait A4 from PDF A; page (pages_a + 1) is landscape A4 rotated 90 deg from PDF B.
        assert!((infos[0].media_box[2] - 595.28).abs() < 0.1);
        assert_eq!(infos[0].annotation_count, 1);
        assert!((infos[pages_a].media_box[2] - 841.89).abs() < 0.1);
        assert_eq!(infos[pages_a].rotate, 90);

        let extracted = extract_pdf_annotations(&merged).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].page, 1);
        assert_eq!(extracted[0].contents, "Pre-merge note on A1");

        // Reject < 2 inputs
        assert!(merge_pdfs(&[]).is_err());
        assert!(merge_pdfs(&[&pdf_a]).is_err());
    }

    #[test]
    fn split_pdf_extracts_ranges_and_passes_gs() {
        let pdf = markdown_to_native_pdf_bytes(&make_multipage_markdown("SplitDoc", 52), "Split")
            .unwrap();
        let total = pdf_page_count(&pdf).unwrap();
        assert!(total >= 4, "expected >= 4 pages, got {total}");

        let slice_2_3 = split_pdf(&pdf, "2-3").unwrap();
        verify_pdf_14_and_exact_xref(&slice_2_3);
        verify_with_ghostscript(&slice_2_3, "split_2_3");
        assert_eq!(pdf_page_count(&slice_2_3).unwrap(), 2);

        let slice_1_4 = split_pdf(&pdf, "1,4").unwrap();
        verify_pdf_14_and_exact_xref(&slice_1_4);
        verify_with_ghostscript(&slice_1_4, "split_1_4");
        assert_eq!(pdf_page_count(&slice_1_4).unwrap(), 2);

        assert!(split_pdf(&pdf, "1-99").is_err());
        assert!(split_pdf(&pdf, "3-1").is_err());
    }

    #[test]
    fn reorder_delete_rotate_pages_applies_angles_rejects_45_and_passes_gs() {
        let pdf =
            markdown_to_native_pdf_bytes(&make_multipage_markdown("RotDoc", 52), "Rotate").unwrap();
        assert!(pdf_page_count(&pdf).unwrap() >= 4);

        // Reorder [4, 2, 1] (deleting page 3+) with 90, 180, 270 degree rotations.
        let ops = [
            PageTransform::set_rotation(4, 90),
            PageTransform::set_rotation(2, 180),
            PageTransform::set_rotation(1, 270),
        ];
        let rotated = reorder_delete_rotate_pages(&pdf, &ops).unwrap();
        verify_pdf_14_and_exact_xref(&rotated);
        verify_with_ghostscript(&rotated, "rotated");

        let infos = inspect_pdf_pages(&rotated).unwrap();
        assert_eq!(infos.len(), 3);
        assert_eq!(infos[0].rotate, 90);
        assert_eq!(infos[1].rotate, 180);
        assert_eq!(infos[2].rotate, 270);

        // Relative rotation adds modulo 360: 90+90=180, 180+270=90, 270+90=0.
        let stacked = reorder_delete_rotate_pages(
            &rotated,
            &[
                PageTransform::add_rotation(1, 90),
                PageTransform::add_rotation(2, 270),
                PageTransform::add_rotation(3, 90),
            ],
        )
        .unwrap();
        verify_pdf_14_and_exact_xref(&stacked);
        let stacked_infos = inspect_pdf_pages(&stacked).unwrap();
        assert_eq!(stacked_infos[0].rotate, 180);
        assert_eq!(stacked_infos[1].rotate, 90);
        assert_eq!(stacked_infos[2].rotate, 0);

        // Reject invalid angles (45, -90, 360), out-of-range pages, and empty ops.
        assert!(reorder_delete_rotate_pages(&pdf, &[PageTransform::set_rotation(1, 45)]).is_err());
        assert!(reorder_delete_rotate_pages(&pdf, &[PageTransform::set_rotation(1, -90)]).is_err());
        assert!(reorder_delete_rotate_pages(&pdf, &[PageTransform::set_rotation(1, 360)]).is_err());
        assert!(reorder_delete_rotate_pages(&pdf, &[PageTransform::keep(0)]).is_err());
        assert!(reorder_delete_rotate_pages(&pdf, &[PageTransform::keep(999)]).is_err());
        assert!(reorder_delete_rotate_pages(&pdf, &[]).is_err());
    }

    #[test]
    fn annotations_text_and_highlight_roundtrip_and_passes_gs() {
        let pdf =
            markdown_to_native_pdf_bytes(&make_multipage_markdown("AnnotDoc", 36), "AnnotDoc")
                .unwrap();
        assert!(pdf_page_count(&pdf).unwrap() >= 2);

        let note = PdfAnnotationSpec::sticky_note(
            1,
            [64.0, 700.0, 88.0, 724.0],
            "Verify confidence interval (95% CI: 0.91-0.97) — Zan\u{00E9}",
            Some("Prof. Examiner".into()),
        );
        let highlight = PdfAnnotationSpec::highlight(
            2,
            [64.0, 620.0, 310.0, 636.0],
            "Key diagnostic yield finding",
            Some("Reviewer B".into()),
            [1.0, 0.95, 0.35],
        );

        let pass1 = add_pdf_annotations(&pdf, &[note.clone(), highlight.clone()]).unwrap();
        verify_pdf_14_and_exact_xref(&pass1);
        verify_with_ghostscript(&pass1, "annotated");

        // Second pass appends cleanly without dropping existing annotations.
        let note2 = PdfAnnotationSpec {
            page: 1,
            kind: PdfAnnotationKind::Highlight,
            rect: [64.0, 500.0, 260.0, 514.0],
            contents: "Second pass highlight".into(),
            author: None,
            color: [0.4, 0.9, 0.6],
            quad_points: None, // auto-derived from rect
        };
        let pass2 = add_pdf_annotations(&pass1, &[note2]).unwrap();
        verify_pdf_14_and_exact_xref(&pass2);
        verify_with_ghostscript(&pass2, "annotated_pass2");

        let extracted = extract_pdf_annotations(&pass2).unwrap();
        assert_eq!(extracted.len(), 3);

        assert_eq!(extracted[0].page, 1);
        assert_eq!(extracted[0].kind, PdfAnnotationKind::Text);
        assert_eq!(extracted[0].contents, note.contents);
        assert_eq!(extracted[0].author.as_deref(), Some("Prof. Examiner"));
        assert_eq!(extracted[0].rect, note.rect);

        assert_eq!(extracted[1].page, 1);
        assert_eq!(extracted[1].kind, PdfAnnotationKind::Highlight);
        assert_eq!(extracted[1].contents, "Second pass highlight");
        assert_eq!(
            extracted[1].quad_points,
            Some(vec![64.0, 514.0, 260.0, 514.0, 64.0, 500.0, 260.0, 500.0])
        );

        assert_eq!(extracted[2].page, 2);
        assert_eq!(extracted[2].kind, PdfAnnotationKind::Highlight);
        assert_eq!(extracted[2].contents, highlight.contents);
        assert_eq!(extracted[2].author.as_deref(), Some("Reviewer B"));
        assert_eq!(extracted[2].quad_points, highlight.quad_points);
        assert!((extracted[2].color[0] - 1.0).abs() < 1e-4);
        assert!((extracted[2].color[1] - 0.95).abs() < 1e-4);
        assert!((extracted[2].color[2] - 0.35).abs() < 1e-4);

        // Validation error checks
        let bad_page = PdfAnnotationSpec::sticky_note(99, [0.0, 0.0, 10.0, 10.0], "x", None);
        assert!(add_pdf_annotations(&pdf, &[bad_page]).is_err());

        let mut bad_qp = highlight.clone();
        bad_qp.quad_points = Some(vec![1.0, 2.0, 3.0]);
        assert!(add_pdf_annotations(&pdf, &[bad_qp]).is_err());
    }

    #[test]
    fn stamp_pdf_adds_watermark_header_footer_page_numbers_and_passes_gs() {
        let pdf =
            markdown_to_native_pdf_bytes(&make_multipage_markdown("StampDoc", 36), "StampDoc")
                .unwrap();
        let total = pdf_page_count(&pdf).unwrap();
        assert!(total >= 3);

        let opts = PdfStampOptions {
            watermark_text: Some("CONFIDENTIAL DRAFT".into()),
            header_text: Some("Blind Peer Review — {page}/{total}".into()),
            footer_text: Some("PageLens Pure-Rust Toolkit".into()),
            include_page_numbers: true,
            ..PdfStampOptions::default()
        };

        let stamped = stamp_pdf(&pdf, &opts).unwrap();
        verify_pdf_14_and_exact_xref(&stamped);
        verify_with_ghostscript(&stamped, "stamped");

        let text = String::from_utf8_lossy(&stamped);
        assert!(text.contains("(CONFIDENTIAL DRAFT) Tj"));
        assert!(text.contains("(PageLens Pure-Rust Toolkit) Tj"));
        assert!(text.contains(&format!("(Page 1 of {total}) Tj")));
        assert!(text.contains(&format!("(Page {total} of {total}) Tj")));
        assert!(text.contains("/HHStampF1"));
        assert!(text.contains("/HHStampF2"));
        assert!(text.contains("/HHStampGS1"));
        assert_eq!(pdf_page_count(&stamped).unwrap(), total);
    }

    #[test]
    fn metadata_edit_and_scrub_eliminates_info_and_xmp_leaks_and_passes_gs() {
        let pdf =
            markdown_to_native_pdf_bytes(&make_multipage_markdown("MetaDoc", 18), "Original Title")
                .unwrap();

        let updated_meta = PdfMetadata {
            title: Some("Revised Thesis Monograph".into()),
            author: Some("Dr. Alice Researcher".into()),
            subject: Some("Computational Genomics".into()),
            keywords: Some("exome, bioinformatics, benchmark".into()),
            creator: Some("PageLens Studio".into()),
            producer: Some("heyho-formats 0.1".into()),
        };
        let edited = edit_pdf_metadata(&pdf, &updated_meta).unwrap();
        verify_pdf_14_and_exact_xref(&edited);
        verify_with_ghostscript(&edited, "metadata_edited");

        let read_back = read_pdf_metadata(&edited).unwrap();
        assert_eq!(read_back, updated_meta);

        // Partial edit updates only Title and preserves other /Info fields.
        let partial = edit_pdf_metadata(
            &edited,
            &PdfMetadata {
                title: Some("Blind Review Title".into()),
                ..PdfMetadata::default()
            },
        )
        .unwrap();
        let read_partial = read_pdf_metadata(&partial).unwrap();
        assert_eq!(read_partial.title.as_deref(), Some("Blind Review Title"));
        assert_eq!(read_partial.author.as_deref(), Some("Dr. Alice Researcher"));
        assert_eq!(read_partial.creator.as_deref(), Some("PageLens Studio"));

        // Inject an XMP /Metadata stream with sensitive author/path strings into the Catalog.
        let with_xmp = inject_xmp_metadata_stream(
            &edited,
            "<x:xmpmeta><dc:creator>Dr. Alice Researcher</dc:creator><xmp:CreatorTool>/home/alice/private/tool</xmp:CreatorTool></x:xmpmeta>",
        );
        assert!(String::from_utf8_lossy(&with_xmp).contains("/home/alice/private/tool"));
        verify_pdf_14_and_exact_xref(&with_xmp);

        let scrubbed = scrub_pdf_metadata(&with_xmp).unwrap();
        verify_pdf_14_and_exact_xref(&scrubbed);
        verify_with_ghostscript(&scrubbed, "metadata_scrubbed");

        assert_eq!(
            read_pdf_metadata(&scrubbed).unwrap(),
            PdfMetadata::default()
        );
        let scrubbed_text = String::from_utf8_lossy(&scrubbed);
        for forbidden in [
            "/Info",
            "/Metadata",
            "Alice Researcher",
            "PageLens Studio",
            "heyho-formats",
            "/home/alice/private",
            "CreatorTool",
            "xmpmeta",
            "Revised Thesis Monograph",
        ] {
            assert!(
                !scrubbed_text.contains(forbidden),
                "scrubbed PDF leaked forbidden metadata string '{forbidden}'"
            );
        }
    }

    #[test]
    fn flatedecode_streams_and_nested_page_tree_inheritance_preserved_and_pass_gs() {
        // Construct a valid %PDF-1.4 with:
        //  - Nested /Pages tree (root -> intermediate /Pages -> 2 leaf /Page objects)
        //  - Inherited /MediaBox, /Resources, and /Rotate 90 on parent /Pages nodes
        //  - Compressed /FlateDecode content stream preserved transparently as raw bytes!
        let raw_stream = b"BT /F1 14 Tf 1 0 0 1 72 720 Tm (Compressed FlateDecode Page) Tj ET\n";
        let compressed = zlib_compress(raw_stream);

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        let mut offs = [0usize; 8];

        let mut push_obj = |id: usize, body: &[u8]| {
            offs[id] = pdf.len();
            pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        };

        push_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>");
        push_obj(
            2,
            b"<< /Type /Pages /Kids [ 3 0 R ] /Count 2 /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> >>",
        );
        push_obj(
            3,
            b"<< /Type /Pages /Parent 2 0 R /Kids [ 5 0 R 6 0 R ] /Count 2 /Rotate 90 >>",
        );
        push_obj(
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        push_obj(5, b"<< /Type /Page /Parent 3 0 R /Contents 7 0 R >>");
        push_obj(6, b"<< /Type /Page /Parent 3 0 R /Contents 7 0 R >>");

        let mut stream_body = Vec::new();
        stream_body.extend_from_slice(
            format!(
                "<< /Filter /FlateDecode /Length {} >>\nstream\n",
                compressed.len()
            )
            .as_bytes(),
        );
        stream_body.extend_from_slice(&compressed);
        stream_body.extend_from_slice(b"\nendstream");
        push_obj(7, &stream_body);

        let xref_off = pdf.len();
        pdf.extend_from_slice(b"xref\n0 8\n0000000000 65535 f \n");
        for &off in offs.iter().skip(1) {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n")
                .as_bytes(),
        );

        // Verify inherited MediaBox + Rotate=90 are discovered cleanly.
        let infos = inspect_pdf_pages(&pdf).unwrap();
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].media_box, [0.0, 0.0, 612.0, 792.0]);
        assert_eq!(infos[0].rotate, 90);

        // Stamp over the /FlateDecode page without decompressing/corrupting its compressed bytes.
        let stamped = stamp_pdf(
            &pdf,
            &PdfStampOptions {
                watermark_text: Some("FLATE OK".into()),
                include_page_numbers: true,
                ..PdfStampOptions::default()
            },
        )
        .unwrap();
        verify_pdf_14_and_exact_xref(&stamped);
        verify_with_ghostscript(&stamped, "flate_stamped");

        // Confirm exact raw compressed payload survived transparently byte-for-byte.
        assert!(
            find_bytes(&stamped, &compressed).is_some(),
            "compressed /FlateDecode bytes must be preserved transparently"
        );
    }

    #[test]
    fn fails_closed_on_encrypted_pdf_and_oversized_input() {
        // Minimal valid-looking encrypted PDF referencing /Encrypt in trailer.
        let encrypted = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n3 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 >>\nendobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000109 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R /Encrypt 3 0 R >>\nstartxref\n173\n%%EOF\n";

        let assert_sec = |res: Result<Vec<u8>>, name: &str| match res {
            Err(HeyHoError::SecurityViolation(_)) => {}
            other => {
                panic!("expected SecurityViolation on encrypted PDF for {name}, got {other:?}")
            }
        };

        assert_sec(split_pdf(encrypted, "1"), "split_pdf");
        assert_sec(merge_pdfs(&[encrypted, encrypted]), "merge_pdfs");
        assert_sec(
            reorder_delete_rotate_pages(encrypted, &[PageTransform::keep(1)]),
            "reorder_delete_rotate_pages",
        );
        assert_sec(add_pdf_annotations(encrypted, &[]), "add_pdf_annotations");
        assert!(matches!(
            extract_pdf_annotations(encrypted),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert_sec(
            stamp_pdf(encrypted, &PdfStampOptions::default()),
            "stamp_pdf",
        );
        assert_sec(
            edit_pdf_metadata(encrypted, &PdfMetadata::default()),
            "edit_pdf_metadata",
        );
        assert_sec(scrub_pdf_metadata(encrypted), "scrub_pdf_metadata");

        // Oversized input (> 100 MiB) rejected fail-closed with SecurityViolation.
        assert!(matches!(
            validate_input_size(MAX_PDF_INPUT_BYTES + 1),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let oversized = vec![b' '; MAX_PDF_INPUT_BYTES + 1];
        assert!(matches!(
            PdfDocument::parse(&oversized),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Encrypted PDF 1.5+ /Type /XRef stream also rejected fail-closed.
        let encrypted_xref_stm = b"%PDF-1.5\n1 0 obj\n<< /Type /XRef /Size 2 /Root 2 0 R /Encrypt 3 0 R /Length 0 >>\nstream\n\nendstream\nendobj\nstartxref\n9\n%%EOF\n";
        assert!(matches!(
            PdfDocument::parse(encrypted_xref_stm),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Cyclic /Pages tree rejected cleanly without stack overflow.
        let cyclic = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [ 2 0 R ] /Count 1 >>\nendobj\nxref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n116\n%%EOF\n";
        assert!(matches!(
            PdfDocument::parse(cyclic),
            Err(HeyHoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn incremental_prev_xref_indirect_length_and_string_escapes_parse_cleanly() {
        // Build a PDF with an indirect `/Length 6 0 R`, hex string `<5469746C65>` ("Title"),
        // nested literal parens `(Alpha (Beta) \053)`, and an incremental `/Prev` revision
        // updating object 3's `/Rotate` to 180 and `/Info` title.
        let stream_payload = b"BT /F1 12 Tf 1 0 0 1 72 720 Tm (Indirect Length OK) Tj ET\n";
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offs = vec![0usize; 8];

        let push = |buf: &mut Vec<u8>, offs: &mut [usize], id: usize, body: &[u8]| {
            offs[id] = buf.len();
            buf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            buf.extend_from_slice(body);
            buf.extend_from_slice(b"\nendobj\n");
        };

        push(&mut pdf, &mut offs, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
        push(
            &mut pdf,
            &mut offs,
            2,
            b"<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>",
        );
        push(
            &mut pdf,
            &mut offs,
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        );
        push(
            &mut pdf,
            &mut offs,
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        let mut stm = Vec::new();
        stm.extend_from_slice(b"<< /Length 6 0 R >>\nstream\n");
        stm.extend_from_slice(stream_payload);
        stm.extend_from_slice(b"\nendstream");
        push(&mut pdf, &mut offs, 5, &stm);
        push(
            &mut pdf,
            &mut offs,
            6,
            stream_payload.len().to_string().as_bytes(),
        );
        push(
            &mut pdf,
            &mut offs,
            7,
            b"<< /Title <4F6C64> /Author (Alpha (Beta) \\053) >>",
        );

        let xref1 = pdf.len();
        pdf.extend_from_slice(b"xref\n0 8\n0000000000 65535 f \n");
        for &o in offs.iter().skip(1) {
            pdf.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R >>\nstartxref\n{xref1}\n%%EOF\n")
                .as_bytes(),
        );

        // Append incremental update overriding object 3 (/Rotate 180) and object 7 (/Title <5469746C65>).
        let off3_new = pdf.len();
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Rotate 180 /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        );
        let off7_new = pdf.len();
        pdf.extend_from_slice(
            b"7 0 obj\n<< /Title <5469746C65> /Author (Alpha (Beta) \\053) >>\nendobj\n",
        );
        let xref2 = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n3 1\n{off3_new:010} 00000 n \n7 1\n{off7_new:010} 00000 n \ntrailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R /Prev {xref1} >>\nstartxref\n{xref2}\n%%EOF\n"
            )
            .as_bytes(),
        );

        let infos = inspect_pdf_pages(&pdf).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].rotate, 180);

        let meta = read_pdf_metadata(&pdf).unwrap();
        assert_eq!(meta.title.as_deref(), Some("Title"));
        assert_eq!(meta.author.as_deref(), Some("Alpha (Beta) +"));

        let rewritten = split_pdf(&pdf, "1").unwrap();
        verify_pdf_14_and_exact_xref(&rewritten);
        verify_with_ghostscript(&rewritten, "incremental_rewritten");
    }

    #[test]
    fn full_pipeline_merge_split_rotate_annotate_stamp_scrub_passes_gs() {
        let a = markdown_to_native_pdf_bytes(&make_multipage_markdown("PartOne", 24), "Part One")
            .unwrap();
        let b = markdown_to_native_pdf_bytes(&make_multipage_markdown("PartTwo", 24), "Part Two")
            .unwrap();

        let merged = merge_pdfs(&[&a, &b]).unwrap();
        let total_merged = pdf_page_count(&merged).unwrap();
        assert!(total_merged >= 4);

        let subset = split_pdf(&merged, "1,2-3").unwrap();
        assert_eq!(pdf_page_count(&subset).unwrap(), 3);

        let rotated = reorder_delete_rotate_pages(
            &subset,
            &[
                PageTransform::set_rotation(3, 90),
                PageTransform::set_rotation(1, 0),
            ],
        )
        .unwrap();
        assert_eq!(pdf_page_count(&rotated).unwrap(), 2);

        let annotated = add_pdf_annotations(
            &rotated,
            &[
                PdfAnnotationSpec::sticky_note(1, [50.0, 700.0, 74.0, 724.0], "E2E Note", None),
                PdfAnnotationSpec::highlight(
                    2,
                    [50.0, 600.0, 240.0, 616.0],
                    "E2E Highlight",
                    Some("Editor".into()),
                    [1.0, 0.88, 0.2],
                ),
            ],
        )
        .unwrap();

        let stamped = stamp_pdf(
            &annotated,
            &PdfStampOptions {
                watermark_text: Some("FINAL PROOF".into()),
                header_text: Some("PageLens Pipeline".into()),
                include_page_numbers: true,
                ..PdfStampOptions::default()
            },
        )
        .unwrap();

        let scrubbed = scrub_pdf_metadata(&stamped).unwrap();
        verify_pdf_14_and_exact_xref(&scrubbed);
        verify_with_ghostscript(&scrubbed, "full_pipeline_e2e");

        assert_eq!(
            read_pdf_metadata(&scrubbed).unwrap(),
            PdfMetadata::default()
        );
        let annots = extract_pdf_annotations(&scrubbed).unwrap();
        assert_eq!(annots.len(), 2);
        assert_eq!(annots[0].contents, "E2E Note");
        assert_eq!(annots[1].contents, "E2E Highlight");
    }

    fn inject_xmp_metadata_stream(pdf_bytes: &[u8], xmp_xml: &str) -> Vec<u8> {
        let doc = PdfDocument::parse(pdf_bytes).unwrap();
        let mut builder = PdfBuilder::new();
        let mut remap = BTreeMap::new();
        builder.info_obj_id = builder.import_info_dict(&doc, &mut remap).unwrap();
        for idx in 0..doc.page_count() {
            builder.import_page(&doc, idx, &mut remap, false).unwrap();
        }
        let mut xmp_dict = BTreeMap::new();
        xmp_dict.insert("Type".into(), PdfObject::Name("Metadata".into()));
        xmp_dict.insert("Subtype".into(), PdfObject::Name("XML".into()));
        let xmp_bytes = xmp_xml.as_bytes().to_vec();
        xmp_dict.insert("Length".into(), PdfObject::Int(xmp_bytes.len() as i64));
        let xmp_id = builder.add_object(PdfObject::Stream {
            dict: xmp_dict,
            data: xmp_bytes,
        });

        // Build with /Metadata xmp_id 0 R attached to Catalog (object 1).
        let mut catalog = BTreeMap::new();
        catalog.insert("Type".into(), PdfObject::Name("Catalog".into()));
        catalog.insert("Pages".into(), PdfObject::Ref(2, 0));
        catalog.insert("Metadata".into(), PdfObject::Ref(xmp_id, 0));

        let kids: Vec<PdfObject> = builder
            .page_ids
            .iter()
            .map(|&pid| PdfObject::Ref(pid, 0))
            .collect();
        let mut pages = BTreeMap::new();
        pages.insert("Type".into(), PdfObject::Name("Pages".into()));
        pages.insert("Kids".into(), PdfObject::Array(kids));
        pages.insert(
            "Count".into(),
            PdfObject::Int(builder.page_ids.len() as i64),
        );

        builder.objects.insert(1, PdfObject::Dict(catalog));
        builder.objects.insert(2, PdfObject::Dict(pages));

        let total_objects = (builder.next_id - 1) as usize;
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
        let mut offsets = vec![0usize; total_objects + 1];
        for (id, slot) in offsets.iter_mut().enumerate().skip(1).take(total_objects) {
            *slot = out.len();
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            serialize_pdf_object(
                builder
                    .objects
                    .get(&(id as u32))
                    .unwrap_or(&PdfObject::Null),
                &mut out,
            );
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_offset = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", total_objects + 1).as_bytes(),
        );
        for &off in offsets.iter().skip(1) {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(b"trailer\n<< /Size ");
        out.extend_from_slice((total_objects + 1).to_string().as_bytes());
        out.extend_from_slice(b" /Root 1 0 R");
        if let Some(info_id) = builder.info_obj_id {
            out.extend_from_slice(format!(" /Info {info_id} 0 R").as_bytes());
        }
        out.extend_from_slice(format!(" >>\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
        out
    }

    #[test]
    fn rt1_indirect_stream_length_oob_offset_fails_safely() {
        // Red-Team #1: Obj 1 stream references `/Length 9 0 R` where Obj 9 has OOB xref offset `0999999999`.
        // Must return Err(HeyHoError::InvalidFormat) cleanly with zero panic.
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let off1 = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Length 9 0 R >>\nstream\nhello\nendstream\nendobj\n");
        let off2 = pdf.len();
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n");
        let off3 = pdf.len();
        pdf.extend_from_slice(b"3 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
        let xref_off = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n0 10\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \n0000000000 65535 f \n0000000000 65535 f \n0000000000 65535 f \n0000000000 65535 f \n0000000000 65535 f \n0999999999 00000 n \ntrailer\n<< /Size 10 /Root 2 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );

        let err = PdfDocument::parse(&pdf).unwrap_err();
        assert!(
            matches!(err, HeyHoError::InvalidFormat(_)),
            "expected InvalidFormat for OOB indirect /Length offset, got {err:?}"
        );
    }

    #[test]
    fn rt1_indirect_stream_length_deep_chain_fails_safely() {
        // Red-Team #1 depth guard: chain of > MAX_PARSE_DEPTH nested indirect stream /Length refs.
        let chain_len = MAX_PARSE_DEPTH + 4;
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = vec![0usize; chain_len + 3];
        for (i, slot) in offsets.iter_mut().enumerate().skip(1).take(chain_len) {
            *slot = pdf.len();
            let next = i + 1;
            pdf.extend_from_slice(
                format!("{i} 0 obj\n<< /Length {next} 0 R >>\nstream\nx\nendstream\nendobj\n")
                    .as_bytes(),
            );
        }
        let leaf_len_id = chain_len + 1;
        offsets[leaf_len_id] = pdf.len();
        pdf.extend_from_slice(format!("{leaf_len_id} 0 obj\n1\nendobj\n").as_bytes());
        let root_id = chain_len + 2;
        offsets[root_id] = pdf.len();
        pdf.extend_from_slice(
            format!("{root_id} 0 obj\n<< /Type /Catalog /Pages 1 0 R >>\nendobj\n").as_bytes(),
        );
        let xref_off = pdf.len();
        pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", root_id + 1).as_bytes());
        for &off in offsets.iter().skip(1) {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {root_id} 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
                root_id + 1
            )
            .as_bytes(),
        );

        let err = PdfDocument::parse(&pdf).unwrap_err();
        assert!(
            matches!(err, HeyHoError::InvalidFormat(_)),
            "expected InvalidFormat for deep indirect /Length chain, got {err:?}"
        );
    }

    #[test]
    fn rt1_pages_dag_exponential_dos_rejected_fast() {
        // Red-Team #2: ~1.5 KiB PDF with 35 empty `/Pages` DAG nodes (`/Kids [i+1 0 R i+1 0 R] /Count 0`).
        // Previously triggered exponential 2^35 CPU hang; must fail closed in < 0.2s.
        let dag_depth = 35usize;
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let total_objs = 1 + dag_depth + 1; // 1 = Catalog, 2..=36 = DAG Pages, 37 = empty leaf Pages
        let mut offsets = vec![0usize; total_objs + 1];

        offsets[1] = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        for level in 0..dag_depth {
            let id = 2 + level;
            let child = id + 1;
            offsets[id] = pdf.len();
            pdf.extend_from_slice(
                format!(
                    "{id} 0 obj\n<< /Type /Pages /Kids [{child} 0 R {child} 0 R] /Count 0 >>\nendobj\n"
                )
                .as_bytes(),
            );
        }
        let leaf_id = 2 + dag_depth;
        offsets[leaf_id] = pdf.len();
        pdf.extend_from_slice(
            format!("{leaf_id} 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n").as_bytes(),
        );

        let xref_off = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", total_objs + 1).as_bytes(),
        );
        for &off in offsets.iter().skip(1) {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n",
                total_objs + 1
            )
            .as_bytes(),
        );

        let t0 = std::time::Instant::now();
        let err = PdfDocument::parse(&pdf).unwrap_err();
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 0.2,
            "DAG rejection took too long: {elapsed:?}"
        );
        assert!(
            matches!(
                err,
                HeyHoError::InvalidFormat(_) | HeyHoError::SecurityViolation(_)
            ),
            "expected InvalidFormat or SecurityViolation on /Pages DAG, got {err:?}"
        );
    }

    #[test]
    fn rt1_stamp_pdf_extreme_mediabox_overflow_rejected() {
        // Red-Team #18: `/MediaBox [-1e308 -1e308 1e308 1e308]` previously overflowed to `inf`
        // and emitted literal `inf` operators in stamped PDF streams.
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n");
        let off1 = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        let off2 = pdf.len();
        pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        let off3 = pdf.len();
        pdf.extend_from_slice(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [-1e308 -1e308 1e308 1e308] >>\nendobj\n",
        );
        let xref_off = pdf.len();
        pdf.extend_from_slice(
            format!(
                "xref\n0 4\n0000000000 65535 f \n{off1:010} 00000 n \n{off2:010} 00000 n \n{off3:010} 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );

        let err = stamp_pdf(
            &pdf,
            &PdfStampOptions {
                watermark_text: Some("DRAFT".into()),
                header_text: Some("Header".into()),
                include_page_numbers: true,
                ..PdfStampOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, HeyHoError::InvalidFormat(_)),
            "expected InvalidFormat for extreme /MediaBox, got {err:?}"
        );

        // Zero-area /MediaBox must also be rejected cleanly.
        assert!(validate_media_box([100.0, 100.0, 100.0, 200.0]).is_err());
        assert!(validate_media_box([0.0, 0.0, f64::INFINITY, 500.0]).is_err());
        assert!(validate_media_box([-2e6, 0.0, 100.0, 100.0]).is_err());
    }

    #[test]
    fn parses_pdf_15_xref_stream_png_up_predictor_objstm_and_detects_type3_fonts() {
        // Build a synthetic PDF 1.5 with:
        // - Obj 1 (compressed in ObjStm 5, idx 0): /Catalog -> /Pages 2 0 R
        // - Obj 2 (compressed in ObjStm 5, idx 1): /Pages /Kids [3 0 R 4 0 R] /Count 2
        // - Obj 3 (compressed in ObjStm 5, idx 2): /Page 1 with /Resources referencing Type3 font 6 0 R
        // - Obj 4 (compressed in ObjStm 5, idx 3): /Page 2
        // - Obj 6 (compressed in ObjStm 5, idx 4): /Font /Subtype /Type3
        // - Obj 5 (uncompressed): /Type /ObjStm (/FlateDecode)
        // - Obj 7 (uncompressed): /Type /XRef (/FlateDecode + PNG Predictor 12 Up filter, /W [1 3 1])
        let obj1 = b"<< /Type /Catalog /Pages 2 0 R >>";
        let obj2 = b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>";
        let obj3 = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 6 0 R >> >> >>";
        let obj4 = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>";
        let obj6 = b"<< /Type /Font /Subtype /Type3 /Name /F1 >>";

        let bodies: [(u32, &[u8]); 5] = [(1, obj1), (2, obj2), (3, obj3), (4, obj4), (6, obj6)];
        let mut hdr = String::new();
        let mut body_buf = Vec::new();
        for (id, bytes) in bodies {
            let rel = body_buf.len();
            let _ = write!(hdr, "{id} {rel} ");
            body_buf.extend_from_slice(bytes);
            body_buf.push(b'\n');
        }
        let first_off = hdr.len();
        let mut objstm_plain = hdr.into_bytes();
        objstm_plain.extend_from_slice(&body_buf);
        let objstm_comp = zlib_compress(&objstm_plain);

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

        let off5 = pdf.len();
        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /ObjStm /N 5 /First {first_off} /Filter /FlateDecode /Length {} >>\nstream\n",
                objstm_comp.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&objstm_comp);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");

        let off7 = pdf.len();
        // Raw XRef rows for objects 0..8 (each 5 bytes: W = [1 3 1]):
        let rows: [[u8; 5]; 8] = [
            [0, 0, 0, 0, 255], // obj 0: free
            [2, 0, 0, 5, 0],   // obj 1: ObjStm 5 idx 0
            [2, 0, 0, 5, 1],   // obj 2: ObjStm 5 idx 1
            [2, 0, 0, 5, 2],   // obj 3: ObjStm 5 idx 2
            [2, 0, 0, 5, 3],   // obj 4: ObjStm 5 idx 3
            [
                1,
                ((off5 >> 16) & 0xFF) as u8,
                ((off5 >> 8) & 0xFF) as u8,
                (off5 & 0xFF) as u8,
                0,
            ], // obj 5
            [2, 0, 0, 5, 4],   // obj 6: ObjStm 5 idx 4
            [
                1,
                ((off7 >> 16) & 0xFF) as u8,
                ((off7 >> 8) & 0xFF) as u8,
                (off7 & 0xFF) as u8,
                0,
            ], // obj 7
        ];
        // Apply PNG Up (filter=2, /Predictor 12) encoding:
        let mut pred_encoded = Vec::with_capacity(8 * 6);
        let mut prev = [0u8; 5];
        for row in &rows {
            pred_encoded.push(2u8); // PNG Up filter
            for c in 0..5 {
                pred_encoded.push(row[c].wrapping_sub(prev[c]));
            }
            prev = *row;
        }
        let xref_comp = zlib_compress(&pred_encoded);

        pdf.extend_from_slice(
            format!(
                "7 0 obj\n<< /Type /XRef /Size 8 /Index [0 8] /W [1 3 1] /Root 1 0 R /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 5 >> /Length {} >>\nstream\n",
                xref_comp.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&xref_comp);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(format!("startxref\n{off7}\n%%EOF\n").as_bytes());

        let doc =
            PdfDocument::parse(&pdf).expect("PDF 1.5 XRef + Predictor 12 + ObjStm must parse");
        assert_eq!(doc.page_count(), 2);
        assert_eq!(doc.declared_page_count(), Some(2));
        assert_eq!(doc.type3_bitmap_font_count(), 1);
        assert_eq!(count_pdf_type3_fonts(&pdf).unwrap(), 1);

        // Preflight must also report exact 2 pages and 1 Type-3 bitmap font via PdfDocument!
        let pre = inspect_pdf_bytes(&pdf);
        assert_eq!(pre.page_count_estimate, 2);
        assert_eq!(pre.type3_bitmap_fonts, 1);
        assert!(!pre.passed);
    }

    #[test]
    fn pdf_15_rejects_nested_objstm_cycle_and_oversized_xref_size() {
        // Object 1 claims to be inside ObjStm 2, and ObjStm 2 claims to be inside ObjStm 1 (cycle/nesting forbidden!).
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.5\n");
        let off3 = pdf.len();
        let raw_rows: Vec<u8> = vec![
            0,
            0,
            0, // obj 0: free
            2,
            2,
            0, // obj 1: in ObjStm 2
            2,
            1,
            0, // obj 2: in ObjStm 1 (forbidden!)
            1,
            (off3 as u8),
            0, // obj 3: xref stream
        ];
        pdf.extend_from_slice(
            format!(
                "3 0 obj\n<< /Type /XRef /Size 4 /W [1 1 1] /Root 1 0 R /Length {} >>\nstream\n",
                raw_rows.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&raw_rows);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(format!("startxref\n{off3}\n%%EOF\n").as_bytes());
        assert!(PdfDocument::parse(&pdf).is_err());

        // Oversized /Size > MAX_OBJECT_COUNT rejected fail-closed with SecurityViolation.
        let bomb_xref = b"%PDF-1.5\n1 0 obj\n<< /Type /XRef /Size 99999999 /W [1 3 1] /Root 2 0 R /Length 0 >>\nstream\n\nendstream\nendobj\nstartxref\n9\n%%EOF\n";
        assert!(matches!(
            PdfDocument::parse(bomb_xref),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }
}
