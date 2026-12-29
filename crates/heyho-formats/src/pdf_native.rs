//! **PressForge** & **Typeset Studio** — Zero-TeX native multi-page `%PDF-1.4` writer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero external binary dependency (`pdflatex` not required), atomic file output via `atomic_write_bytes`, strict 20-byte `xref` offset table, and Standard Type-1 base fonts (0 Type-3 bitmap fonts)
//! - **Key Public APIs:** `document_to_native_pdf_bytes`, `markdown_to_native_pdf_bytes`, `write_native_pdf`, `svg_to_vector_pdf_bytes`, `svg_to_png_bytes`
//!
//! Renders `Document` IR or Markdown directly into multi-page `%PDF-1.4` files with wrapped typography, 10 pt `/Courier` code blocks, Booktabs ruled tables with repeating continuation headers, Roman/Arabic section `/PageLabels` and footers, and hierarchical `/Outlines` bookmark trees, AND converts SVG vector graphics directly into native `%PDF-1.4` (0 Type-3 fonts) and exact-DPI lossless PNG (`pHYs` chunk + pure-Rust zlib/DEFLATE + CRC32).

use crate::docx::base64_decode;
use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TocFieldKind,
};
use crate::markdown::parse_markdown;
use heyho_core::crc32::crc32;
use heyho_core::deflate::{deflate_raw, inflate_raw};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::{validate_well_formed_xml, xml_unescape};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

// Standard A4 dimensions in PDF points (1 pt = 1/72 inch)
const A4_PORTRAIT_W: f64 = 595.28;
const A4_PORTRAIT_H: f64 = 841.89;
const MARGIN_X: f64 = 64.0;
const MARGIN_TOP: f64 = 64.0;
const MARGIN_BOTTOM: f64 = 62.0;
const FOOTER_Y: f64 = 34.0;

const BODY_FONT_SIZE: f64 = 10.5;
const BODY_LEADING: f64 = 14.8;
const CODE_FONT_SIZE: f64 = 10.0;
const CODE_LEADING: f64 = 13.2;
const TABLE_FONT_SIZE: f64 = 9.5;
const TABLE_LEADING: f64 = 12.4;

/// PDF Type-1 standard font resource aliases emitted on every page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PdfFont {
    Helvetica,        // /F1
    HelveticaBold,    // /F2
    HelveticaOblique, // /F3
    Courier,          // /F4
}

impl PdfFont {
    fn resource_name(self) -> &'static str {
        match self {
            Self::Helvetica => "/F1",
            Self::HelveticaBold => "/F2",
            Self::HelveticaOblique => "/F3",
            Self::Courier => "/F4",
        }
    }
}

/// Official Adobe AFM character widths (in 1/1000 em) for `/Helvetica` ASCII `0x20..=0x7E`.
const HELVETICA_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278,
    278, // 0x20..0x2F
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584,
    556, // 0x30..0x3F
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722,
    778, // 0x40..0x4F
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
    556, // 0x50..0x5F
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556,
    556, // 0x60..0x6F
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, // 0x70..0x7E
];

#[derive(Clone, Debug)]
struct StyledAtom {
    text: String,
    font: PdfFont,
    size: f64,
    rgb: (f64, f64, f64),
    underline: bool,
    is_space: bool,
}

#[derive(Clone, Debug)]
struct OutlineItem {
    level: u8,
    title: String,
    page_index: usize,
    y_top: f64,
}

#[derive(Clone, Debug)]
struct PdfEmbeddedImage {
    width: u32,
    height: u32,
    filter: &'static str,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct RenderedPage {
    width: f64,
    height: f64,
    stream: String,
    page_num_format: PageNumberFormat,
    page_number: u32,
    suppress_footer: bool,
    has_content: bool,
    image_refs: Vec<(String, usize)>,
}

impl RenderedPage {
    fn new(
        orientation: SectionOrientation,
        page_num_format: PageNumberFormat,
        page_number: u32,
        suppress_footer: bool,
    ) -> Self {
        let (width, height) = match orientation {
            SectionOrientation::Portrait => (A4_PORTRAIT_W, A4_PORTRAIT_H),
            SectionOrientation::Landscape => (A4_PORTRAIT_H, A4_PORTRAIT_W),
        };
        Self {
            width,
            height,
            stream: String::new(),
            page_num_format,
            page_number,
            suppress_footer,
            has_content: false,
            image_refs: Vec::new(),
        }
    }

    fn content_width(&self) -> f64 {
        self.width - 2.0 * MARGIN_X
    }
}

struct PdfLayoutEngine {
    pages: Vec<RenderedPage>,
    outlines: Vec<OutlineItem>,
    images: Vec<PdfEmbeddedImage>,
    cursor_y: f64,
    orientation: SectionOrientation,
    page_num_format: PageNumberFormat,
    next_page_num: u32,
    different_first_page: bool,
}

impl PdfLayoutEngine {
    fn new() -> Self {
        let first = RenderedPage::new(
            SectionOrientation::Portrait,
            PageNumberFormat::Decimal,
            1,
            false,
        );
        let top_y = first.height - MARGIN_TOP;
        Self {
            pages: vec![first],
            outlines: Vec::new(),
            images: Vec::new(),
            cursor_y: top_y,
            orientation: SectionOrientation::Portrait,
            page_num_format: PageNumberFormat::Decimal,
            next_page_num: 2,
            different_first_page: false,
        }
    }

    fn current_page_index(&self) -> usize {
        self.pages.len() - 1
    }

    fn current_page(&self) -> &RenderedPage {
        // Invariant: `self.pages` always contains at least 1 page.
        &self.pages[self.pages.len() - 1]
    }

    fn current_page_mut(&mut self) -> &mut RenderedPage {
        let idx = self.pages.len() - 1;
        &mut self.pages[idx]
    }

    fn content_width(&self) -> f64 {
        self.current_page().content_width()
    }

    fn is_at_top(&self) -> bool {
        let top_y = self.current_page().height - MARGIN_TOP;
        (top_y - self.cursor_y).abs() < 1.0
    }

    fn start_new_page(&mut self) {
        let page_num = self.next_page_num;
        self.next_page_num = self.next_page_num.saturating_add(1);
        let page = RenderedPage::new(
            self.orientation,
            self.page_num_format,
            page_num,
            self.page_num_format == PageNumberFormat::None,
        );
        let top_y = page.height - MARGIN_TOP;
        self.pages.push(page);
        self.cursor_y = top_y;
    }

    fn ensure_vertical_space(&mut self, needed: f64) {
        if self.cursor_y - needed < MARGIN_BOTTOM && !self.is_at_top() {
            self.start_new_page();
        }
    }

    fn apply_section_directive(&mut self, dir: &SectionDirective) {
        if let Some(ori) = dir.orientation {
            self.orientation = ori;
        }
        if let Some(fmt) = dir.page_number {
            self.page_num_format = fmt;
        }
        self.different_first_page =
            dir.different_first_page || self.page_num_format == PageNumberFormat::None;

        let section_start_num = dir.page_start.unwrap_or_else(|| {
            if self.current_page().has_content {
                self.next_page_num
            } else {
                self.current_page().page_number
            }
        });

        let suppress = self.different_first_page || self.page_num_format == PageNumberFormat::None;

        if self.current_page().has_content {
            let page = RenderedPage::new(
                self.orientation,
                self.page_num_format,
                section_start_num,
                suppress,
            );
            let top_y = page.height - MARGIN_TOP;
            self.pages.push(page);
            self.cursor_y = top_y;
            self.next_page_num = section_start_num.saturating_add(1);
        } else {
            // Apply directly to the still-empty current page so no blank page is emitted
            let (w, h) = match self.orientation {
                SectionOrientation::Portrait => (A4_PORTRAIT_W, A4_PORTRAIT_H),
                SectionOrientation::Landscape => (A4_PORTRAIT_H, A4_PORTRAIT_W),
            };
            let page_fmt = self.page_num_format;
            let cur = self.current_page_mut();
            cur.width = w;
            cur.height = h;
            cur.page_num_format = page_fmt;
            cur.page_number = section_start_num;
            cur.suppress_footer = suppress;
            self.cursor_y = h - MARGIN_TOP;
            self.next_page_num = section_start_num.saturating_add(1);
        }
    }

    fn draw_text_run(
        &mut self,
        x: f64,
        y: f64,
        text: &str,
        font: PdfFont,
        size: f64,
        rgb: (f64, f64, f64),
    ) {
        if text.is_empty() {
            return;
        }
        let escaped = encode_pdf_winansi_string(text);
        let cur = self.current_page_mut();
        cur.has_content = true;
        let _ = writeln!(
            cur.stream,
            "BT {r:.3} {g:.3} {b:.3} rg {fname} {size:.2} Tf 1 0 0 1 {x:.2} {y:.2} Tm ({escaped}) Tj ET",
            r = rgb.0,
            g = rgb.1,
            b = rgb.2,
            fname = font.resource_name(),
        );
    }

    fn draw_line(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, width: f64, rgb: (f64, f64, f64)) {
        let cur = self.current_page_mut();
        cur.has_content = true;
        let _ = writeln!(
            cur.stream,
            "q {width:.2} w {r:.3} {g:.3} {b:.3} RG {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S Q",
            r = rgb.0,
            g = rgb.1,
            b = rgb.2,
        );
    }

    fn draw_filled_rect(
        &mut self,
        x: f64,
        y: f64,
        w: f64,
        h: f64,
        fill_rgb: (f64, f64, f64),
        stroke_rgb: Option<(f64, f64, f64)>,
    ) {
        let cur = self.current_page_mut();
        cur.has_content = true;
        if let Some((sr, sg, sb)) = stroke_rgb {
            let _ = writeln!(
                cur.stream,
                "q 0.50 w {fr:.3} {fg:.3} {fb:.3} rg {sr:.3} {sg:.3} {sb:.3} RG {x:.2} {y:.2} {w:.2} {h:.2} re B Q",
                fr = fill_rgb.0,
                fg = fill_rgb.1,
                fb = fill_rgb.2,
            );
        } else {
            let _ = writeln!(
                cur.stream,
                "q {fr:.3} {fg:.3} {fb:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f Q",
                fr = fill_rgb.0,
                fg = fill_rgb.1,
                fb = fill_rgb.2,
            );
        }
    }

    fn emit_document(&mut self, doc: &Document) {
        // Optional document title banner ONLY when a standalone Markdown doc lacks its own
        // titlepage/heading/logo and has a human-authored title (never emit bogus `python-docx` banners!).
        let first_content = doc
            .blocks
            .iter()
            .find(|b| !matches!(b, Block::SectionBreak(_) | Block::TocField(_)));
        let starts_with_h1_or_img = matches!(
            first_content,
            Some(Block::Heading { level: 1, .. } | Block::Image { .. })
        );
        let synthetic_author = matches!(
            doc.author.trim().to_ascii_lowercase().as_str(),
            "python-docx" | "hey-ho author"
        );
        let trimmed_title = doc.title.trim();
        let filename_like_title = trimmed_title.contains('_') && !trimmed_title.contains(' ');

        if !starts_with_h1_or_img
            && !synthetic_author
            && !filename_like_title
            && !trimmed_title.is_empty()
            && trimmed_title != "Untitled Document"
            && trimmed_title != "Imported Document"
        {
            let title_str = doc.title.clone();
            let title_inlines = vec![Inline::Bold(title_str)];
            self.emit_heading(1, &title_inlines, false);
            if !doc.author.trim().is_empty() || !doc.date.trim().is_empty() {
                let mut meta_parts = Vec::new();
                if !doc.author.trim().is_empty() {
                    meta_parts.push(doc.author.trim().to_string());
                }
                if !doc.date.trim().is_empty() {
                    meta_parts.push(doc.date.trim().to_string());
                }
                let meta_line = meta_parts.join("  |  ");
                let baseline = self.cursor_y - 10.0;
                self.draw_text_run(
                    MARGIN_X,
                    baseline,
                    &meta_line,
                    PdfFont::HelveticaOblique,
                    10.0,
                    (0.35, 0.35, 0.40),
                );
                self.cursor_y -= 18.0;
            }
        }

        for block in &doc.blocks {
            match block {
                Block::Heading { level, inlines } => {
                    self.emit_heading(*level, inlines, true);
                }
                Block::Paragraph(inlines) => {
                    self.emit_styled_paragraph(
                        inlines,
                        MARGIN_X,
                        self.content_width(),
                        BODY_FONT_SIZE,
                        BODY_LEADING,
                        6.0,
                    );
                }
                Block::BlockQuote(inlines) => {
                    self.emit_blockquote(inlines);
                }
                Block::List { ordered, items } => {
                    self.emit_list(*ordered, items);
                }
                Block::CodeBlock { lang, code } => {
                    self.emit_code_block(lang, code);
                }
                Block::MathBlock(expr) => {
                    self.emit_math_block(expr);
                }
                Block::Table(table) => {
                    self.emit_booktabs_table(table);
                }
                Block::HorizontalRule => {
                    self.ensure_vertical_space(16.0);
                    self.cursor_y -= 6.0;
                    let w = self.content_width();
                    self.draw_line(
                        MARGIN_X,
                        self.cursor_y,
                        MARGIN_X + w,
                        self.cursor_y,
                        0.7,
                        (0.65, 0.65, 0.70),
                    );
                    self.cursor_y -= 10.0;
                }
                Block::SectionBreak(dir) => {
                    self.apply_section_directive(dir);
                }
                Block::Image {
                    alt,
                    src,
                    svg_data,
                    short_caption,
                } => {
                    self.emit_image_block(alt, src, svg_data.as_deref(), short_caption.as_deref());
                }
                Block::TocField(kind) => {
                    self.emit_toc_field(*kind, doc);
                }
            }
        }

        // Stamp page footers onto every finalized page
        for page in &mut self.pages {
            if page.suppress_footer || page.page_num_format == PageNumberFormat::None {
                continue;
            }
            let label = page.page_num_format.format_page(page.page_number);
            if label.is_empty() {
                continue;
            }
            let label_w = measure_text_width(&label, PdfFont::Helvetica, 9.5);
            let x = ((page.width - label_w) * 0.5).max(MARGIN_X);
            let escaped = encode_pdf_winansi_string(&label);
            let _ = writeln!(
                page.stream,
                "BT 0.280 0.280 0.300 rg /F1 9.50 Tf 1 0 0 1 {x:.2} {FOOTER_Y:.2} Tm ({escaped}) Tj ET"
            );
        }
    }

    fn emit_heading(&mut self, level: u8, inlines: &[Inline], add_to_outlines: bool) {
        let clamped = level.clamp(1, 4);
        let (font, size, leading, space_before, space_after) = match clamped {
            1 => (PdfFont::HelveticaBold, 17.5, 23.0, 14.0, 8.0),
            2 => (PdfFont::HelveticaBold, 14.0, 18.8, 12.0, 6.0),
            3 => (PdfFont::HelveticaBold, 12.0, 16.0, 10.0, 4.5),
            _ => (PdfFont::HelveticaOblique, 11.0, 14.8, 8.0, 4.0),
        };

        let plain: String = inlines.iter().map(Inline::plain_text).collect();
        let clean_title = plain.trim().to_string();
        if clean_title.is_empty() {
            return;
        }

        let max_w = self.content_width();
        let wrapped = wrap_plain_text(&clean_title, font, size, max_w);
        let block_h = (wrapped.len() as f64) * leading + space_after;

        if !self.is_at_top() {
            self.cursor_y -= space_before;
        }
        // Keep heading together with at least 2 body lines to avoid orphan headings
        self.ensure_vertical_space(block_h + BODY_LEADING * 2.0);

        let heading_page = self.current_page_index();
        let heading_y_top = (self.cursor_y + 4.0).min(self.current_page().height - 12.0);
        if add_to_outlines {
            self.outlines.push(OutlineItem {
                level: clamped,
                title: clean_title,
                page_index: heading_page,
                y_top: heading_y_top,
            });
        }

        let color = match clamped {
            1 => (0.08, 0.14, 0.28),
            2 => (0.12, 0.18, 0.30),
            _ => (0.15, 0.15, 0.18),
        };

        for line in &wrapped {
            self.ensure_vertical_space(leading);
            let baseline = self.cursor_y - size * 0.80;
            self.draw_text_run(MARGIN_X, baseline, line, font, size, color);
            self.cursor_y -= leading;
        }

        if clamped == 1 {
            let w = self.content_width();
            self.draw_line(
                MARGIN_X,
                self.cursor_y + 2.0,
                MARGIN_X + w,
                self.cursor_y + 2.0,
                0.75,
                (0.25, 0.36, 0.56),
            );
        }
        self.cursor_y -= space_after;
    }

    fn emit_styled_paragraph(
        &mut self,
        inlines: &[Inline],
        left_x: f64,
        max_width: f64,
        base_size: f64,
        leading: f64,
        space_after: f64,
    ) {
        let atoms = tokenize_inlines(inlines, base_size, false);
        if atoms.is_empty() {
            return;
        }
        let lines = wrap_styled_atoms(&atoms, max_width);
        for line in lines {
            self.ensure_vertical_space(leading);
            let baseline = self.cursor_y - base_size * 0.80;
            let mut x = left_x;
            for seg in line {
                let w = measure_text_width(&seg.text, seg.font, seg.size);
                if !seg.is_space {
                    self.draw_text_run(x, baseline, &seg.text, seg.font, seg.size, seg.rgb);
                    if seg.underline {
                        self.draw_line(x, baseline - 1.5, x + w, baseline - 1.5, 0.5, seg.rgb);
                    }
                }
                x += w;
            }
            self.cursor_y -= leading;
        }
        self.cursor_y -= space_after;
    }

    fn emit_blockquote(&mut self, inlines: &[Inline]) {
        let atoms = tokenize_inlines(inlines, BODY_FONT_SIZE, true);
        if atoms.is_empty() {
            return;
        }
        let indent = 16.0;
        let max_w = (self.content_width() - indent).max(60.0);
        let lines = wrap_styled_atoms(&atoms, max_w);
        for line in lines {
            self.ensure_vertical_space(BODY_LEADING);
            let top = self.cursor_y;
            let bot = self.cursor_y - BODY_LEADING;
            self.draw_line(
                MARGIN_X + 5.0,
                top,
                MARGIN_X + 5.0,
                bot,
                1.8,
                (0.55, 0.60, 0.68),
            );
            let baseline = self.cursor_y - BODY_FONT_SIZE * 0.80;
            let mut x = MARGIN_X + indent;
            for seg in line {
                let w = measure_text_width(&seg.text, seg.font, seg.size);
                if !seg.is_space {
                    self.draw_text_run(x, baseline, &seg.text, seg.font, seg.size, seg.rgb);
                }
                x += w;
            }
            self.cursor_y -= BODY_LEADING;
        }
        self.cursor_y -= 6.0;
    }

    fn emit_list(&mut self, ordered: bool, items: &[Vec<Inline>]) {
        let indent = 18.0;
        let max_w = (self.content_width() - indent).max(60.0);
        for (idx, item) in items.iter().enumerate() {
            let marker = if ordered {
                format!("{}.", idx + 1)
            } else {
                "\u{2022}".to_string()
            };
            let atoms = tokenize_inlines(item, BODY_FONT_SIZE, false);
            let lines = wrap_styled_atoms(&atoms, max_w);
            if lines.is_empty() {
                continue;
            }
            for (line_idx, line) in lines.into_iter().enumerate() {
                self.ensure_vertical_space(BODY_LEADING);
                let baseline = self.cursor_y - BODY_FONT_SIZE * 0.80;
                if line_idx == 0 {
                    self.draw_text_run(
                        MARGIN_X + 3.0,
                        baseline,
                        &marker,
                        PdfFont::HelveticaBold,
                        BODY_FONT_SIZE,
                        (0.15, 0.15, 0.20),
                    );
                }
                let mut x = MARGIN_X + indent;
                for seg in line {
                    let w = measure_text_width(&seg.text, seg.font, seg.size);
                    if !seg.is_space {
                        self.draw_text_run(x, baseline, &seg.text, seg.font, seg.size, seg.rgb);
                    }
                    x += w;
                }
                self.cursor_y -= BODY_LEADING;
            }
            self.cursor_y -= 2.5;
        }
        self.cursor_y -= 4.0;
    }

    /// Emits a strictly 10 pt `/Courier` monospace code block with shaded box and page splitting.
    fn emit_code_block(&mut self, lang: &str, code: &str) {
        let box_w = self.content_width();
        let pad_x = 8.0;
        let pad_y = 6.0;
        let inner_w = (box_w - 2.0 * pad_x).max(60.0);
        let char_w = 0.600 * CODE_FONT_SIZE; // Exact Courier metric = 6.0 pt at 10 pt
        let max_chars = ((inner_w / char_w).floor() as usize).max(16);

        let mut display_lines: Vec<String> = Vec::new();
        for raw in code.replace('\t', "    ").lines() {
            if raw.is_empty() {
                display_lines.push(String::new());
            } else {
                let chars: Vec<char> = raw.chars().collect();
                for chunk in chars.chunks(max_chars) {
                    display_lines.push(chunk.iter().collect());
                }
            }
        }
        if display_lines.is_empty() {
            display_lines.push(String::new());
        }

        // Optional compact language badge line above first chunk
        if !lang.trim().is_empty() {
            self.ensure_vertical_space(CODE_LEADING + pad_y * 2.0 + 14.0);
            let label = format!("[{}]", lang.trim());
            self.draw_text_run(
                MARGIN_X,
                self.cursor_y - 8.0,
                &label,
                PdfFont::HelveticaOblique,
                8.5,
                (0.40, 0.44, 0.50),
            );
            self.cursor_y -= 12.0;
        }

        let mut idx = 0usize;
        while idx < display_lines.len() {
            let min_chunk_h = pad_y * 2.0 + CODE_LEADING;
            if self.cursor_y - min_chunk_h < MARGIN_BOTTOM && !self.is_at_top() {
                self.start_new_page();
            }
            let avail_h = (self.cursor_y - MARGIN_BOTTOM - 2.0 * pad_y).max(CODE_LEADING);
            let fit_lines = ((avail_h / CODE_LEADING).floor() as usize).max(1);
            let end = (idx + fit_lines).min(display_lines.len());
            let chunk = &display_lines[idx..end];
            let box_h = 2.0 * pad_y + (chunk.len() as f64) * CODE_LEADING;

            let rect_y = self.cursor_y - box_h;
            self.draw_filled_rect(
                MARGIN_X,
                rect_y,
                box_w,
                box_h,
                (0.955, 0.960, 0.970),
                Some((0.820, 0.840, 0.875)),
            );

            let mut line_y = self.cursor_y - pad_y;
            for line in chunk {
                let baseline = line_y - CODE_FONT_SIZE * 0.80;
                self.draw_text_run(
                    MARGIN_X + pad_x,
                    baseline,
                    line,
                    PdfFont::Courier,
                    CODE_FONT_SIZE,
                    (0.10, 0.12, 0.16),
                );
                line_y -= CODE_LEADING;
            }

            self.cursor_y = rect_y - 6.0;
            idx = end;
            if idx < display_lines.len() {
                self.start_new_page();
            }
        }
        self.cursor_y -= 4.0;
    }

    /// Emits a Booktabs-ruled table (top/mid/bottom rules, zero vertical lines, wrapped cells,
    /// and automatic repeating header rows whenever a table spans across a page break!).
    fn emit_booktabs_table(&mut self, table: &Table) {
        let col_count = table
            .headers
            .len()
            .max(table.rows.iter().map(Vec::len).max().unwrap_or(0))
            .max(1);
        let table_w = self.content_width();
        let col_widths = compute_column_widths(table, col_count, table_w);
        let cell_pad_x = 4.0;
        let cell_pad_y = 3.5;

        // Pre-wrap header cells once so we can repeat them cleanly on every continuation page
        let mut header_rows: Vec<Vec<Vec<String>>> = Vec::new();
        for (super_cells, _) in &table.super_headers {
            header_rows.push(wrap_table_row(
                super_cells,
                &col_widths,
                cell_pad_x,
                PdfFont::HelveticaBold,
                TABLE_FONT_SIZE,
            ));
        }
        if !table.headers.is_empty() {
            header_rows.push(wrap_table_row(
                &table.headers,
                &col_widths,
                cell_pad_x,
                PdfFont::HelveticaBold,
                TABLE_FONT_SIZE,
            ));
        }

        let header_block_h: f64 = header_rows
            .iter()
            .map(|r| table_row_height(r, cell_pad_y, TABLE_LEADING))
            .sum::<f64>()
            + 6.0; // toprule + midrule spacing

        let first_body_h = table
            .rows
            .first()
            .map(|r| {
                let wrapped = wrap_table_row(
                    r,
                    &col_widths,
                    cell_pad_x,
                    PdfFont::Helvetica,
                    TABLE_FONT_SIZE,
                );
                table_row_height(&wrapped, cell_pad_y, TABLE_LEADING)
            })
            .unwrap_or(0.0);

        let caption_h = if table
            .caption
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty())
        {
            18.0
        } else {
            0.0
        };

        // Keep caption + header + first data row together whenever possible
        self.ensure_vertical_space(caption_h + header_block_h + first_body_h + 10.0);

        if let Some(cap) = table.caption.as_deref().filter(|c| !c.trim().is_empty()) {
            let cap_lines = wrap_plain_text(cap.trim(), PdfFont::HelveticaOblique, 9.5, table_w);
            for line in cap_lines {
                self.ensure_vertical_space(13.0);
                self.draw_text_run(
                    MARGIN_X,
                    self.cursor_y - 8.5,
                    &line,
                    PdfFont::HelveticaOblique,
                    9.5,
                    (0.20, 0.22, 0.28),
                );
                self.cursor_y -= 13.0;
            }
            self.cursor_y -= 3.0;
        }

        // Emit initial Booktabs toprule + header(s) + midrule
        self.emit_table_header_block(
            &header_rows,
            &col_widths,
            table_w,
            cell_pad_x,
            cell_pad_y,
            false,
        );

        // Emit body rows with automatic repeating headers across page breaks
        for row in &table.rows {
            let wrapped = wrap_table_row(
                row,
                &col_widths,
                cell_pad_x,
                PdfFont::Helvetica,
                TABLE_FONT_SIZE,
            );
            let row_h = table_row_height(&wrapped, cell_pad_y, TABLE_LEADING);

            if self.cursor_y - row_h - 6.0 < MARGIN_BOTTOM && !self.is_at_top() {
                // Close current page's table slice with Booktabs continuation bottomrule
                self.draw_line(
                    MARGIN_X,
                    self.cursor_y,
                    MARGIN_X + table_w,
                    self.cursor_y,
                    0.9,
                    (0.15, 0.15, 0.18),
                );
                self.start_new_page();
                // Repeat full Booktabs toprule + header row(s) + midrule on the new page!
                self.emit_table_header_block(
                    &header_rows,
                    &col_widths,
                    table_w,
                    cell_pad_x,
                    cell_pad_y,
                    true,
                );
            }

            self.draw_table_row(
                &wrapped,
                &col_widths,
                cell_pad_x,
                cell_pad_y,
                PdfFont::Helvetica,
                TABLE_FONT_SIZE,
                (0.10, 0.10, 0.12),
            );
            self.cursor_y -= row_h;
        }

        // Final Booktabs bottomrule (thick 1.2 pt)
        self.draw_line(
            MARGIN_X,
            self.cursor_y,
            MARGIN_X + table_w,
            self.cursor_y,
            1.2,
            (0.08, 0.08, 0.10),
        );
        self.cursor_y -= 12.0;
    }

    fn emit_table_header_block(
        &mut self,
        header_rows: &[Vec<Vec<String>>],
        col_widths: &[f64],
        table_w: f64,
        cell_pad_x: f64,
        cell_pad_y: f64,
        is_continuation: bool,
    ) {
        if is_continuation {
            self.draw_text_run(
                MARGIN_X,
                self.cursor_y - 8.0,
                "(Table continued)",
                PdfFont::HelveticaOblique,
                8.5,
                (0.38, 0.40, 0.46),
            );
            self.cursor_y -= 12.0;
        }

        // Booktabs toprule (thick 1.2 pt)
        self.draw_line(
            MARGIN_X,
            self.cursor_y,
            MARGIN_X + table_w,
            self.cursor_y,
            1.2,
            (0.08, 0.08, 0.10),
        );
        self.cursor_y -= 2.0;

        for hrow in header_rows {
            let row_h = table_row_height(hrow, cell_pad_y, TABLE_LEADING);
            self.draw_table_row(
                hrow,
                col_widths,
                cell_pad_x,
                cell_pad_y,
                PdfFont::HelveticaBold,
                TABLE_FONT_SIZE,
                (0.08, 0.10, 0.16),
            );
            self.cursor_y -= row_h;
        }

        if !header_rows.is_empty() {
            // Booktabs midrule (thin 0.6 pt)
            self.draw_line(
                MARGIN_X,
                self.cursor_y,
                MARGIN_X + table_w,
                self.cursor_y,
                0.6,
                (0.15, 0.15, 0.18),
            );
            self.cursor_y -= 2.0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_table_row(
        &mut self,
        wrapped_cells: &[Vec<String>],
        col_widths: &[f64],
        cell_pad_x: f64,
        cell_pad_y: f64,
        font: PdfFont,
        size: f64,
        rgb: (f64, f64, f64),
    ) {
        let mut x = MARGIN_X;
        let top_y = self.cursor_y;
        for (col_idx, cell_lines) in wrapped_cells.iter().enumerate() {
            let col_w = col_widths.get(col_idx).copied().unwrap_or(60.0);
            for (line_idx, line) in cell_lines.iter().enumerate() {
                let baseline = top_y - cell_pad_y - size * 0.78 - (line_idx as f64) * TABLE_LEADING;
                self.draw_text_run(x + cell_pad_x, baseline, line, font, size, rgb);
            }
            x += col_w;
        }
    }

    fn emit_math_block(&mut self, expr: &str) {
        let mut s = expr.trim().to_string();
        for env in [
            "equation*",
            "equation",
            "align*",
            "align",
            "aligned",
            "gather*",
            "gather",
            "multline*",
            "multline",
            "split",
            "displaymath",
        ] {
            s = s
                .replace(&format!("\\begin{{{env}}}"), "")
                .replace(&format!("\\end{{{env}}}"), "");
        }
        // Extract trailing `\tag{...}` if present
        let mut eq_tag: Option<String> = None;
        if let Some(tpos) = s.rfind("\\tag{") {
            if let Some(end_rel) = s[tpos + 5..].find('}') {
                let raw_t = s[tpos + 5..tpos + 5 + end_rel].trim();
                if !raw_t.is_empty() {
                    eq_tag = Some(if raw_t.starts_with('(') {
                        raw_t.to_string()
                    } else {
                        format!("({raw_t})")
                    });
                }
                s.replace_range(tpos..tpos + 5 + end_rel + 1, "");
            }
        }
        let cleaned = format_latex_math_readable(&s);
        let raw_lines: Vec<&str> = cleaned
            .split('\n')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if raw_lines.is_empty() {
            return;
        }
        let max_w = self.content_width() - if eq_tag.is_some() { 64.0 } else { 24.0 };
        let mut wrapped = Vec::new();
        for rl in raw_lines {
            wrapped.extend(wrap_plain_text(rl, PdfFont::HelveticaOblique, 10.0, max_w));
        }
        let block_h = (wrapped.len() as f64) * 14.0 + 10.0;
        self.ensure_vertical_space(block_h);
        self.cursor_y -= 4.0;
        let first_y = self.cursor_y;
        let full_w = self.content_width();
        for line in &wrapped {
            let lw = measure_text_width(line, PdfFont::HelveticaOblique, 10.0);
            let x = (MARGIN_X + (full_w - lw).max(0.0) * 0.5).max(MARGIN_X + 8.0);
            self.draw_text_run(
                x,
                self.cursor_y - 10.0,
                line,
                PdfFont::HelveticaOblique,
                10.0,
                (0.10, 0.12, 0.18),
            );
            self.cursor_y -= 14.0;
        }
        if let Some(tag) = eq_tag {
            let tw = measure_text_width(&tag, PdfFont::Helvetica, 9.5);
            let tag_y = first_y - ((wrapped.len() as f64) * 14.0) * 0.5 - 3.0;
            self.draw_text_run(
                MARGIN_X + full_w - tw,
                tag_y,
                &tag,
                PdfFont::Helvetica,
                9.5,
                (0.25, 0.28, 0.34),
            );
        }
        self.cursor_y -= 6.0;
    }

    fn emit_image_block(
        &mut self,
        alt: &str,
        src: &str,
        svg_data: Option<&str>,
        short_caption: Option<&str>,
    ) {
        let decoded = decode_image_for_pdf(src, svg_data);
        let Some((img, natural_dpi)) = decoded else {
            let label = short_caption
                .filter(|s| !s.trim().is_empty())
                .or_else(|| (!alt.trim().is_empty()).then_some(alt))
                .unwrap_or(src);
            self.emit_figure_placeholder(label);
            return;
        };

        let cw = self.content_width();
        let page_usable_h = self.current_page().height - MARGIN_TOP - MARGIN_BOTTOM;
        let max_h = (page_usable_h * 0.62).max(160.0);

        let dpi = natural_dpi.clamp(72.0, 600.0);
        let nat_w = (f64::from(img.width) / dpi) * 72.0;
        let nat_h = (f64::from(img.height) / dpi) * 72.0;
        // Scale down oversized figures to fit content box, while keeping small logos crisp and unstretched
        let mut draw_w = nat_w.min(cw);
        let mut draw_h = draw_w * (nat_h / nat_w.max(1.0));
        if draw_h > max_h {
            let s = max_h / draw_h;
            draw_w *= s;
            draw_h *= s;
        }
        draw_w = draw_w.max(36.0);
        draw_h = draw_h.max(24.0);

        let caption_str = short_caption.filter(|s| !s.trim().is_empty()).or_else(|| {
            let t = alt.trim();
            let looks_like_file = t.is_empty()
                || t.ends_with(".png")
                || t.ends_with(".jpg")
                || t.ends_with(".jpeg")
                || t.ends_with(".pdf")
                || t.ends_with(".svg")
                || t.starts_with("Picture ")
                || t.starts_with("Figure ");
            (!looks_like_file).then_some(t)
        });
        let cap_lines = caption_str
            .map(|c| wrap_plain_text(c, PdfFont::HelveticaOblique, 9.0, cw - 12.0))
            .unwrap_or_default();
        let cap_h = if cap_lines.is_empty() {
            0.0
        } else {
            (cap_lines.len() as f64) * 12.0 + 8.0
        };

        self.ensure_vertical_space(draw_h + cap_h + 14.0);
        self.cursor_y -= 4.0;
        let img_y = self.cursor_y - draw_h;
        let img_x = MARGIN_X + ((cw - draw_w).max(0.0)) * 0.5;

        let img_idx = self.images.len();
        self.images.push(img);
        let res_name = format!("/Im{}", img_idx + 1);
        {
            let cur = self.current_page_mut();
            cur.has_content = true;
            cur.image_refs.push((res_name.clone(), img_idx));
            let _ = writeln!(
                cur.stream,
                "q {draw_w:.2} 0 0 {draw_h:.2} {img_x:.2} {img_y:.2} cm {res_name} Do Q"
            );
        }
        self.cursor_y = img_y - 6.0;

        for line in &cap_lines {
            let lw = measure_text_width(line, PdfFont::HelveticaOblique, 9.0);
            let cx = MARGIN_X + ((cw - lw).max(0.0)) * 0.5;
            self.draw_text_run(
                cx,
                self.cursor_y - 9.0,
                line,
                PdfFont::HelveticaOblique,
                9.0,
                (0.25, 0.28, 0.34),
            );
            self.cursor_y -= 12.0;
        }
        self.cursor_y -= 6.0;
    }

    fn emit_figure_placeholder(&mut self, label: &str) {
        let box_w = self.content_width();
        let box_h = 34.0;
        self.ensure_vertical_space(box_h + 10.0);
        let rect_y = self.cursor_y - box_h;
        self.draw_filled_rect(
            MARGIN_X,
            rect_y,
            box_w,
            box_h,
            (0.970, 0.975, 0.985),
            Some((0.72, 0.76, 0.84)),
        );
        let caption = format!("Figure: {label}");
        let lines = wrap_plain_text(&caption, PdfFont::HelveticaOblique, 9.5, box_w - 16.0);
        if let Some(first) = lines.first() {
            self.draw_text_run(
                MARGIN_X + 8.0,
                rect_y + 13.0,
                first,
                PdfFont::HelveticaOblique,
                9.5,
                (0.25, 0.30, 0.40),
            );
        }
        self.cursor_y = rect_y - 10.0;
    }

    fn emit_toc_field(&mut self, kind: TocFieldKind, doc: &Document) {
        let heading_text = match kind {
            TocFieldKind::TableOfContents => "Table of Contents",
            TocFieldKind::ListOfFigures => "List of Figures",
            TocFieldKind::ListOfTables => "List of Tables",
        };
        self.emit_heading(2, &[Inline::Bold(heading_text.to_string())], false);

        let mut entries: Vec<(usize, String)> = Vec::new();
        for b in &doc.blocks {
            match (kind, b) {
                (TocFieldKind::TableOfContents, Block::Heading { level, inlines }) => {
                    let t: String = inlines.iter().map(Inline::plain_text).collect();
                    if !t.trim().is_empty() {
                        entries.push((usize::from(level.saturating_sub(1)), t.trim().to_string()));
                    }
                }
                (
                    TocFieldKind::ListOfFigures,
                    Block::Image {
                        alt, short_caption, ..
                    },
                ) => {
                    let t = short_caption
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(alt.as_str())
                        .trim();
                    if !t.is_empty() {
                        entries.push((0, t.to_string()));
                    }
                }
                (TocFieldKind::ListOfTables, Block::Table(t)) => {
                    let cap = t
                        .short_caption
                        .as_deref()
                        .or(t.caption.as_deref())
                        .unwrap_or("")
                        .trim();
                    if !cap.is_empty() {
                        entries.push((0, cap.to_string()));
                    }
                }
                _ => {}
            }
        }

        for (indent_lvl, label) in entries {
            let x = MARGIN_X + (indent_lvl.min(3) as f64) * 14.0;
            self.ensure_vertical_space(14.0);
            self.draw_text_run(
                x,
                self.cursor_y - 8.5,
                &label,
                PdfFont::Helvetica,
                9.5,
                (0.18, 0.20, 0.24),
            );
            self.cursor_y -= 13.5;
        }
        self.cursor_y -= 6.0;
    }

    fn serialize_pdf(&self, doc: &Document) -> Vec<u8> {
        let num_pages = self.pages.len();
        let num_outlines = self.outlines.len();
        let num_images = self.images.len();

        // Object ID layout:
        // 1: Catalog
        // 2: Pages
        // 3..=6: Type-1 standard fonts (/F1..F4)
        // 7: Info dictionary
        // 8 .. 8 + 2*num_pages - 1: (Page_i, Content_i) pairs
        // outlines_root_id (if num_outlines > 0): 8 + 2*num_pages
        // outline items: outlines_root_id + 1 ..= outlines_root_id + num_outlines
        // image XObjects: first_image_obj_id .. first_image_obj_id + num_images - 1
        let page_obj_id = |i: usize| -> usize { 8 + 2 * i };
        let content_obj_id = |i: usize| -> usize { 8 + 2 * i + 1 };
        let outlines_root_id = if num_outlines > 0 {
            Some(8 + 2 * num_pages)
        } else {
            None
        };
        let first_image_obj_id = 8
            + 2 * num_pages
            + if num_outlines > 0 {
                1 + num_outlines
            } else {
                0
            };
        let total_objects = first_image_obj_id - 1 + num_images;

        let mut pdf: Vec<u8> = Vec::with_capacity(16 * 1024);
        // Binary header comment per PDF 1.4 §3.4.1
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets: Vec<usize> = vec![0; total_objects + 1];

        // 1. Catalog (with /PageLabels and optional /Outlines + /PageMode /UseOutlines)
        let page_labels_nums = build_page_labels_nums(&self.pages);
        let mut catalog = format!(
            "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [ {page_labels_nums} ] >>"
        );
        if let Some(root_id) = outlines_root_id {
            let _ = write!(catalog, " /Outlines {root_id} 0 R /PageMode /UseOutlines");
        }
        catalog.push_str(" >>");
        write_indirect_obj(&mut pdf, &mut offsets, 1, catalog.as_bytes());

        // 2. Pages tree
        let kids: Vec<String> = (0..num_pages)
            .map(|i| format!("{} 0 R", page_obj_id(i)))
            .collect();
        let pages_dict = format!(
            "<< /Type /Pages /Kids [ {} ] /Count {} >>",
            kids.join(" "),
            num_pages
        );
        write_indirect_obj(&mut pdf, &mut offsets, 2, pages_dict.as_bytes());

        // 3..=6. Standard Type-1 base fonts (zero Type-3 bitmap fonts)
        write_indirect_obj(
            &mut pdf,
            &mut offsets,
            3,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        write_indirect_obj(
            &mut pdf,
            &mut offsets,
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        );
        write_indirect_obj(
            &mut pdf,
            &mut offsets,
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>",
        );
        write_indirect_obj(
            &mut pdf,
            &mut offsets,
            6,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
        );

        // 7. Document Info dictionary
        let title_esc = encode_pdf_winansi_string(if doc.title.trim().is_empty() {
            "Untitled Document"
        } else {
            doc.title.trim()
        });
        let author_esc = encode_pdf_winansi_string(doc.author.trim());
        let info_dict = format!(
            "<< /Title ({title_esc}) /Author ({author_esc}) /Creator (Hey-Ho PressForge Native PDF 1.4 Engine) /Producer (heyho-formats pure-Rust) >>"
        );
        write_indirect_obj(&mut pdf, &mut offsets, 7, info_dict.as_bytes());

        // Pages & Content Streams
        for (i, page) in self.pages.iter().enumerate() {
            let pid = page_obj_id(i);
            let cid = content_obj_id(i);
            let xobj_part = if page.image_refs.is_empty() {
                String::new()
            } else {
                let entries: Vec<String> = page
                    .image_refs
                    .iter()
                    .map(|(name, idx)| format!("{name} {} 0 R", first_image_obj_id + *idx))
                    .collect();
                format!(" /XObject << {} >>", entries.join(" "))
            };
            let procset = if page.image_refs.is_empty() {
                "[/PDF /Text]"
            } else {
                "[/PDF /Text /ImageC]"
            };
            let page_dict = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w:.2} {h:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >>{xobj_part} /ProcSet {procset} >> /Contents {cid} 0 R >>",
                w = page.width,
                h = page.height
            );
            write_indirect_obj(&mut pdf, &mut offsets, pid, page_dict.as_bytes());

            let stream_bytes = page.stream.as_bytes();
            let mut stream_obj = Vec::with_capacity(stream_bytes.len() + 64);
            let stream_hdr = format!("<< /Length {} >>\nstream\n", stream_bytes.len());
            stream_obj.extend_from_slice(stream_hdr.as_bytes());
            stream_obj.extend_from_slice(stream_bytes);
            stream_obj.extend_from_slice(b"\nendstream");
            write_indirect_obj(&mut pdf, &mut offsets, cid, &stream_obj);
        }

        // Clickable /Outlines bookmark tree (hierarchical H1..H4)
        if let Some(root_id) = outlines_root_id {
            let tree = build_outline_hierarchy(&self.outlines, root_id);
            let root_dict = format!(
                "<< /Type /Outlines /First {} 0 R /Last {} 0 R /Count {} >>",
                tree.root_first, tree.root_last, num_outlines
            );
            write_indirect_obj(&mut pdf, &mut offsets, root_id, root_dict.as_bytes());

            for (idx, item) in self.outlines.iter().enumerate() {
                let obj_id = root_id + 1 + idx;
                let node = &tree.nodes[idx];
                let title_esc = encode_pdf_winansi_string(&item.title);
                let target_page_id = page_obj_id(item.page_index);
                let mut d = format!("<< /Title ({title_esc}) /Parent {} 0 R", node.parent_obj_id);
                if let Some(prev) = node.prev_obj_id {
                    let _ = write!(d, " /Prev {prev} 0 R");
                }
                if let Some(next) = node.next_obj_id {
                    let _ = write!(d, " /Next {next} 0 R");
                }
                if let (Some(first), Some(last)) = (node.first_child_obj_id, node.last_child_obj_id)
                {
                    let _ = write!(
                        d,
                        " /First {first} 0 R /Last {last} 0 R /Count {}",
                        node.open_descendants
                    );
                }
                let _ = write!(
                    d,
                    " /Dest [{target_page_id} 0 R /XYZ 0 {:.2} null] >>",
                    item.y_top
                );
                write_indirect_obj(&mut pdf, &mut offsets, obj_id, d.as_bytes());
            }
        }

        // Embedded Image XObjects (`/FlateDecode` RGB or `/DCTDecode` JPEG)
        for (idx, img) in self.images.iter().enumerate() {
            let obj_id = first_image_obj_id + idx;
            let hdr = format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter {} /Length {} >>\nstream\n",
                img.width,
                img.height,
                img.filter,
                img.data.len()
            );
            let mut stream_obj = Vec::with_capacity(hdr.len() + img.data.len() + 16);
            stream_obj.extend_from_slice(hdr.as_bytes());
            stream_obj.extend_from_slice(&img.data);
            stream_obj.extend_from_slice(b"\nendstream");
            write_indirect_obj(&mut pdf, &mut offsets, obj_id, &stream_obj);
        }

        // Exact byte-offset xref table (strict 20-byte entries per PDF 1.4 §3.4.3):
        // 10-digit zero-padded byte offset + SP + 5-digit gen + SP + 'n'/'f' + SP + LF = 20 bytes.
        let xref_offset = pdf.len();
        let xref_hdr = format!("xref\n0 {}\n", total_objects + 1);
        pdf.extend_from_slice(xref_hdr.as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for &off in offsets.iter().skip(1) {
            let entry = format!("{off:010} 00000 n \n");
            pdf.extend_from_slice(entry.as_bytes());
        }

        // Trailer + startxref + %%EOF
        let trailer = format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 7 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            total_objects + 1
        );
        pdf.extend_from_slice(trailer.as_bytes());
        pdf
    }
}

struct OutlineNodeLinks {
    parent_obj_id: usize,
    prev_obj_id: Option<usize>,
    next_obj_id: Option<usize>,
    first_child_obj_id: Option<usize>,
    last_child_obj_id: Option<usize>,
    open_descendants: usize,
}

struct OutlineTree {
    root_first: usize,
    root_last: usize,
    nodes: Vec<OutlineNodeLinks>,
}

fn build_outline_hierarchy(items: &[OutlineItem], root_obj_id: usize) -> OutlineTree {
    // Monotonic heading-level stack builds parent/child links in O(N), followed by a bottom-up
    // pass computing each outline node's open-descendant `/Count` and doubly linked `/Prev`/`/Next` siblings.
    let n = items.len();
    let item_obj_id = |idx: usize| -> usize { root_obj_id + 1 + idx };

    let mut parent_idx: Vec<Option<usize>> = vec![None; n];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut root_children: Vec<usize> = Vec::new();
    let mut stack: Vec<(u8, usize)> = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        while let Some(&(lvl, _)) = stack.last() {
            if lvl >= item.level {
                stack.pop();
            } else {
                break;
            }
        }
        if let Some(&(_, p_idx)) = stack.last() {
            parent_idx[idx] = Some(p_idx);
            children[p_idx].push(idx);
        } else {
            root_children.push(idx);
        }
        stack.push((item.level, idx));
    }

    // Bottom-up open descendant count
    let mut desc_counts = vec![0usize; n];
    for idx in (0..n).rev() {
        let mut total = 0usize;
        for &c in &children[idx] {
            total += 1 + desc_counts[c];
        }
        desc_counts[idx] = total;
    }

    let mut prev_map: Vec<Option<usize>> = vec![None; n];
    let mut next_map: Vec<Option<usize>> = vec![None; n];
    let wire_siblings =
        |list: &[usize], prev_m: &mut [Option<usize>], next_m: &mut [Option<usize>]| {
            for pos in 0..list.len() {
                let cur = list[pos];
                if pos > 0 {
                    prev_m[cur] = Some(item_obj_id(list[pos - 1]));
                }
                if pos + 1 < list.len() {
                    next_m[cur] = Some(item_obj_id(list[pos + 1]));
                }
            }
        };
    wire_siblings(&root_children, &mut prev_map, &mut next_map);
    for child_list in &children {
        wire_siblings(child_list, &mut prev_map, &mut next_map);
    }

    let mut nodes = Vec::with_capacity(n);
    for idx in 0..n {
        let p_obj = parent_idx[idx].map_or(root_obj_id, item_obj_id);
        let first_c = children[idx].first().copied().map(item_obj_id);
        let last_c = children[idx].last().copied().map(item_obj_id);
        nodes.push(OutlineNodeLinks {
            parent_obj_id: p_obj,
            prev_obj_id: prev_map[idx],
            next_obj_id: next_map[idx],
            first_child_obj_id: first_c,
            last_child_obj_id: last_c,
            open_descendants: desc_counts[idx],
        });
    }

    let root_first = root_children
        .first()
        .copied()
        .map_or(root_obj_id + 1, item_obj_id);
    let root_last = root_children
        .last()
        .copied()
        .map_or(root_obj_id + n, item_obj_id);
    OutlineTree {
        root_first,
        root_last,
        nodes,
    }
}

fn build_page_labels_nums(pages: &[RenderedPage]) -> String {
    // Emit a new `/PageLabels` range entry only whenever the numbering style changes or the
    // page counter resets (non-contiguous `cur_num != prev + 1`), keeping the `/Nums` tree minimal.
    let mut entries: Vec<String> = Vec::new();
    let mut prev: Option<(PageNumberFormat, u32)> = None;

    for (idx, page) in pages.iter().enumerate() {
        let cur_fmt = page.page_num_format;
        let cur_num = page.page_number.max(1);
        let need_entry = match prev {
            None => true,
            Some((pf, pn)) => {
                if cur_fmt == PageNumberFormat::None && pf == PageNumberFormat::None {
                    false
                } else {
                    cur_fmt != pf || cur_num != pn.saturating_add(1)
                }
            }
        };
        if need_entry {
            let dict = match cur_fmt {
                PageNumberFormat::LowerRoman => format!("<< /S /r /St {cur_num} >>"),
                PageNumberFormat::UpperRoman => format!("<< /S /R /St {cur_num} >>"),
                PageNumberFormat::Decimal => format!("<< /S /D /St {cur_num} >>"),
                PageNumberFormat::LowerLetter => format!("<< /S /a /St {cur_num} >>"),
                PageNumberFormat::UpperLetter => format!("<< /S /A /St {cur_num} >>"),
                PageNumberFormat::None => "<< /P () >>".to_string(),
            };
            entries.push(format!("{idx} {dict}"));
        }
        prev = Some((cur_fmt, cur_num));
    }
    entries.join(" ")
}

fn write_indirect_obj(pdf: &mut Vec<u8>, offsets: &mut [usize], obj_id: usize, body: &[u8]) {
    offsets[obj_id] = pdf.len();
    let header = format!("{obj_id} 0 obj\n");
    pdf.extend_from_slice(header.as_bytes());
    pdf.extend_from_slice(body);
    pdf.extend_from_slice(b"\nendobj\n");
}

fn compute_column_widths(table: &Table, col_count: usize, total_w: f64) -> Vec<f64> {
    let mut weights = vec![4.0f64; col_count];
    for (c, h) in table.headers.iter().enumerate().take(col_count) {
        weights[c] = weights[c].max(h.chars().count().min(36) as f64);
    }
    for row in &table.rows {
        for (c, cell) in row.iter().enumerate().take(col_count) {
            let len = cell.chars().count().min(48) as f64;
            weights[c] = weights[c].max(len.powf(0.82));
        }
    }
    let sum: f64 = weights.iter().sum::<f64>().max(1.0);
    let min_col = (total_w / (col_count as f64 * 2.5)).clamp(36.0, 72.0);
    let mut widths: Vec<f64> = weights
        .iter()
        .map(|&w| (total_w * (w / sum)).max(min_col))
        .collect();
    let cur_sum: f64 = widths.iter().sum();
    if cur_sum > 0.0 {
        let scale = total_w / cur_sum;
        for w in &mut widths {
            *w *= scale;
        }
    }
    widths
}

fn wrap_table_row(
    cells: &[String],
    col_widths: &[f64],
    cell_pad_x: f64,
    font: PdfFont,
    size: f64,
) -> Vec<Vec<String>> {
    let mut out = Vec::with_capacity(col_widths.len());
    for (idx, &col_w) in col_widths.iter().enumerate() {
        let text = cells.get(idx).map(String::as_str).unwrap_or("").trim();
        let avail = (col_w - 2.0 * cell_pad_x).max(20.0);
        let lines = if text.is_empty() {
            vec![String::new()]
        } else {
            wrap_plain_text(text, font, size, avail)
        };
        out.push(lines);
    }
    out
}

fn table_row_height(wrapped: &[Vec<String>], pad_y: f64, leading: f64) -> f64 {
    let max_lines = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
    2.0 * pad_y + (max_lines as f64) * leading
}

fn tokenize_inlines(inlines: &[Inline], base_size: f64, default_italic: bool) -> Vec<StyledAtom> {
    let mut atoms = Vec::new();
    let default_font = if default_italic {
        PdfFont::HelveticaOblique
    } else {
        PdfFont::Helvetica
    };
    let default_rgb = if default_italic {
        (0.24, 0.26, 0.30)
    } else {
        (0.10, 0.10, 0.12)
    };

    for inl in inlines {
        let (text, font, size, rgb, underline) = match inl {
            Inline::Text(s) => (s.as_str(), default_font, base_size, default_rgb, false),
            Inline::Bold(s) => (
                s.as_str(),
                PdfFont::HelveticaBold,
                base_size,
                default_rgb,
                false,
            ),
            Inline::Italic(s) => (
                s.as_str(),
                PdfFont::HelveticaOblique,
                base_size,
                default_rgb,
                false,
            ),
            Inline::Code(s) => (
                s.as_str(),
                PdfFont::Courier,
                (base_size - 0.8).max(8.5),
                (0.14, 0.20, 0.34),
                false,
            ),
            Inline::Strike(s) => (
                s.as_str(),
                default_font,
                base_size,
                (0.45, 0.45, 0.48),
                false,
            ),
            Inline::Subscript(s) | Inline::Superscript(s) => (
                s.as_str(),
                default_font,
                (base_size * 0.72).max(6.5),
                (0.11, 0.14, 0.19),
                false,
            ),
            Inline::Link { text, .. } => (
                text.as_str(),
                default_font,
                base_size,
                (0.08, 0.28, 0.62),
                true,
            ),
            Inline::Citation(keys) => {
                let joined = format!("[{}]", keys.join("; "));
                push_tokenized_text(
                    &mut atoms,
                    &joined,
                    default_font,
                    base_size,
                    (0.18, 0.26, 0.42),
                    false,
                );
                continue;
            }
            Inline::Math(s) => (
                s.as_str(),
                PdfFont::HelveticaOblique,
                base_size,
                (0.12, 0.18, 0.28),
                false,
            ),
            Inline::CriticInsert(s) | Inline::CriticHighlight(s) => (
                s.as_str(),
                PdfFont::HelveticaBold,
                base_size,
                (0.06, 0.40, 0.18),
                false,
            ),
            Inline::CriticSub { new, .. } => (
                new.as_str(),
                PdfFont::HelveticaBold,
                base_size,
                (0.06, 0.40, 0.18),
                false,
            ),
            Inline::CriticDelete(_) | Inline::CriticComment(_) => continue,
        };
        push_tokenized_text(&mut atoms, text, font, size, rgb, underline);
    }
    atoms
}

fn push_tokenized_text(
    out: &mut Vec<StyledAtom>,
    text: &str,
    font: PdfFont,
    size: f64,
    rgb: (f64, f64, f64),
    underline: bool,
) {
    let mut buf = String::new();
    let mut in_space = false;
    for ch in text.chars() {
        let ws = ch.is_whitespace();
        if ws {
            if !buf.is_empty() && !in_space {
                out.push(StyledAtom {
                    text: std::mem::take(&mut buf),
                    font,
                    size,
                    rgb,
                    underline,
                    is_space: false,
                });
            }
            if !in_space {
                buf.push(' ');
                in_space = true;
            }
        } else {
            if !buf.is_empty() && in_space {
                out.push(StyledAtom {
                    text: std::mem::take(&mut buf),
                    font,
                    size,
                    rgb,
                    underline: false,
                    is_space: true,
                });
            }
            buf.push(ch);
            in_space = false;
        }
    }
    if !buf.is_empty() {
        out.push(StyledAtom {
            text: buf,
            font,
            size,
            rgb,
            underline: underline && !in_space,
            is_space: in_space,
        });
    }
}

fn wrap_styled_atoms(atoms: &[StyledAtom], max_width: f64) -> Vec<Vec<StyledAtom>> {
    let mut lines: Vec<Vec<StyledAtom>> = Vec::new();
    let mut cur_line: Vec<StyledAtom> = Vec::new();
    let mut cur_w = 0.0f64;

    for atom in atoms {
        if atom.is_space {
            if cur_line.is_empty() {
                continue;
            }
            let sw = measure_text_width(&atom.text, atom.font, atom.size);
            if cur_w + sw <= max_width {
                cur_line.push(atom.clone());
                cur_w += sw;
            }
            continue;
        }

        let aw = measure_text_width(&atom.text, atom.font, atom.size);
        if !cur_line.is_empty() && cur_w + aw > max_width {
            trim_trailing_space(&mut cur_line);
            if !cur_line.is_empty() {
                lines.push(std::mem::take(&mut cur_line));
            }
            cur_w = 0.0;
        }

        if aw <= max_width {
            cur_line.push(atom.clone());
            cur_w += aw;
        } else {
            // Hard-break oversized single token (e.g. long URL/identifier) across lines
            for piece in split_oversized_word(&atom.text, atom.font, atom.size, max_width) {
                let pw = measure_text_width(&piece, atom.font, atom.size);
                if !cur_line.is_empty() && cur_w + pw > max_width {
                    trim_trailing_space(&mut cur_line);
                    if !cur_line.is_empty() {
                        lines.push(std::mem::take(&mut cur_line));
                    }
                    cur_w = 0.0;
                }
                cur_line.push(StyledAtom {
                    text: piece,
                    font: atom.font,
                    size: atom.size,
                    rgb: atom.rgb,
                    underline: atom.underline,
                    is_space: false,
                });
                cur_w += pw;
            }
        }
    }

    trim_trailing_space(&mut cur_line);
    if !cur_line.is_empty() {
        lines.push(cur_line);
    }
    lines
}

fn trim_trailing_space(line: &mut Vec<StyledAtom>) {
    while line.last().is_some_and(|a| a.is_space) {
        line.pop();
    }
}

fn wrap_plain_text(text: &str, font: PdfFont, size: f64, max_width: f64) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0.0f64;
    let space_w = measure_text_width(" ", font, size);

    for word in text.split_whitespace() {
        let ww = measure_text_width(word, font, size);
        if cur.is_empty() {
            if ww <= max_width {
                cur.push_str(word);
                cur_w = ww;
            } else {
                let mut pieces = split_oversized_word(word, font, size, max_width);
                if let Some(last) = pieces.pop() {
                    lines.extend(pieces);
                    cur_w = measure_text_width(&last, font, size);
                    cur = last;
                }
            }
        } else if cur_w + space_w + ww <= max_width {
            cur.push(' ');
            cur.push_str(word);
            cur_w += space_w + ww;
        } else {
            lines.push(std::mem::take(&mut cur));
            if ww <= max_width {
                cur.push_str(word);
                cur_w = ww;
            } else {
                let mut pieces = split_oversized_word(word, font, size, max_width);
                if let Some(last) = pieces.pop() {
                    lines.extend(pieces);
                    cur_w = measure_text_width(&last, font, size);
                    cur = last;
                } else {
                    cur_w = 0.0;
                }
            }
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn split_oversized_word(word: &str, font: PdfFont, size: f64, max_width: f64) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0.0f64;
    for ch in word.chars() {
        let cw = char_width_pts(ch, font, size);
        if !cur.is_empty() && cur_w + cw > max_width {
            out.push(std::mem::take(&mut cur));
            cur_w = 0.0;
        }
        cur.push(ch);
        cur_w += cw;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn char_width_pts(ch: char, font: PdfFont, size: f64) -> f64 {
    if font == PdfFont::Courier {
        return 0.600 * size;
    }
    let code = ch as u32;
    let units = if (0x20..=0x7E).contains(&code) {
        f64::from(HELVETICA_WIDTHS[(code - 0x20) as usize])
    } else if ch == '\u{2014}' {
        1000.0
    } else {
        556.0
    };
    let bold_factor = if font == PdfFont::HelveticaBold {
        1.05
    } else {
        1.0
    };
    (units / 1000.0) * size * bold_factor
}

fn measure_text_width(text: &str, font: PdfFont, size: f64) -> f64 {
    // Transliterate first so width estimate matches exact emitted WinAnsi glyphs
    let mut w = 0.0f64;
    for ch in text.chars() {
        if let Some(sub) = transliterate_non_winansi(ch) {
            for sc in sub.chars() {
                w += char_width_pts(sc, font, size);
            }
        } else {
            w += char_width_pts(ch, font, size);
        }
    }
    w
}

/// Maps Unicode characters outside WinAnsiEncoding to clean ASCII equivalents so PDF strings
/// remain crisp and legible across all Type-1 Helvetica/Courier viewers (never dropping to `?`).
fn transliterate_non_winansi(ch: char) -> Option<&'static str> {
    match ch {
        '\u{2264}' => Some("<="),
        '\u{2265}' => Some(">="),
        '\u{2260}' => Some("!="),
        '\u{2248}' => Some("~="),
        '\u{2261}' => Some("=="),
        '\u{221D}' => Some("~"),
        '\u{2192}' | '\u{27F6}' => Some("->"),
        '\u{2190}' | '\u{27F5}' => Some("<-"),
        '\u{2194}' | '\u{27F7}' => Some("<->"),
        '\u{21D2}' | '\u{27F9}' => Some("=>"),
        '\u{21D0}' | '\u{27F8}' => Some("<="),
        '\u{21D4}' | '\u{27FA}' => Some("<=>"),
        '\u{221E}' => Some("inf"),
        '\u{2208}' => Some(" in "),
        '\u{2209}' => Some(" notin "),
        '\u{2282}' => Some(" subset "),
        '\u{2286}' => Some(" subseteq "),
        '\u{222A}' => Some(" U "),
        '\u{2229}' => Some(" cap "),
        '\u{2205}' => Some("{}"),
        '\u{2200}' => Some("forall "),
        '\u{2203}' => Some("exists "),
        '\u{2227}' => Some(" AND "),
        '\u{2228}' => Some(" OR "),
        '\u{2211}' => Some("Sum"),
        '\u{220F}' => Some("Prod"),
        '\u{222B}' => Some("Int"),
        '\u{221A}' => Some("sqrt"),
        '\u{2202}' => Some("d"),
        '\u{2207}' => Some("grad"),
        '\u{22C5}' | '\u{2217}' => Some("*"),
        '\u{2295}' => Some("(+)"),
        '\u{2297}' => Some("(x)"),
        '\u{2212}' => Some("-"),
        '\u{2713}' | '\u{2714}' => Some("[ok]"),
        '\u{2717}' | '\u{2718}' => Some("[x]"),
        '\u{25CF}' | '\u{25AA}' => Some("*"),
        // Greek lowercase & uppercase
        '\u{03B1}' => Some("alpha"),
        '\u{03B2}' => Some("beta"),
        '\u{03B3}' => Some("gamma"),
        '\u{03B4}' => Some("delta"),
        '\u{03B5}' | '\u{03F5}' => Some("eps"),
        '\u{03B6}' => Some("zeta"),
        '\u{03B7}' => Some("eta"),
        '\u{03B8}' | '\u{03D1}' => Some("theta"),
        '\u{03BA}' => Some("kappa"),
        '\u{03BB}' => Some("lambda"),
        '\u{03BC}' => Some("u"),
        '\u{03BD}' => Some("nu"),
        '\u{03BE}' => Some("xi"),
        '\u{03C0}' => Some("pi"),
        '\u{03C1}' => Some("rho"),
        '\u{03C3}' => Some("sigma"),
        '\u{03C4}' => Some("tau"),
        '\u{03C6}' | '\u{03D5}' => Some("phi"),
        '\u{03C7}' => Some("chi"),
        '\u{03C8}' => Some("psi"),
        '\u{03C9}' => Some("omega"),
        '\u{0393}' => Some("Gamma"),
        '\u{0394}' => Some("Delta"),
        '\u{0398}' => Some("Theta"),
        '\u{039B}' => Some("Lambda"),
        '\u{03A0}' => Some("Pi"),
        '\u{03A3}' => Some("Sigma"),
        '\u{03A6}' => Some("Phi"),
        '\u{03A8}' => Some("Psi"),
        '\u{03A9}' => Some("Omega"),
        // Mathematical italic/script capitals commonly used in stats/genomics
        '\u{1D4AE}' => Some("S"),
        '\u{1D4AD}' => Some("R"),
        '\u{1D4AB}' => Some("P"),
        '\u{1D4AC}' => Some("Q"),
        '\u{1D49E}' => Some("C"),
        '\u{1D49F}' => Some("D"),
        '\u{1D4A9}' => Some("N"),
        '\u{211D}' => Some("R"),
        '\u{2115}' => Some("N"),
        '\u{2124}' => Some("Z"),
        // Combining accents/macron (avoid stray `?` after x-bar / y-bar)
        '\u{0304}' => Some("_bar"),
        '\u{0302}' => Some("^"),
        '\u{0303}' => Some("~"),
        '\u{0301}' | '\u{0300}' | '\u{0308}' => Some(""),
        // Unicode superscripts & subscripts
        '\u{2070}' => Some("^0"),
        '\u{00B9}' => Some("^1"),
        '\u{00B2}' => Some("^2"),
        '\u{00B3}' => Some("^3"),
        '\u{2074}' => Some("^4"),
        '\u{2075}' => Some("^5"),
        '\u{2076}' => Some("^6"),
        '\u{2077}' => Some("^7"),
        '\u{2078}' => Some("^8"),
        '\u{2079}' => Some("^9"),
        '\u{207A}' => Some("^+"),
        '\u{207B}' => Some("^-"),
        '\u{207F}' => Some("^n"),
        '\u{2071}' => Some("^i"),
        '\u{2080}' => Some("_0"),
        '\u{2081}' => Some("_1"),
        '\u{2082}' => Some("_2"),
        '\u{2083}' => Some("_3"),
        '\u{2084}' => Some("_4"),
        '\u{2085}' => Some("_5"),
        '\u{2086}' => Some("_6"),
        '\u{2087}' => Some("_7"),
        '\u{2088}' => Some("_8"),
        '\u{2089}' => Some("_9"),
        '\u{208A}' => Some("_+"),
        '\u{208B}' => Some("_-"),
        '\u{1D62}' => Some("_i"),
        '\u{2C7C}' => Some("_j"),
        '\u{00A0}' | '\u{2009}' | '\u{202F}' | '\u{2002}' | '\u{2003}' => Some(" "),
        '\u{200B}' | '\u{FEFF}' => Some(""),
        _ => None,
    }
}

fn format_latex_math_readable(raw: &str) -> String {
    let mut s = raw
        .replace("\\\\", "\n")
        .replace("&=", " = ")
        .replace(" & ", " ")
        .replace("\\left", "")
        .replace("\\right", "")
        .replace("\\displaystyle", "")
        .replace("\\nonumber", "")
        .replace("\\notag", "")
        .replace("\\quad", "  ")
        .replace("\\qquad", "    ")
        .replace("\\,", " ")
        .replace("\\;", " ")
        .replace("\\!", "");
    // Unwrap \frac{A}{B} -> (A)/(B)
    for _ in 0..8 {
        let Some(pos) = s.find("\\frac{") else {
            break;
        };
        if let Some((num, p1)) = crate::latex::read_balanced_braces(&s, pos + 5) {
            if let Some((den, p2)) = crate::latex::read_balanced_braces(&s, p1) {
                s.replace_range(pos..p2, &format!("({num})/({den})"));
                continue;
            }
        }
        break;
    }
    // Unwrap \text{...}, \mathrm{...}, \mathbf{...}, \operatorname{...}, \mathbb{...}, \mathcal{...}, \sqrt{...}
    for (cmd, pre, suf) in [
        ("\\text{", "", ""),
        ("\\mathrm{", "", ""),
        ("\\mathbf{", "", ""),
        ("\\mathit{", "", ""),
        ("\\operatorname{", "", ""),
        ("\\mathbb{", "", ""),
        ("\\mathcal{", "", ""),
        ("\\bar{", "", "_bar"),
        ("\\overline{", "", "_bar"),
        ("\\hat{", "", "^"),
        ("\\sqrt{", "sqrt(", ")"),
    ] {
        for _ in 0..16 {
            let Some(pos) = s.find(cmd) else {
                break;
            };
            let brace_pos = pos + cmd.len() - 1;
            if let Some((inner, end)) = crate::latex::read_balanced_braces(&s, brace_pos) {
                s.replace_range(pos..end, &format!("{pre}{inner}{suf}"));
            } else {
                break;
            }
        }
    }
    for (k, v) in [
        ("\\sum", "Sum"),
        ("\\prod", "Prod"),
        ("\\cdot", " * "),
        ("\\times", " x "),
        ("\\pm", " +/- "),
        ("\\leq", " <= "),
        ("\\le", " <= "),
        ("\\geq", " >= "),
        ("\\ge", " >= "),
        ("\\neq", " != "),
        ("\\ne", " != "),
        ("\\approx", " ~= "),
        ("\\in", " in "),
        ("\\notin", " notin "),
        ("\\iff", " <=> "),
        ("\\Leftrightarrow", " <=> "),
        ("\\Rightarrow", " => "),
        ("\\rightarrow", " -> "),
        ("\\to", " -> "),
        ("\\infty", "inf"),
        ("\\alpha", "alpha"),
        ("\\beta", "beta"),
        ("\\gamma", "gamma"),
        ("\\delta", "delta"),
        ("\\epsilon", "eps"),
        ("\\varepsilon", "eps"),
        ("\\lambda", "lambda"),
        ("\\mu", "mu"),
        ("\\pi", "pi"),
        ("\\rho", "rho"),
        ("\\sigma", "sigma"),
        ("\\tau", "tau"),
        ("\\phi", "phi"),
        ("\\varphi", "phi"),
        ("\\omega", "omega"),
        ("\\Omega", "Omega"),
        ("\\Sigma", "Sigma"),
        ("\\Delta", "Delta"),
        ("\\|", "||"),
        ("\\{", "{"),
        ("\\}", "}"),
    ] {
        s = s.replace(k, v);
    }
    s.replace(['{', '}'], "")
}

fn adler32_checksum(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn zlib_compress_rgb(raw_rgb: &[u8]) -> Vec<u8> {
    let deflated = deflate_raw(raw_rgb);
    let mut out = Vec::with_capacity(deflated.len() + 6);
    out.push(0x78);
    out.push(0x9C);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&adler32_checksum(raw_rgb).to_be_bytes());
    out
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Pure-Rust PNG decoder (8-bit Gray/RGB/Palette/GrayAlpha/RGBA, non-interlaced) compositing
/// alpha channels over pure white `(255, 255, 255)` into a `/FlateDecode` RGB PDF Image XObject.
fn decode_png_for_pdf(png: &[u8]) -> Option<(PdfEmbeddedImage, f64)> {
    if png.len() < 33 || !png.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    let mut dpi = 150.0f64;

    let mut pos = 8usize;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let ctype = &png[pos + 4..pos + 8];
        let start = pos + 8;
        let end = start.checked_add(len)?;
        if end + 4 > png.len() {
            break;
        }
        let chunk = &png[start..end];
        match ctype {
            b"IHDR" if len >= 13 => {
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                bit_depth = chunk[8];
                color_type = chunk[9];
                interlace = chunk[12];
            }
            b"PLTE" => {
                for rgb in chunk.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(chunk);
            }
            b"pHYs" if len == 9 && chunk[8] == 1 => {
                let px_per_m = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if px_per_m > 0 {
                    dpi = f64::from(px_per_m) * 0.0254;
                }
            }
            b"IDAT" => idat.extend_from_slice(chunk),
            b"IEND" => break,
            _ => {}
        }
        pos = end + 4;
    }

    if width == 0 || height == 0 || bit_depth != 8 || interlace != 0 || idat.len() < 6 {
        return None;
    }
    let bpp: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let w_usize = width as usize;
    let h_usize = height as usize;
    let stride = w_usize.checked_mul(bpp)?;
    let expected_raw = h_usize.checked_mul(stride.checked_add(1)?)?;
    if expected_raw > 64 * 1024 * 1024 {
        return None;
    }

    // Zlib stream: 2-byte header (+ optional 4-byte FDICT) + raw DEFLATE + 4-byte Adler32
    let hdr_len = if (idat[1] & 0x20) != 0 { 6 } else { 2 };
    if idat.len() <= hdr_len + 4 {
        return None;
    }
    let inflated = inflate_raw(&idat[hdr_len..idat.len() - 4], expected_raw + 64).ok()?;
    if inflated.len() < expected_raw {
        return None;
    }

    let mut prev_row = vec![0u8; stride];
    let mut cur_row = vec![0u8; stride];
    let mut rgb_out = Vec::with_capacity(w_usize * h_usize * 3);

    for y in 0..h_usize {
        let row_off = y * (stride + 1);
        let filter = inflated[row_off];
        let raw_line = &inflated[row_off + 1..row_off + 1 + stride];
        for i in 0..stride {
            let x = raw_line[i];
            let a = if i >= bpp { cur_row[i - bpp] } else { 0 };
            let b = prev_row[i];
            let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
            cur_row[i] = match filter {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => x.wrapping_add(paeth_predictor(a, b, c)),
                _ => return None,
            };
        }
        // Composite onto white (255, 255, 255)
        match color_type {
            0 => {
                for &g in &cur_row {
                    rgb_out.extend_from_slice(&[g, g, g]);
                }
            }
            2 => rgb_out.extend_from_slice(&cur_row),
            3 => {
                for &idx in &cur_row {
                    let [r, g, b] = palette
                        .get(usize::from(idx))
                        .copied()
                        .unwrap_or([255, 255, 255]);
                    let a = trns.get(usize::from(idx)).copied().unwrap_or(255);
                    if a == 255 {
                        rgb_out.extend_from_slice(&[r, g, b]);
                    } else {
                        let inv = 255u16 - u16::from(a);
                        let blend = |ch: u8| -> u8 {
                            ((u16::from(ch) * u16::from(a) + 255 * inv) / 255) as u8
                        };
                        rgb_out.extend_from_slice(&[blend(r), blend(g), blend(b)]);
                    }
                }
            }
            4 => {
                for ga in cur_row.chunks_exact(2) {
                    let g = ga[0];
                    let a = ga[1];
                    let inv = 255u16 - u16::from(a);
                    let blended = ((u16::from(g) * u16::from(a) + 255 * inv) / 255) as u8;
                    rgb_out.extend_from_slice(&[blended, blended, blended]);
                }
            }
            6 => {
                for rgba in cur_row.chunks_exact(4) {
                    let a = rgba[3];
                    if a == 255 {
                        rgb_out.extend_from_slice(&rgba[..3]);
                    } else {
                        let inv = 255u16 - u16::from(a);
                        let blend = |ch: u8| -> u8 {
                            ((u16::from(ch) * u16::from(a) + 255 * inv) / 255) as u8
                        };
                        rgb_out.extend_from_slice(&[
                            blend(rgba[0]),
                            blend(rgba[1]),
                            blend(rgba[2]),
                        ]);
                    }
                }
            }
            _ => return None,
        }
        std::mem::swap(&mut prev_row, &mut cur_row);
    }

    let compressed = zlib_compress_rgb(&rgb_out);
    Some((
        PdfEmbeddedImage {
            width,
            height,
            filter: "/FlateDecode",
            data: compressed,
        },
        dpi,
    ))
}

fn jpeg_dimensions_pdf(b: &[u8]) -> Option<(u32, u32)> {
    if b.len() < 4 || b[0] != 0xFF || b[1] != 0xD8 || b[2] != 0xFF {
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

fn decode_image_for_pdf(src: &str, svg_data: Option<&str>) -> Option<(PdfEmbeddedImage, f64)> {
    let trimmed = src.trim();
    if let Some(b64) = trimmed
        .strip_prefix("data:image/png;base64,")
        .or_else(|| trimmed.strip_prefix("data:image/PNG;base64,"))
    {
        if let Some(png_bytes) = base64_decode(b64) {
            if let Some(res) = decode_png_for_pdf(&png_bytes) {
                return Some(res);
            }
        }
    }
    if let Some(b64) = trimmed
        .strip_prefix("data:image/jpeg;base64,")
        .or_else(|| trimmed.strip_prefix("data:image/jpg;base64,"))
    {
        if let Some(jpg_bytes) = base64_decode(b64) {
            if let Some((w, h)) = jpeg_dimensions_pdf(&jpg_bytes) {
                return Some((
                    PdfEmbeddedImage {
                        width: w,
                        height: h,
                        filter: "/DCTDecode",
                        data: jpg_bytes,
                    },
                    150.0,
                ));
            }
        }
    }
    if let Some(svg) = svg_data {
        if let Ok(png_bytes) = svg_to_png_bytes(svg, 150) {
            if let Some(res) = decode_png_for_pdf(&png_bytes) {
                return Some(res);
            }
        }
    }
    None
}

fn char_to_winansi_byte(ch: char) -> Option<u8> {
    let cp = ch as u32;
    if (0x20..=0x7E).contains(&cp) || (0xA0..=0xFF).contains(&cp) {
        return Some(cp as u8);
    }
    match ch {
        '\u{20AC}' => Some(0x80),
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85),
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95),
        '\u{2013}' => Some(0x96),
        '\u{2014}' => Some(0x97),
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99),
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        _ => None,
    }
}

/// Maps Unicode mathematical and Greek characters to Standard-14 Type-1 `/Symbol` font bytes
/// so native PDF 1.4 vector charts render genuine `≥`, `≤`, `→`, `−`, `Δ`, `β`, `Ω`, `φ`, `∩`, `◆`
/// with zero Type-3 bitmap fonts and zero external dependencies.
fn char_to_symbol_byte(ch: char) -> Option<u8> {
    match ch {
        '\u{2265}' => Some(0xB3),              // ≥
        '\u{2264}' => Some(0xA3),              // ≤
        '\u{2260}' => Some(0xB9),              // ≠
        '\u{2248}' => Some(0xBB),              // ≈
        '\u{2261}' => Some(0xBA),              // ≡
        '\u{221D}' => Some(0xB5),              // ∝
        '\u{2192}' | '\u{27F6}' => Some(0xAE), // →
        '\u{2190}' | '\u{27F5}' => Some(0xAC), // ←
        '\u{2194}' | '\u{27F7}' => Some(0xAB), // ↔
        '\u{21D2}' | '\u{27F9}' => Some(0xDE), // ⇒
        '\u{21D0}' | '\u{27F8}' => Some(0xDC), // ⇐
        '\u{21D4}' | '\u{27FA}' => Some(0xDB), // ⇔
        '\u{2212}' => Some(0x2D),              // − (true minus in Symbol)
        '\u{221E}' => Some(0xA5),              // ∞
        '\u{2208}' => Some(0xCE),              // ∈
        '\u{2209}' => Some(0xCF),              // ∉
        '\u{2282}' => Some(0xCC),              // ⊂
        '\u{2286}' => Some(0xCD),              // ⊆
        '\u{2229}' => Some(0xC7),              // ∩
        '\u{222A}' => Some(0xC8),              // ∪
        '\u{2205}' => Some(0xC6),              // ∅
        '\u{2200}' => Some(0x22),              // ∀
        '\u{2203}' => Some(0x24),              // ∃
        '\u{2211}' => Some(0xE5),              // ∑
        '\u{220F}' => Some(0xD5),              // ∏
        '\u{222B}' => Some(0xF2),              // ∫
        '\u{221A}' => Some(0xD6),              // √
        '\u{2202}' => Some(0xB6),              // ∂
        '\u{2207}' => Some(0xD1),              // ∇
        '\u{22C5}' => Some(0xD7),              // ⋅
        '\u{25C6}' => Some(0xA8),              // ◆ (diamondsuit)
        // Greek uppercase
        '\u{0391}' => Some(b'A'),
        '\u{0392}' => Some(b'B'),
        '\u{0393}' => Some(b'G'),
        '\u{0394}' => Some(b'D'), // Δ
        '\u{0395}' => Some(b'E'),
        '\u{0396}' => Some(b'Z'),
        '\u{0397}' => Some(b'H'),
        '\u{0398}' => Some(b'Q'),
        '\u{0399}' => Some(b'I'),
        '\u{039A}' => Some(b'K'),
        '\u{039B}' => Some(b'L'),
        '\u{039C}' => Some(b'M'),
        '\u{039D}' => Some(b'N'),
        '\u{039E}' => Some(b'X'),
        '\u{039F}' => Some(b'O'),
        '\u{03A0}' => Some(b'P'),
        '\u{03A1}' => Some(b'R'),
        '\u{03A3}' => Some(b'S'),
        '\u{03A4}' => Some(b'T'),
        '\u{03A5}' => Some(b'U'),
        '\u{03A6}' => Some(b'F'),
        '\u{03A7}' => Some(b'C'),
        '\u{03A8}' => Some(b'Y'),
        '\u{03A9}' => Some(b'W'), // Ω
        // Greek lowercase
        '\u{03B1}' => Some(b'a'), // α
        '\u{03B2}' => Some(b'b'), // β
        '\u{03B3}' => Some(b'g'), // γ
        '\u{03B4}' => Some(b'd'), // δ
        '\u{03B5}' => Some(b'e'),
        '\u{03B6}' => Some(b'z'),
        '\u{03B7}' => Some(b'h'),
        '\u{03B8}' => Some(b'q'),
        '\u{03B9}' => Some(b'i'),
        '\u{03BA}' => Some(b'k'),
        '\u{03BB}' => Some(b'l'), // λ
        '\u{03BC}' => Some(b'm'), // μ
        '\u{03BD}' => Some(b'n'),
        '\u{03BE}' => Some(b'x'),
        '\u{03BF}' => Some(b'o'),
        '\u{03C0}' => Some(b'p'), // π
        '\u{03C1}' => Some(b'r'),
        '\u{03C3}' => Some(b's'), // σ
        '\u{03C4}' => Some(b't'),
        '\u{03C5}' => Some(b'u'),
        '\u{03C6}' => Some(b'f'), // φ
        '\u{03D5}' => Some(b'j'), // ϕ
        '\u{03C7}' => Some(b'c'),
        '\u{03C8}' => Some(b'y'),
        '\u{03C9}' => Some(b'w'),
        _ => None,
    }
}

/// Decodes Unicode superscript (`true`) or subscript (`false`) characters into their base ASCII char.
fn unicode_sup_sub_ascii(ch: char) -> Option<(bool, char)> {
    match ch {
        '\u{2070}' => Some((true, '0')),
        '\u{00B9}' => Some((true, '1')),
        '\u{00B2}' => Some((true, '2')),
        '\u{00B3}' => Some((true, '3')),
        '\u{2074}' => Some((true, '4')),
        '\u{2075}' => Some((true, '5')),
        '\u{2076}' => Some((true, '6')),
        '\u{2077}' => Some((true, '7')),
        '\u{2078}' => Some((true, '8')),
        '\u{2079}' => Some((true, '9')),
        '\u{207B}' => Some((true, '-')),
        '\u{207A}' => Some((true, '+')),
        '\u{207F}' => Some((true, 'n')),
        '\u{2071}' => Some((true, 'i')),
        '\u{2080}' => Some((false, '0')),
        '\u{2081}' => Some((false, '1')),
        '\u{2082}' => Some((false, '2')),
        '\u{2083}' => Some((false, '3')),
        '\u{2084}' => Some((false, '4')),
        '\u{2085}' => Some((false, '5')),
        '\u{2086}' => Some((false, '6')),
        '\u{2087}' => Some((false, '7')),
        '\u{2088}' => Some((false, '8')),
        '\u{2089}' => Some((false, '9')),
        '\u{208B}' => Some((false, '-')),
        '\u{208A}' => Some((false, '+')),
        '\u{2090}' => Some((false, 'a')),
        '\u{2091}' => Some((false, 'e')),
        '\u{1D62}' => Some((false, 'i')),
        '\u{2C7C}' => Some((false, 'j')),
        '\u{2099}' => Some((false, 'n')),
        '\u{2092}' => Some((false, 'o')),
        '\u{1D63}' => Some((false, 'r')),
        '\u{209B}' => Some((false, 's')),
        '\u{209C}' => Some((false, 't')),
        '\u{1D64}' => Some((false, 'u')),
        '\u{1D65}' => Some((false, 'v')),
        '\u{2093}' => Some((false, 'x')),
        _ => None,
    }
}

fn measure_svg_rich_width(text: &str, font: PdfFont, size: f64) -> f64 {
    let mut w = 0.0f64;
    for ch in text.chars() {
        if let Some((_, base_ch)) = unicode_sup_sub_ascii(ch) {
            w += char_width_pts(base_ch, font, size * 0.72);
        } else if char_to_symbol_byte(ch).is_some() {
            let factor = match ch {
                '\u{2192}' | '\u{2190}' | '\u{2194}' | '\u{21D2}' | '\u{21D0}' | '\u{21D4}'
                | '\u{27F6}' | '\u{27F5}' | '\u{27F7}' | '\u{27F9}' | '\u{27F8}' | '\u{27FA}' => {
                    0.96
                }
                '\u{03A9}' | '\u{221E}' | '\u{25C6}' => 0.75,
                '\u{0394}' | '\u{2229}' | '\u{222A}' | '\u{2208}' => 0.65,
                _ => 0.56,
            };
            w += factor * size;
        } else if let Some(sub) = transliterate_non_winansi(ch) {
            for sc in sub.chars() {
                w += char_width_pts(sc, font, size);
            }
        } else {
            w += char_width_pts(ch, font, size);
        }
    }
    w
}

fn push_pdf_escaped_byte(out: &mut String, b: u8) {
    match b {
        b'(' => out.push_str("\\("),
        b')' => out.push_str("\\)"),
        b'\\' => out.push_str("\\\\"),
        0x20..=0x7E => out.push(b as char),
        other => {
            let _ = write!(out, "\\{other:03o}");
        }
    }
}

/// Emits PDF `Tf`/`Ts`/`Tj` operators for an SVG text string, seamlessly switching to Standard-14
/// `/F5` (`/Symbol`) for Greek & math operators and using `Ts` text rise for Unicode super/subscripts.
fn emit_pdf_svg_rich_text_ops(stream: &mut String, text: &str, base_font: PdfFont, eff_size: f64) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RunMode {
        Base,
        Symbol,
        Sup,
        Sub,
    }
    let has_rich = text
        .chars()
        .any(|c| unicode_sup_sub_ascii(c).is_some() || char_to_symbol_byte(c).is_some());
    if !has_rich {
        let escaped = encode_pdf_winansi_string(text);
        let _ = write!(stream, "({escaped}) Tj");
        return;
    }

    let base_res = base_font.resource_name();
    let script_sz = (eff_size * 0.72).max(1.0);
    let sup_rise = eff_size * 0.36;
    let sub_rise = -eff_size * 0.22;

    let mut cur_mode = RunMode::Base;
    let mut buf = String::new();
    let flush = |stream: &mut String,
                 buf: &mut String,
                 mode: RunMode,
                 cur_set: &mut RunMode,
                 first_emitted: &mut bool| {
        if buf.is_empty() {
            return;
        }
        if !*first_emitted && mode == RunMode::Base {
            let _ = write!(stream, "({buf}) Tj ");
        } else if mode != *cur_set {
            match mode {
                RunMode::Base => {
                    let _ = write!(stream, "{base_res} {eff_size:.2} Tf 0 Ts ({buf}) Tj ");
                }
                RunMode::Symbol => {
                    let _ = write!(stream, "/F5 {eff_size:.2} Tf 0 Ts ({buf}) Tj ");
                }
                RunMode::Sup => {
                    let _ = write!(
                        stream,
                        "{base_res} {script_sz:.2} Tf {sup_rise:.2} Ts ({buf}) Tj "
                    );
                }
                RunMode::Sub => {
                    let _ = write!(
                        stream,
                        "{base_res} {script_sz:.2} Tf {sub_rise:.2} Ts ({buf}) Tj "
                    );
                }
            }
            *cur_set = mode;
        } else {
            let _ = write!(stream, "({buf}) Tj ");
        }
        *first_emitted = true;
        buf.clear();
    };

    let mut active_pdf_mode = RunMode::Base;
    let mut first_emitted = false;
    for ch in text.chars() {
        if let Some((is_sup, base_ch)) = unicode_sup_sub_ascii(ch) {
            let target = if is_sup { RunMode::Sup } else { RunMode::Sub };
            if cur_mode != target {
                flush(
                    stream,
                    &mut buf,
                    cur_mode,
                    &mut active_pdf_mode,
                    &mut first_emitted,
                );
                cur_mode = target;
            }
            push_pdf_escaped_byte(&mut buf, base_ch as u8);
        } else if let Some(sym_b) = char_to_symbol_byte(ch) {
            if cur_mode != RunMode::Symbol {
                flush(
                    stream,
                    &mut buf,
                    cur_mode,
                    &mut active_pdf_mode,
                    &mut first_emitted,
                );
                cur_mode = RunMode::Symbol;
            }
            push_pdf_escaped_byte(&mut buf, sym_b);
        } else {
            if cur_mode != RunMode::Base {
                flush(
                    stream,
                    &mut buf,
                    cur_mode,
                    &mut active_pdf_mode,
                    &mut first_emitted,
                );
                cur_mode = RunMode::Base;
            }
            if let Some(sub) = transliterate_non_winansi(ch) {
                for b in sub.bytes() {
                    push_pdf_escaped_byte(&mut buf, b);
                }
            } else if let Some(b) = char_to_winansi_byte(ch) {
                push_pdf_escaped_byte(&mut buf, b);
            } else if ch == '\t' {
                buf.push_str("    ");
            } else if ch == '\n' || ch == '\r' {
                buf.push(' ');
            } else {
                buf.push('?');
            }
        }
    }
    flush(
        stream,
        &mut buf,
        cur_mode,
        &mut active_pdf_mode,
        &mut first_emitted,
    );
    if active_pdf_mode != RunMode::Base {
        stream.push_str("0 Ts ");
    }
}

/// Encodes a Rust string as a PDF 1.4 WinAnsi literal string payload (without surrounding `(...)`),
/// escaping `(`, `)`, `\` and emitting 3-digit octal `\ooo` for WinAnsi bytes `>= 0x80`.
fn encode_pdf_winansi_string(s: &str) -> String {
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
        if let Some(sub) = transliterate_non_winansi(ch) {
            for b in sub.bytes() {
                push_byte(&mut out, b);
            }
        } else if let Some(b) = char_to_winansi_byte(ch) {
            push_byte(&mut out, b);
        } else if ch == '\t' {
            out.push_str("    ");
        } else if ch == '\n' || ch == '\r' {
            out.push(' ');
        } else {
            out.push('?');
        }
    }
    out
}

/// Renders a format-independent [`Document`] into a standards-compliant multi-page `%PDF-1.4`
/// byte buffer without requiring LaTeX or any external binary.
pub fn document_to_native_pdf_bytes(doc: &Document) -> Result<Vec<u8>> {
    let mut engine = PdfLayoutEngine::new();
    engine.emit_document(doc);
    Ok(engine.serialize_pdf(doc))
}

/// Parses Markdown `md` into a [`Document`], applies `title` whenever frontmatter does not
/// declare an explicit `title:` key, and renders a native multi-page `%PDF-1.4` byte buffer.
pub fn markdown_to_native_pdf_bytes(md: &str, title: &str) -> Result<Vec<u8>> {
    let mut doc = parse_markdown(md);
    if !title.trim().is_empty() && (!has_yaml_frontmatter_title(md) || doc.title.trim().is_empty())
    {
        doc.title = title.trim().to_string();
    }
    document_to_native_pdf_bytes(&doc)
}

fn has_yaml_frontmatter_title(md: &str) -> bool {
    let stripped = md.strip_prefix('\u{FEFF}').unwrap_or(md);
    let mut lines = stripped.lines();
    if lines.next().map(str::trim) != Some("---") {
        return false;
    }
    for line in lines {
        let t = line.trim();
        if t == "---" {
            return false;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("title") && !v.trim().is_empty() {
                return true;
            }
        }
    }
    false
}

/// Renders a [`Document`] into a native `%PDF-1.4` file and atomically writes it to `out_path`.
pub fn write_native_pdf(doc: &Document, out_path: &Path) -> Result<()> {
    let bytes = document_to_native_pdf_bytes(doc)?;
    atomic_write_bytes(out_path, &bytes)
}

// ===========================================================================
// Pure-Rust SVG -> Native Vector PDF 1.4 (0 Type-3 Fonts) & Lossless DPI PNG
// ===========================================================================

const SVG_MAX_PNG_PIXELS: u64 = 40_000_000;
const MAX_SVG_VIEWBOX_EXTENT: f64 = 100_000.0;
const MAX_SVG_PAGE_PT: f64 = 14_400.0;
const MAX_SVG_COORD_ABS: f64 = 1_000_000.0;
const MAX_SVG_FONT_SIZE: f64 = 10_000.0;
const MAX_SVG_PRIMITIVES: usize = 200_000;
const MAX_DASH_STEPS_PER_SEG: usize = 4_096;

/// 2D affine matrix `[a, b, c, d, e, f]` mapping `(x, y)` -> `(a*x + c*y + e, b*x + d*y + f)`.
#[derive(Clone, Copy, Debug)]
struct Affine2D {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
}

impl Affine2D {
    const fn identity() -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            e: 0.0,
            f: 0.0,
        }
    }

    fn translate(tx: f64, ty: f64) -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            e: tx,
            f: ty,
        }
    }

    fn scale(sx: f64, sy: f64) -> Self {
        Self {
            a: sx,
            b: 0.0,
            c: 0.0,
            d: sy,
            e: 0.0,
            f: 0.0,
        }
    }

    fn rotate_deg(deg: f64) -> Self {
        let rad = deg.to_radians();
        let (sin, cos) = rad.sin_cos();
        Self {
            a: cos,
            b: sin,
            c: -sin,
            d: cos,
            e: 0.0,
            f: 0.0,
        }
    }

    fn multiply(self, rhs: Self) -> Self {
        Self {
            a: self.a * rhs.a + self.c * rhs.b,
            b: self.b * rhs.a + self.d * rhs.b,
            c: self.a * rhs.c + self.c * rhs.d,
            d: self.b * rhs.c + self.d * rhs.d,
            e: self.a * rhs.e + self.c * rhs.f + self.e,
            f: self.b * rhs.e + self.d * rhs.f + self.f,
        }
    }

    fn apply(self, x: f64, y: f64) -> (f64, f64) {
        (
            self.a * x + self.c * y + self.e,
            self.b * x + self.d * y + self.f,
        )
    }

    fn avg_scale(self) -> f64 {
        let sx = self.a.hypot(self.b);
        let sy = self.c.hypot(self.d);
        ((sx + sy) * 0.5).max(1e-6)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SvgTextAnchor {
    Start,
    Middle,
    End,
}

#[derive(Clone, Debug)]
struct SvgStyle {
    fill: Option<(u8, u8, u8)>,
    stroke: Option<(u8, u8, u8)>,
    stroke_width: f64,
    stroke_dasharray: Vec<f64>,
    fill_opacity: f64,
    stroke_opacity: f64,
    opacity: f64,
    font_size: f64,
    font_bold: bool,
    font_italic: bool,
    font_mono: bool,
    text_anchor: SvgTextAnchor,
}

impl Default for SvgStyle {
    fn default() -> Self {
        Self {
            fill: Some((0, 0, 0)),
            stroke: None,
            stroke_width: 1.0,
            stroke_dasharray: Vec::new(),
            fill_opacity: 1.0,
            stroke_opacity: 1.0,
            opacity: 1.0,
            font_size: 12.0,
            font_bold: false,
            font_italic: false,
            font_mono: false,
            text_anchor: SvgTextAnchor::Start,
        }
    }
}

impl SvgStyle {
    fn eff_fill_alpha(&self) -> f64 {
        (self.fill_opacity * self.opacity).clamp(0.0, 1.0)
    }

    fn eff_stroke_alpha(&self) -> f64 {
        (self.stroke_opacity * self.opacity).clamp(0.0, 1.0)
    }

    fn pdf_font(&self) -> PdfFont {
        if self.font_mono {
            PdfFont::Courier
        } else if self.font_bold {
            PdfFont::HelveticaBold
        } else if self.font_italic {
            PdfFont::HelveticaOblique
        } else {
            PdfFont::Helvetica
        }
    }
}

#[derive(Clone, Debug)]
enum PathOp {
    MoveTo(f64, f64),
    LineTo(f64, f64),
    CubicTo(f64, f64, f64, f64, f64, f64),
    Close,
}

#[derive(Clone, Debug)]
enum SvgPrimitive {
    Path {
        ops: Vec<PathOp>,
        style: SvgStyle,
        transform: Affine2D,
    },
    Text {
        x: f64,
        y: f64,
        content: String,
        style: SvgStyle,
        transform: Affine2D,
    },
}

struct SvgScene {
    page_w_pt: f64,
    page_h_pt: f64,
    primitives: Vec<SvgPrimitive>,
}

fn parse_svg_length_pt(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.is_empty() || t.ends_with('%') {
        return None;
    }
    let (num_str, factor) = if let Some(v) = t.strip_suffix("mm") {
        (v, 72.0 / 25.4)
    } else if let Some(v) = t.strip_suffix("cm") {
        (v, 72.0 / 2.54)
    } else if let Some(v) = t.strip_suffix("in") {
        (v, 72.0)
    } else if let Some(v) = t.strip_suffix("pt") {
        (v, 1.0)
    } else if let Some(v) = t.strip_suffix("pc") {
        (v, 12.0)
    } else if let Some(v) = t.strip_suffix("px") {
        (v, 0.75)
    } else {
        (t, 0.75)
    };
    let v = num_str.trim().parse::<f64>().ok()?;
    if v.is_finite() && v > 0.0 {
        Some(v * factor)
    } else {
        None
    }
}

fn parse_svg_number(raw: &str) -> Option<f64> {
    let t = raw
        .trim()
        .trim_end_matches("px")
        .trim_end_matches("pt")
        .trim_end_matches("em")
        .trim();
    let v = t.parse::<f64>().ok()?;
    v.is_finite().then_some(v)
}

fn parse_svg_numbers(raw: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && !matches!(bytes[i], b'0'..=b'9' | b'+' | b'-' | b'.') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut has_dot = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0'..=b'9' => i += 1,
                b'.' if !has_dot => {
                    has_dot = true;
                    i += 1;
                }
                b'e' | b'E' => {
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                        i += 1;
                    }
                }
                _ => break,
            }
        }
        if let Ok(v) = raw[start..i].parse::<f64>() {
            if v.is_finite() {
                out.push(v);
            }
        }
    }
    out
}

type ParsedSvgColor = (Option<(u8, u8, u8)>, Option<f64>);

fn parse_svg_color(raw: &str) -> Option<ParsedSvgColor> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() || t == "inherit" {
        return None;
    }
    if t == "none" || t == "transparent" || t.starts_with("url(") {
        return Some((None, None));
    }
    if let Some(hex) = t.strip_prefix('#') {
        if hex.len() == 3 {
            let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
            let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
            let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
            return Some((Some((r, g, b)), None));
        }
        if hex.len() >= 6 {
            let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
            let a = if hex.len() == 8 {
                u8::from_str_radix(&hex[6..8], 16)
                    .ok()
                    .map(|av| f64::from(av) / 255.0)
            } else {
                None
            };
            return Some((Some((r, g, b)), a));
        }
    }
    if t.starts_with("rgb(") || t.starts_with("rgba(") {
        let nums = parse_svg_numbers(&t);
        if nums.len() >= 3 {
            let r = nums[0].round().clamp(0.0, 255.0) as u8;
            let g = nums[1].round().clamp(0.0, 255.0) as u8;
            let b = nums[2].round().clamp(0.0, 255.0) as u8;
            let a = nums.get(3).copied().map(|av| av.clamp(0.0, 1.0));
            return Some((Some((r, g, b)), a));
        }
    }
    let named = match t.as_str() {
        "white" => (255, 255, 255),
        "black" => (0, 0, 0),
        "red" => (220, 38, 38),
        "green" => (22, 163, 74),
        "blue" => (37, 99, 235),
        "navy" => (30, 58, 138),
        "teal" => (13, 148, 136),
        "orange" => (234, 88, 12),
        "yellow" => (234, 179, 8),
        "purple" => (147, 51, 234),
        "gray" | "grey" => (128, 128, 128),
        "lightgray" | "lightgrey" => (211, 211, 211),
        "darkgray" | "darkgrey" => (100, 100, 100),
        "silver" => (192, 192, 192),
        _ => return None,
    };
    Some((Some(named), None))
}

fn parse_svg_transform(raw: &str) -> Affine2D {
    let mut mat = Affine2D::identity();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(lp_rel) = raw[pos..].find('(') else {
            break;
        };
        let lp = pos + lp_rel;
        let name = raw[pos..lp]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        let Some(rp_rel) = raw[lp + 1..].find(')') else {
            break;
        };
        let rp = lp + 1 + rp_rel;
        let args = parse_svg_numbers(&raw[lp + 1..rp]);
        let step = match name.as_str() {
            "translate" => {
                let tx = args.first().copied().unwrap_or(0.0);
                let ty = args.get(1).copied().unwrap_or(0.0);
                Affine2D::translate(tx, ty)
            }
            "scale" => {
                let sx = args.first().copied().unwrap_or(1.0);
                let sy = args.get(1).copied().unwrap_or(sx);
                Affine2D::scale(sx, sy)
            }
            "rotate" => {
                let deg = args.first().copied().unwrap_or(0.0);
                if args.len() >= 3 {
                    let cx = args[1];
                    let cy = args[2];
                    Affine2D::translate(cx, cy)
                        .multiply(Affine2D::rotate_deg(deg))
                        .multiply(Affine2D::translate(-cx, -cy))
                } else {
                    Affine2D::rotate_deg(deg)
                }
            }
            "matrix" if args.len() >= 6 => Affine2D {
                a: args[0],
                b: args[1],
                c: args[2],
                d: args[3],
                e: args[4],
                f: args[5],
            },
            "skewx" => {
                let t = args.first().copied().unwrap_or(0.0).to_radians().tan();
                Affine2D {
                    a: 1.0,
                    b: 0.0,
                    c: t,
                    d: 1.0,
                    e: 0.0,
                    f: 0.0,
                }
            }
            "skewy" => {
                let t = args.first().copied().unwrap_or(0.0).to_radians().tan();
                Affine2D {
                    a: 1.0,
                    b: t,
                    c: 0.0,
                    d: 1.0,
                    e: 0.0,
                    f: 0.0,
                }
            }
            _ => Affine2D::identity(),
        };
        mat = mat.multiply(step);
        pos = rp + 1;
    }
    mat
}

fn parse_xml_attributes(tag_body: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = tag_body.as_bytes();
    let mut i = 0usize;
    // Skip element tag name
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' && bytes[i] != b'>'
    {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let k_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let key = tag_body[k_start..i].to_ascii_lowercase();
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
        let quote = bytes[i];
        let val = if quote == b'"' || quote == b'\'' {
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let raw_v = &tag_body[v_start..i];
            if i < bytes.len() {
                i += 1;
            }
            xml_unescape(raw_v)
        } else {
            let v_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            xml_unescape(&tag_body[v_start..i])
        };
        if !key.is_empty() {
            attrs.insert(key, val);
        }
    }
    attrs
}

fn apply_style_attrs(parent: &SvgStyle, attrs: &BTreeMap<String, String>) -> SvgStyle {
    let mut st = parent.clone();
    // Apply XML presentation attributes first, then inline `style="..."` overrides.
    let apply_prop = |st: &mut SvgStyle, k: &str, v: &str| match k {
        "fill" => {
            if let Some((col, alpha)) = parse_svg_color(v) {
                st.fill = col;
                if let Some(a) = alpha {
                    st.fill_opacity = a;
                }
            }
        }
        "stroke" => {
            if let Some((col, alpha)) = parse_svg_color(v) {
                st.stroke = col;
                if let Some(a) = alpha {
                    st.stroke_opacity = a;
                }
            }
        }
        "stroke-width" => {
            if let Some(w) = parse_svg_number(v) {
                st.stroke_width = w.max(0.0);
            }
        }
        "stroke-dasharray" => {
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("none") || trimmed.is_empty() {
                st.stroke_dasharray.clear();
            } else {
                st.stroke_dasharray = parse_svg_numbers(trimmed)
                    .into_iter()
                    .filter(|&d| d > 0.0)
                    .collect();
            }
        }
        "fill-opacity" => {
            if let Some(a) = parse_svg_number(v) {
                st.fill_opacity = a.clamp(0.0, 1.0);
            }
        }
        "stroke-opacity" => {
            if let Some(a) = parse_svg_number(v) {
                st.stroke_opacity = a.clamp(0.0, 1.0);
            }
        }
        "opacity" => {
            if let Some(a) = parse_svg_number(v) {
                st.opacity = (st.opacity * a).clamp(0.0, 1.0);
            }
        }
        "font-size" => {
            if let Some(fs) = parse_svg_number(v) {
                if fs > 0.0 {
                    st.font_size = fs;
                }
            }
        }
        "font-weight" => {
            let wl = v.trim().to_ascii_lowercase();
            st.font_bold =
                wl == "bold" || wl == "bolder" || wl.parse::<u32>().is_ok_and(|n| n >= 600);
        }
        "font-style" => {
            let sl = v.trim().to_ascii_lowercase();
            st.font_italic = sl == "italic" || sl == "oblique";
        }
        "font-family" => {
            let fl = v.to_ascii_lowercase();
            st.font_mono = fl.contains("mono") || fl.contains("courier") || fl.contains("consolas");
        }
        "text-anchor" => match v.trim().to_ascii_lowercase().as_str() {
            "middle" => st.text_anchor = SvgTextAnchor::Middle,
            "end" => st.text_anchor = SvgTextAnchor::End,
            "start" => st.text_anchor = SvgTextAnchor::Start,
            _ => {}
        },
        _ => {}
    };

    for (k, v) in attrs {
        if k != "style" {
            apply_prop(&mut st, k, v);
        }
    }
    if let Some(style_str) = attrs.get("style") {
        for decl in style_str.split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                apply_prop(&mut st, &k.trim().to_ascii_lowercase(), v.trim());
            }
        }
    }
    st
}

fn rect_path_ops(x: f64, y: f64, w: f64, h: f64, rx: f64, ry: f64) -> Vec<PathOp> {
    if w <= 0.0 || h <= 0.0 {
        return Vec::new();
    }
    let rx = rx.max(0.0).min(w * 0.5);
    let ry = ry.max(0.0).min(h * 0.5);
    if rx < 1e-4 || ry < 1e-4 {
        return vec![
            PathOp::MoveTo(x, y),
            PathOp::LineTo(x + w, y),
            PathOp::LineTo(x + w, y + h),
            PathOp::LineTo(x, y + h),
            PathOp::Close,
        ];
    }
    let k = 0.552_284_749_8;
    let kx = rx * k;
    let ky = ry * k;
    vec![
        PathOp::MoveTo(x + rx, y),
        PathOp::LineTo(x + w - rx, y),
        PathOp::CubicTo(x + w - rx + kx, y, x + w, y + ry - ky, x + w, y + ry),
        PathOp::LineTo(x + w, y + h - ry),
        PathOp::CubicTo(
            x + w,
            y + h - ry + ky,
            x + w - rx + kx,
            y + h,
            x + w - rx,
            y + h,
        ),
        PathOp::LineTo(x + rx, y + h),
        PathOp::CubicTo(x + rx - kx, y + h, x, y + h - ry + ky, x, y + h - ry),
        PathOp::LineTo(x, y + ry),
        PathOp::CubicTo(x, y + ry - ky, x + rx - kx, y, x + rx, y),
        PathOp::Close,
    ]
}

fn ellipse_path_ops(cx: f64, cy: f64, rx: f64, ry: f64) -> Vec<PathOp> {
    if rx <= 0.0 || ry <= 0.0 {
        return Vec::new();
    }
    let k = 0.552_284_749_8;
    let kx = rx * k;
    let ky = ry * k;
    vec![
        PathOp::MoveTo(cx + rx, cy),
        PathOp::CubicTo(cx + rx, cy + ky, cx + kx, cy + ry, cx, cy + ry),
        PathOp::CubicTo(cx - kx, cy + ry, cx - rx, cy + ky, cx - rx, cy),
        PathOp::CubicTo(cx - rx, cy - ky, cx - kx, cy - ry, cx, cy - ry),
        PathOp::CubicTo(cx + kx, cy - ry, cx + rx, cy - ky, cx + rx, cy),
        PathOp::Close,
    ]
}

fn parse_svg_path_data(d: &str) -> Vec<PathOp> {
    let mut ops = Vec::new();
    let bytes = d.as_bytes();
    let mut i = 0usize;
    let mut cmd: u8 = 0;
    let mut cx = 0.0f64;
    let mut cy = 0.0f64;
    let mut sx = 0.0f64;
    let mut sy = 0.0f64;
    let mut last_ctrl: Option<(f64, f64)> = None;
    let mut prev_cmd: u8 = 0;

    let skip_sep = |bytes: &[u8], i: &mut usize| {
        while *i < bytes.len() && (bytes[*i].is_ascii_whitespace() || bytes[*i] == b',') {
            *i += 1;
        }
    };
    let read_num = |d: &str, bytes: &[u8], i: &mut usize| -> Option<f64> {
        skip_sep(bytes, i);
        if *i >= bytes.len() {
            return None;
        }
        let start = *i;
        if matches!(bytes[*i], b'+' | b'-') {
            *i += 1;
        }
        let mut has_dot = false;
        let mut has_digit = false;
        while *i < bytes.len() {
            match bytes[*i] {
                b'0'..=b'9' => {
                    has_digit = true;
                    *i += 1;
                }
                b'.' if !has_dot => {
                    has_dot = true;
                    *i += 1;
                }
                b'e' | b'E' if has_digit => {
                    *i += 1;
                    if *i < bytes.len() && matches!(bytes[*i], b'+' | b'-') {
                        *i += 1;
                    }
                }
                _ => break,
            }
        }
        if !has_digit {
            *i = start;
            return None;
        }
        d[start..*i].parse::<f64>().ok().filter(|v| v.is_finite())
    };
    let read_flag = |bytes: &[u8], i: &mut usize| -> Option<f64> {
        skip_sep(bytes, i);
        if *i < bytes.len() && (bytes[*i] == b'0' || bytes[*i] == b'1') {
            let v = if bytes[*i] == b'1' { 1.0 } else { 0.0 };
            *i += 1;
            Some(v)
        } else {
            None
        }
    };

    while i < bytes.len() {
        skip_sep(bytes, &mut i);
        if i >= bytes.len() {
            break;
        }
        if bytes[i].is_ascii_alphabetic() {
            cmd = bytes[i];
            i += 1;
        } else if cmd == 0 {
            break;
        }

        match cmd {
            b'M' | b'm' => {
                let Some(x) = read_num(d, bytes, &mut i) else {
                    break;
                };
                let Some(y) = read_num(d, bytes, &mut i) else {
                    break;
                };
                if cmd == b'm' {
                    cx += x;
                    cy += y;
                } else {
                    cx = x;
                    cy = y;
                }
                sx = cx;
                sy = cy;
                ops.push(PathOp::MoveTo(cx, cy));
                last_ctrl = None;
                prev_cmd = cmd;
                // Subsequent coordinate pairs after M/m are implicit L/l
                cmd = if cmd == b'm' { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let Some(x) = read_num(d, bytes, &mut i) else {
                    break;
                };
                let Some(y) = read_num(d, bytes, &mut i) else {
                    break;
                };
                if cmd == b'l' {
                    cx += x;
                    cy += y;
                } else {
                    cx = x;
                    cy = y;
                }
                ops.push(PathOp::LineTo(cx, cy));
                last_ctrl = None;
                prev_cmd = cmd;
            }
            b'H' | b'h' => {
                let Some(x) = read_num(d, bytes, &mut i) else {
                    break;
                };
                cx = if cmd == b'h' { cx + x } else { x };
                ops.push(PathOp::LineTo(cx, cy));
                last_ctrl = None;
                prev_cmd = cmd;
            }
            b'V' | b'v' => {
                let Some(y) = read_num(d, bytes, &mut i) else {
                    break;
                };
                cy = if cmd == b'v' { cy + y } else { y };
                ops.push(PathOp::LineTo(cx, cy));
                last_ctrl = None;
                prev_cmd = cmd;
            }
            b'C' | b'c' => {
                let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x), Some(y)) = (
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                ) else {
                    break;
                };
                let (ax1, ay1, ax2, ay2, ax, ay) = if cmd == b'c' {
                    (cx + x1, cy + y1, cx + x2, cy + y2, cx + x, cy + y)
                } else {
                    (x1, y1, x2, y2, x, y)
                };
                ops.push(PathOp::CubicTo(ax1, ay1, ax2, ay2, ax, ay));
                last_ctrl = Some((ax2, ay2));
                cx = ax;
                cy = ay;
                prev_cmd = cmd;
            }
            b'S' | b's' => {
                let (Some(x2), Some(y2), Some(x), Some(y)) = (
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                ) else {
                    break;
                };
                let (ax1, ay1) = match (prev_cmd, last_ctrl) {
                    (b'C' | b'c' | b'S' | b's', Some((lx, ly))) => (2.0 * cx - lx, 2.0 * cy - ly),
                    _ => (cx, cy),
                };
                let (ax2, ay2, ax, ay) = if cmd == b's' {
                    (cx + x2, cy + y2, cx + x, cy + y)
                } else {
                    (x2, y2, x, y)
                };
                ops.push(PathOp::CubicTo(ax1, ay1, ax2, ay2, ax, ay));
                last_ctrl = Some((ax2, ay2));
                cx = ax;
                cy = ay;
                prev_cmd = cmd;
            }
            b'Q' | b'q' => {
                let (Some(qx), Some(qy), Some(x), Some(y)) = (
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                ) else {
                    break;
                };
                let (aqx, aqy, ax, ay) = if cmd == b'q' {
                    (cx + qx, cy + qy, cx + x, cy + y)
                } else {
                    (qx, qy, x, y)
                };
                // Degree-elevate quadratic Bezier to exact cubic Bezier
                let c1x = cx + (2.0 / 3.0) * (aqx - cx);
                let c1y = cy + (2.0 / 3.0) * (aqy - cy);
                let c2x = ax + (2.0 / 3.0) * (aqx - ax);
                let c2y = ay + (2.0 / 3.0) * (aqy - ay);
                ops.push(PathOp::CubicTo(c1x, c1y, c2x, c2y, ax, ay));
                last_ctrl = Some((aqx, aqy));
                cx = ax;
                cy = ay;
                prev_cmd = cmd;
            }
            b'T' | b't' => {
                let (Some(x), Some(y)) = (read_num(d, bytes, &mut i), read_num(d, bytes, &mut i))
                else {
                    break;
                };
                let (aqx, aqy) = match (prev_cmd, last_ctrl) {
                    (b'Q' | b'q' | b'T' | b't', Some((lx, ly))) => (2.0 * cx - lx, 2.0 * cy - ly),
                    _ => (cx, cy),
                };
                let (ax, ay) = if cmd == b't' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                let c1x = cx + (2.0 / 3.0) * (aqx - cx);
                let c1y = cy + (2.0 / 3.0) * (aqy - cy);
                let c2x = ax + (2.0 / 3.0) * (aqx - ax);
                let c2y = ay + (2.0 / 3.0) * (aqy - ay);
                ops.push(PathOp::CubicTo(c1x, c1y, c2x, c2y, ax, ay));
                last_ctrl = Some((aqx, aqy));
                cx = ax;
                cy = ay;
                prev_cmd = cmd;
            }
            b'A' | b'a' => {
                let (Some(rx), Some(ry), Some(rot), Some(large), Some(sweep), Some(x), Some(y)) = (
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_flag(bytes, &mut i),
                    read_flag(bytes, &mut i),
                    read_num(d, bytes, &mut i),
                    read_num(d, bytes, &mut i),
                ) else {
                    break;
                };
                let (ax, ay) = if cmd == b'a' {
                    (cx + x, cy + y)
                } else {
                    (x, y)
                };
                append_arc_as_cubics(
                    &mut ops,
                    cx,
                    cy,
                    rx.abs(),
                    ry.abs(),
                    rot,
                    large > 0.5,
                    sweep > 0.5,
                    ax,
                    ay,
                );
                cx = ax;
                cy = ay;
                last_ctrl = None;
                prev_cmd = cmd;
            }
            b'Z' | b'z' => {
                ops.push(PathOp::Close);
                cx = sx;
                cy = sy;
                last_ctrl = None;
                prev_cmd = cmd;
                cmd = 0;
            }
            _ => break,
        }
    }
    ops
}

#[allow(clippy::too_many_arguments)]
fn append_arc_as_cubics(
    ops: &mut Vec<PathOp>,
    x1: f64,
    y1: f64,
    mut rx: f64,
    mut ry: f64,
    phi_deg: f64,
    large_arc: bool,
    sweep: bool,
    x2: f64,
    y2: f64,
) {
    if (x1 - x2).abs() < 1e-6 && (y1 - y2).abs() < 1e-6 {
        return;
    }
    if rx < 1e-6 || ry < 1e-6 {
        ops.push(PathOp::LineTo(x2, y2));
        return;
    }
    let phi = phi_deg.to_radians();
    let (sin_p, cos_p) = phi.sin_cos();
    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let x1p = cos_p * dx2 + sin_p * dy2;
    let y1p = -sin_p * dx2 + cos_p * dy2;
    let lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lam > 1.0 {
        let s = lam.sqrt();
        rx *= s;
        ry *= s;
    }
    let rx2 = rx * rx;
    let ry2 = ry * ry;
    let num = (rx2 * ry2 - rx2 * y1p * y1p - ry2 * x1p * x1p).max(0.0);
    let den = (rx2 * y1p * y1p + ry2 * x1p * x1p).max(1e-12);
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = sign * (num / den).sqrt();
    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * (-ry * x1p / rx);
    let cx = cos_p * cxp - sin_p * cyp + (x1 + x2) * 0.5;
    let cy = sin_p * cxp + cos_p * cyp + (y1 + y2) * 0.5;

    let vec_angle = |ux: f64, uy: f64, vx: f64, vy: f64| -> f64 {
        let dot = ux * vx + uy * vy;
        let len = (ux * ux + uy * uy).sqrt() * (vx * vx + vy * vy).sqrt();
        let ang = (dot / len.max(1e-12)).clamp(-1.0, 1.0).acos();
        if ux * vy - uy * vx < 0.0 {
            -ang
        } else {
            ang
        }
    };
    let theta1 = vec_angle(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut dtheta = vec_angle(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && dtheta > 0.0 {
        dtheta -= std::f64::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += std::f64::consts::TAU;
    }

    let segs = ((dtheta.abs() / (std::f64::consts::FRAC_PI_2)).ceil() as usize).max(1);
    let delta = dtheta / segs as f64;
    let alpha = (4.0 / 3.0) * (delta * 0.25).tan();
    for s in 0..segs {
        let t1 = theta1 + s as f64 * delta;
        let t2 = t1 + delta;
        let (s1, c1) = t1.sin_cos();
        let (s2, c2) = t2.sin_cos();
        let map_pt = |px: f64, py: f64| -> (f64, f64) {
            (
                cx + cos_p * rx * px - sin_p * ry * py,
                cy + sin_p * rx * px + cos_p * ry * py,
            )
        };
        let (cp1x, cp1y) = map_pt(c1 - alpha * s1, s1 + alpha * c1);
        let (cp2x, cp2y) = map_pt(c2 + alpha * s2, s2 - alpha * c2);
        let (ex, ey) = if s + 1 == segs {
            (x2, y2)
        } else {
            map_pt(c2, s2)
        };
        ops.push(PathOp::CubicTo(cp1x, cp1y, cp2x, cp2y, ex, ey));
    }
}

fn strip_inner_xml_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    xml_unescape(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_svg_scene(svg: &str) -> Result<SvgScene> {
    heyho_core::zip::reject_xml_dtd_and_entities(svg.as_bytes(), "svg")?;
    validate_well_formed_xml(svg)
        .map_err(|e| HeyHoError::InvalidFormat(format!("invalid SVG XML: {e}")))?;

    let mut page_w_pt = 420.0_f64;
    let mut page_h_pt = 255.0_f64;
    let mut saw_svg = false;

    let mut style_stack: Vec<SvgStyle> = vec![SvgStyle::default()];
    let mut transform_stack: Vec<Affine2D> = vec![Affine2D::identity()];
    let mut skip_depth: usize = 0;
    let mut primitives: Vec<SvgPrimitive> = Vec::new();

    let mut pos = 0usize;
    let bytes = svg.as_bytes();
    while pos < bytes.len() {
        let Some(lt_rel) = svg[pos..].find('<') else {
            break;
        };
        let lt = pos + lt_rel;
        if svg[lt..].starts_with("<!--") {
            pos = svg[lt + 4..]
                .find("-->")
                .map(|e| lt + 4 + e + 3)
                .unwrap_or(svg.len());
            continue;
        }
        if svg[lt..].starts_with("<?") {
            pos = svg[lt + 2..]
                .find("?>")
                .map(|e| lt + 2 + e + 2)
                .unwrap_or(svg.len());
            continue;
        }
        let Some(gt_rel) = svg[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag_inner = svg[lt + 1..gt].trim();
        pos = gt + 1;

        if tag_inner.is_empty() {
            continue;
        }
        if let Some(closing) = tag_inner.strip_prefix('/') {
            let name = closing
                .split_whitespace()
                .next()
                .unwrap_or("")
                .rsplit(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if skip_depth > 0 {
                if matches!(
                    name.as_str(),
                    "defs"
                        | "style"
                        | "script"
                        | "title"
                        | "desc"
                        | "metadata"
                        | "clippath"
                        | "mask"
                        | "marker"
                        | "lineargradient"
                        | "radialgradient"
                ) {
                    skip_depth = skip_depth.saturating_sub(1);
                }
                continue;
            }
            if matches!(name.as_str(), "g" | "svg" | "a") {
                if style_stack.len() > 1 {
                    style_stack.pop();
                }
                if transform_stack.len() > 1 {
                    transform_stack.pop();
                }
            }
            continue;
        }

        let self_closing = tag_inner.ends_with('/');
        let raw_name = tag_inner
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let name = raw_name
            .rsplit(':')
            .next()
            .unwrap_or(raw_name)
            .to_ascii_lowercase();

        if matches!(
            name.as_str(),
            "defs"
                | "style"
                | "script"
                | "title"
                | "desc"
                | "metadata"
                | "clippath"
                | "mask"
                | "marker"
                | "lineargradient"
                | "radialgradient"
        ) {
            if !self_closing {
                skip_depth += 1;
            }
            continue;
        }
        if skip_depth > 0 {
            continue;
        }

        let attrs = parse_xml_attributes(tag_inner);
        let parent_style = style_stack.last().cloned().unwrap_or_default();
        let cur_style = apply_style_attrs(&parent_style, &attrs);
        let parent_tf = transform_stack
            .last()
            .copied()
            .unwrap_or_else(Affine2D::identity);
        let elem_tf = attrs
            .get("transform")
            .map(|t| parse_svg_transform(t))
            .unwrap_or_else(Affine2D::identity);
        let cur_tf = parent_tf.multiply(elem_tf);

        if name == "svg" {
            if !saw_svg {
                saw_svg = true;
                let vb = match attrs.get("viewbox") {
                    Some(raw_vb) => {
                        let nums = parse_svg_numbers(raw_vb);
                        if nums.len() != 4 || !nums.iter().all(|v| v.is_finite()) {
                            return Err(HeyHoError::InvalidFormat(
                                "SVG viewBox must contain 4 finite numbers".into(),
                            ));
                        }
                        if nums[2] <= 0.0
                            || nums[3] <= 0.0
                            || nums[2] > MAX_SVG_VIEWBOX_EXTENT
                            || nums[3] > MAX_SVG_VIEWBOX_EXTENT
                            || nums[0].abs() > MAX_SVG_COORD_ABS
                            || nums[1].abs() > MAX_SVG_COORD_ABS
                        {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "SVG viewBox dimensions ({}x{}) outside safe bounds (0..={MAX_SVG_VIEWBOX_EXTENT})",
                                nums[2], nums[3]
                            )));
                        }
                        Some(nums)
                    }
                    None => None,
                };
                let w_pt = match attrs.get("width") {
                    Some(raw_w) if !raw_w.trim().ends_with('%') && !raw_w.trim().is_empty() => {
                        let w = parse_svg_length_pt(raw_w).ok_or_else(|| {
                            HeyHoError::InvalidFormat(format!("invalid SVG width '{raw_w}'"))
                        })?;
                        if w > MAX_SVG_PAGE_PT {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "SVG width ({w:.1} pt) exceeds safe maximum ({MAX_SVG_PAGE_PT} pt)"
                            )));
                        }
                        Some(w)
                    }
                    _ => None,
                };
                let h_pt = match attrs.get("height") {
                    Some(raw_h) if !raw_h.trim().ends_with('%') && !raw_h.trim().is_empty() => {
                        let h = parse_svg_length_pt(raw_h).ok_or_else(|| {
                            HeyHoError::InvalidFormat(format!("invalid SVG height '{raw_h}'"))
                        })?;
                        if h > MAX_SVG_PAGE_PT {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "SVG height ({h:.1} pt) exceeds safe maximum ({MAX_SVG_PAGE_PT} pt)"
                            )));
                        }
                        Some(h)
                    }
                    _ => None,
                };
                let preserve_none = attrs
                    .get("preserveaspectratio")
                    .map(|s| s.trim().eq_ignore_ascii_case("none"))
                    .unwrap_or(false);
                let root_transform = match (w_pt, h_pt, vb) {
                    (Some(w), Some(h), Some(v)) => {
                        if preserve_none {
                            page_w_pt = w;
                            page_h_pt = h;
                            let sx = w / v[2];
                            let sy = h / v[3];
                            Affine2D::scale(sx, sy).multiply(Affine2D::translate(-v[0], -v[1]))
                        } else {
                            // Honor SVG preserveAspectRatio="xMidYMid meet" with uniform scaling
                            // and a tight aspect-preserving PDF MediaBox so typography and circles
                            // are never anisotropically squashed or stretched.
                            let s = (w / v[2]).min(h / v[3]);
                            page_w_pt = (v[2] * s).clamp(16.0, MAX_SVG_PAGE_PT);
                            page_h_pt = (v[3] * s).clamp(16.0, MAX_SVG_PAGE_PT);
                            Affine2D::scale(s, s).multiply(Affine2D::translate(-v[0], -v[1]))
                        }
                    }
                    (Some(w), Some(h), None) => {
                        page_w_pt = w;
                        page_h_pt = h;
                        Affine2D::scale(0.75, 0.75)
                    }
                    (_, _, Some(v)) => {
                        let vw_pt = v[2] * 0.75;
                        let vh_pt = v[3] * 0.75;
                        if vw_pt > MAX_SVG_PAGE_PT || vh_pt > MAX_SVG_PAGE_PT {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "SVG viewBox physical size ({vw_pt:.1}x{vh_pt:.1} pt) exceeds safe maximum ({MAX_SVG_PAGE_PT} pt)"
                            )));
                        }
                        page_w_pt = vw_pt;
                        page_h_pt = vh_pt;
                        Affine2D::scale(0.75, 0.75).multiply(Affine2D::translate(-v[0], -v[1]))
                    }
                    _ => Affine2D::scale(0.75, 0.75),
                };
                if !self_closing {
                    style_stack.push(cur_style);
                    transform_stack.push(root_transform);
                }
            } else if !self_closing {
                let nx = attrs
                    .get("x")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let ny = attrs
                    .get("y")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                style_stack.push(cur_style);
                transform_stack.push(cur_tf.multiply(Affine2D::translate(nx, ny)));
            }
            continue;
        }

        if primitives.len() >= MAX_SVG_PRIMITIVES {
            return Err(HeyHoError::SecurityViolation(format!(
                "SVG primitive count exceeded safe maximum ({MAX_SVG_PRIMITIVES})"
            )));
        }
        if !cur_style.font_size.is_finite() || cur_style.font_size > MAX_SVG_FONT_SIZE {
            return Err(HeyHoError::SecurityViolation(format!(
                "SVG font-size ({}) outside safe bounds (0..={MAX_SVG_FONT_SIZE})",
                cur_style.font_size
            )));
        }
        if ![cur_tf.a, cur_tf.b, cur_tf.c, cur_tf.d, cur_tf.e, cur_tf.f]
            .iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_SVG_COORD_ABS)
        {
            return Err(HeyHoError::SecurityViolation(
                "SVG transform matrix produced non-finite or extreme coordinates".into(),
            ));
        }

        if matches!(name.as_str(), "g" | "a") {
            if !self_closing {
                style_stack.push(cur_style);
                transform_stack.push(cur_tf);
            }
            continue;
        }

        match name.as_str() {
            "rect" => {
                let x = attrs
                    .get("x")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let y = attrs
                    .get("y")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let w = attrs
                    .get("width")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let h = attrs
                    .get("height")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let rx = attrs.get("rx").and_then(|s| parse_svg_number(s));
                let ry = attrs.get("ry").and_then(|s| parse_svg_number(s));
                let (rx_v, ry_v) = match (rx, ry) {
                    (Some(a), Some(b)) => (a, b),
                    (Some(a), None) => (a, a),
                    (None, Some(b)) => (b, b),
                    (None, None) => (0.0, 0.0),
                };
                let ops = rect_path_ops(x, y, w, h, rx_v, ry_v);
                if !ops.is_empty() {
                    primitives.push(SvgPrimitive::Path {
                        ops,
                        style: cur_style,
                        transform: cur_tf,
                    });
                }
            }
            "line" => {
                let x1 = attrs
                    .get("x1")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let y1 = attrs
                    .get("y1")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let x2 = attrs
                    .get("x2")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let y2 = attrs
                    .get("y2")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let mut st = cur_style;
                st.fill = None;
                primitives.push(SvgPrimitive::Path {
                    ops: vec![PathOp::MoveTo(x1, y1), PathOp::LineTo(x2, y2)],
                    style: st,
                    transform: cur_tf,
                });
            }
            "polyline" | "polygon" => {
                if let Some(pts_str) = attrs.get("points") {
                    let nums = parse_svg_numbers(pts_str);
                    if nums.len() >= 4 {
                        let mut ops = Vec::with_capacity(nums.len() / 2 + 1);
                        ops.push(PathOp::MoveTo(nums[0], nums[1]));
                        for pair in nums[2..].chunks_exact(2) {
                            ops.push(PathOp::LineTo(pair[0], pair[1]));
                        }
                        if name == "polygon" {
                            ops.push(PathOp::Close);
                        }
                        primitives.push(SvgPrimitive::Path {
                            ops,
                            style: cur_style,
                            transform: cur_tf,
                        });
                    }
                }
            }
            "circle" => {
                let cx = attrs
                    .get("cx")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let cy = attrs
                    .get("cy")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let r = attrs
                    .get("r")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let ops = ellipse_path_ops(cx, cy, r, r);
                if !ops.is_empty() {
                    primitives.push(SvgPrimitive::Path {
                        ops,
                        style: cur_style,
                        transform: cur_tf,
                    });
                }
            }
            "ellipse" => {
                let cx = attrs
                    .get("cx")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let cy = attrs
                    .get("cy")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let rx = attrs
                    .get("rx")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let ry = attrs
                    .get("ry")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let ops = ellipse_path_ops(cx, cy, rx, ry);
                if !ops.is_empty() {
                    primitives.push(SvgPrimitive::Path {
                        ops,
                        style: cur_style,
                        transform: cur_tf,
                    });
                }
            }
            "path" => {
                if let Some(d) = attrs.get("d") {
                    let ops = parse_svg_path_data(d);
                    if !ops.is_empty() {
                        primitives.push(SvgPrimitive::Path {
                            ops,
                            style: cur_style,
                            transform: cur_tf,
                        });
                    }
                }
            }
            "text" => {
                let x = attrs
                    .get("x")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let y = attrs
                    .get("y")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let dx = attrs
                    .get("dx")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                let dy = attrs
                    .get("dy")
                    .and_then(|s| parse_svg_number(s))
                    .unwrap_or(0.0);
                if !self_closing {
                    let close_tag = format!("</{raw_name}>");
                    let end_pos = svg[pos..]
                        .find(&close_tag)
                        .or_else(|| svg[pos..].find("</text>"))
                        .map(|rel| pos + rel);
                    if let Some(end) = end_pos {
                        let inner_raw = &svg[pos..end];
                        if inner_raw.contains("<tspan") {
                            let mut cur_x = x + dx;
                            let mut cur_y = y + dy;
                            let mut tpos = 0usize;
                            while let Some(rel) = inner_raw[tpos..].find("<tspan") {
                                let ts = tpos + rel;
                                let Some(gt_rel) = inner_raw[ts..].find('>') else {
                                    break;
                                };
                                let tag_end = ts + gt_rel;
                                let t_attr_str = &inner_raw[ts + 1..tag_end];
                                let t_attrs = parse_xml_attributes(t_attr_str);
                                let t_style = apply_style_attrs(&cur_style, &t_attrs);
                                if let Some(tx) = t_attrs.get("x").and_then(|s| parse_svg_number(s))
                                {
                                    cur_x = tx;
                                }
                                if let Some(ty) = t_attrs.get("y").and_then(|s| parse_svg_number(s))
                                {
                                    cur_y = ty;
                                }
                                if let Some(tdx) =
                                    t_attrs.get("dx").and_then(|s| parse_svg_number(s))
                                {
                                    cur_x += tdx;
                                }
                                if let Some(tdy) =
                                    t_attrs.get("dy").and_then(|s| parse_svg_number(s))
                                {
                                    cur_y += tdy;
                                }
                                let body_start = tag_end + 1;
                                let Some(cl_rel) = inner_raw[body_start..].find("</tspan>") else {
                                    break;
                                };
                                let span_txt = strip_inner_xml_tags(
                                    &inner_raw[body_start..body_start + cl_rel],
                                );
                                if !span_txt.is_empty() {
                                    primitives.push(SvgPrimitive::Text {
                                        x: cur_x,
                                        y: cur_y,
                                        content: span_txt,
                                        style: t_style,
                                        transform: cur_tf,
                                    });
                                }
                                tpos = body_start + cl_rel + "</tspan>".len();
                            }
                        } else {
                            let content = strip_inner_xml_tags(inner_raw);
                            if !content.is_empty() {
                                primitives.push(SvgPrimitive::Text {
                                    x: x + dx,
                                    y: y + dy,
                                    content,
                                    style: cur_style,
                                    transform: cur_tf,
                                });
                            }
                        }
                        pos = svg[end..]
                            .find('>')
                            .map(|r| end + r + 1)
                            .unwrap_or(svg.len());
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_svg {
        return Err(HeyHoError::InvalidFormat(
            "input does not contain an <svg> root element".into(),
        ));
    }

    Ok(SvgScene {
        page_w_pt: page_w_pt.clamp(16.0, 14_400.0),
        page_h_pt: page_h_pt.clamp(16.0, 14_400.0),
        primitives,
    })
}

/// Converts an SVG vector graphic directly into a pure-Rust single-page `%PDF-1.4` vector
/// stream using Standard Type-1 Helvetica/Courier base fonts (**0 Type-3 bitmap fonts**).
///
/// Supports `<rect>`, `<line>`, `<polyline>`, `<polygon>`, `<circle>`, `<ellipse>`, `<path>`,
/// `<text>`, `<g transform=...>`, `viewBox`, dashed strokes, and alpha opacity.
pub fn svg_to_vector_pdf_bytes(svg: &str) -> Result<Vec<u8>> {
    let scene = parse_svg_scene(svg)?;
    let w = scene.page_w_pt;
    let h = scene.page_h_pt;

    let mut stream = String::with_capacity(8192);
    let mut gs_states: BTreeMap<String, (f64, f64)> = BTreeMap::new();

    for prim in &scene.primitives {
        match prim {
            SvgPrimitive::Path {
                ops,
                style,
                transform,
            } => {
                let do_fill = style.fill.is_some() && style.eff_fill_alpha() > 0.001;
                let do_stroke = style.stroke.is_some()
                    && style.stroke_width > 0.0
                    && style.eff_stroke_alpha() > 0.001;
                if !do_fill && !do_stroke {
                    continue;
                }
                stream.push_str("q ");
                let fa = style.eff_fill_alpha();
                let sa = style.eff_stroke_alpha();
                if fa < 0.999 || sa < 0.999 {
                    let key = format!(
                        "GS_{}_{}",
                        (fa * 100.0).round() as u32,
                        (sa * 100.0).round() as u32
                    );
                    gs_states.entry(key.clone()).or_insert((fa, sa));
                    let _ = write!(stream, "/{key} gs ");
                }
                if let Some((r, g, b)) = style.fill {
                    let _ = write!(
                        stream,
                        "{:.4} {:.4} {:.4} rg ",
                        f64::from(r) / 255.0,
                        f64::from(g) / 255.0,
                        f64::from(b) / 255.0
                    );
                }
                if let Some((r, g, b)) = style.stroke {
                    let sw = (style.stroke_width * transform.avg_scale()).max(0.1);
                    let _ = write!(
                        stream,
                        "{sw:.3} w {:.4} {:.4} {:.4} RG ",
                        f64::from(r) / 255.0,
                        f64::from(g) / 255.0,
                        f64::from(b) / 255.0
                    );
                    if !style.stroke_dasharray.is_empty() {
                        let scale = transform.avg_scale();
                        let ds: Vec<String> = style
                            .stroke_dasharray
                            .iter()
                            .map(|d| format!("{:.2}", (d * scale).max(0.2)))
                            .collect();
                        let _ = write!(stream, "[{}] 0 d ", ds.join(" "));
                    }
                }
                for op in ops {
                    match *op {
                        PathOp::MoveTo(x, y) => {
                            let (px, py) = transform.apply(x, y);
                            if !px.is_finite() || !py.is_finite() {
                                return Err(HeyHoError::InvalidFormat(
                                    "non-finite transformed SVG coordinate".into(),
                                ));
                            }
                            let _ = write!(stream, "{px:.3} {:.3} m ", h - py);
                        }
                        PathOp::LineTo(x, y) => {
                            let (px, py) = transform.apply(x, y);
                            if !px.is_finite() || !py.is_finite() {
                                return Err(HeyHoError::InvalidFormat(
                                    "non-finite transformed SVG coordinate".into(),
                                ));
                            }
                            let _ = write!(stream, "{px:.3} {:.3} l ", h - py);
                        }
                        PathOp::CubicTo(x1, y1, x2, y2, x3, y3) => {
                            let (p1x, p1y) = transform.apply(x1, y1);
                            let (p2x, p2y) = transform.apply(x2, y2);
                            let (p3x, p3y) = transform.apply(x3, y3);
                            if ![p1x, p1y, p2x, p2y, p3x, p3y].iter().all(|v| v.is_finite()) {
                                return Err(HeyHoError::InvalidFormat(
                                    "non-finite transformed SVG cubic coordinate".into(),
                                ));
                            }
                            let _ = write!(
                                stream,
                                "{p1x:.3} {:.3} {p2x:.3} {:.3} {p3x:.3} {:.3} c ",
                                h - p1y,
                                h - p2y,
                                h - p3y
                            );
                        }
                        PathOp::Close => {
                            stream.push_str("h ");
                        }
                    }
                }
                match (do_fill, do_stroke) {
                    (true, true) => stream.push_str("B Q\n"),
                    (true, false) => stream.push_str("f Q\n"),
                    (false, true) => stream.push_str("S Q\n"),
                    (false, false) => stream.push_str("n Q\n"),
                }
            }
            SvgPrimitive::Text {
                x,
                y,
                content,
                style,
                transform,
            } => {
                let Some((r, g, b)) = style.fill else {
                    continue;
                };
                let fa = style.eff_fill_alpha();
                if fa <= 0.001 || content.is_empty() {
                    continue;
                }
                let font = style.pdf_font();
                let local_w = measure_svg_rich_width(content, font, style.font_size);
                let anchor_x = match style.text_anchor {
                    SvgTextAnchor::Start => *x,
                    SvgTextAnchor::Middle => *x - local_w * 0.5,
                    SvgTextAnchor::End => *x - local_w,
                };
                let (te, py) = transform.apply(anchor_x, *y);
                let tf = h - py;
                let scale = transform.avg_scale();
                let eff_size = (style.font_size * scale).max(1.0);
                let inv = 1.0 / scale;
                let ta = transform.a * inv;
                let tb = -transform.b * inv;
                let tc = -transform.c * inv;
                let td = transform.d * inv;
                if ![te, tf, eff_size, ta, tb, tc, td]
                    .iter()
                    .all(|v| v.is_finite())
                {
                    return Err(HeyHoError::InvalidFormat(
                        "non-finite transformed SVG text matrix".into(),
                    ));
                }

                stream.push_str("q ");
                if fa < 0.999 {
                    let key = format!("GS_{}_100", (fa * 100.0).round() as u32);
                    gs_states.entry(key.clone()).or_insert((fa, 1.0));
                    let _ = write!(stream, "/{key} gs ");
                }
                let _ = write!(
                    stream,
                    "BT {:.4} {:.4} {:.4} rg {} {eff_size:.2} Tf {ta:.5} {tb:.5} {tc:.5} {td:.5} {te:.2} {tf:.2} Tm ",
                    f64::from(r) / 255.0,
                    f64::from(g) / 255.0,
                    f64::from(b) / 255.0,
                    font.resource_name(),
                );
                emit_pdf_svg_rich_text_ops(&mut stream, content, font, eff_size);
                stream.push_str(" ET Q\n");
            }
        }
    }

    // Serialize single-page PDF 1.4 with Standard-14 Type-1 base fonts incl. /Symbol (0 Type-3 fonts)
    let gs_list: Vec<(String, f64, f64)> = gs_states
        .into_iter()
        .map(|(k, (ca, big_ca))| (k, ca, big_ca))
        .collect();
    let total_objects = 10 + gs_list.len();
    let mut pdf: Vec<u8> = Vec::with_capacity(stream.len() + 2048);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = vec![0usize; total_objects + 1];

    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        2,
        b"<< /Type /Pages /Kids [ 9 0 R ] /Count 1 >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        6,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        7,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Symbol >>",
    );
    write_indirect_obj(
        &mut pdf,
        &mut offsets,
        8,
        b"<< /Creator (Hey-Ho VectorPlot Native PDF 1.4 Engine) /Producer (heyho-formats pure-Rust) >>",
    );

    let extgstate_res = if gs_list.is_empty() {
        String::new()
    } else {
        let mut entries = String::from(" /ExtGState << ");
        for (idx, (k, _, _)) in gs_list.iter().enumerate() {
            let oid = 11 + idx;
            let _ = write!(entries, "/{k} {oid} 0 R ");
        }
        entries.push_str(">>");
        entries
    };
    let page_dict = format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w:.2} {h:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R /F5 7 0 R >>{extgstate_res} /ProcSet [/PDF /Text] >> /Contents 10 0 R >>"
    );
    write_indirect_obj(&mut pdf, &mut offsets, 9, page_dict.as_bytes());

    let stream_bytes = stream.as_bytes();
    let mut stream_obj = Vec::with_capacity(stream_bytes.len() + 64);
    let hdr = format!("<< /Length {} >>\nstream\n", stream_bytes.len());
    stream_obj.extend_from_slice(hdr.as_bytes());
    stream_obj.extend_from_slice(stream_bytes);
    stream_obj.extend_from_slice(b"\nendstream");
    write_indirect_obj(&mut pdf, &mut offsets, 10, &stream_obj);

    for (idx, (_, ca, big_ca)) in gs_list.iter().enumerate() {
        let oid = 11 + idx;
        let dict = format!("<< /Type /ExtGState /ca {ca:.3} /CA {big_ca:.3} >>");
        write_indirect_obj(&mut pdf, &mut offsets, oid, dict.as_bytes());
    }

    let xref_offset = pdf.len();
    let xref_hdr = format!("xref\n0 {}\n", total_objects + 1);
    pdf.extend_from_slice(xref_hdr.as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for &off in offsets.iter().skip(1) {
        let entry = format!("{off:010} 00000 n \n");
        pdf.extend_from_slice(entry.as_bytes());
    }
    let trailer = format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 8 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        total_objects + 1
    );
    pdf.extend_from_slice(trailer.as_bytes());
    Ok(pdf)
}

// ---------------------------------------------------------------------------
// Pure-Rust SVG -> Exact-DPI Lossless RGB PNG Rasterizer (5x7 Bitmap Font)
// ---------------------------------------------------------------------------

struct RgbCanvas {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
}

impl RgbCanvas {
    fn new_white(width: usize, height: usize) -> Self {
        Self {
            width,
            height,
            pixels: vec![255u8; width * height * 3],
        }
    }

    #[inline]
    fn blend_pixel(&mut self, x: i32, y: i32, rgb: (u8, u8, u8), alpha: f64) {
        if x < 0 || y < 0 {
            return;
        }
        let ux = x as usize;
        let uy = y as usize;
        if ux >= self.width || uy >= self.height || alpha <= 0.0 {
            return;
        }
        let idx = (uy * self.width + ux) * 3;
        if alpha >= 0.999 {
            self.pixels[idx] = rgb.0;
            self.pixels[idx + 1] = rgb.1;
            self.pixels[idx + 2] = rgb.2;
        } else {
            let a = alpha.clamp(0.0, 1.0);
            let inv = 1.0 - a;
            self.pixels[idx] = (f64::from(rgb.0) * a + f64::from(self.pixels[idx]) * inv)
                .round()
                .clamp(0.0, 255.0) as u8;
            self.pixels[idx + 1] = (f64::from(rgb.1) * a + f64::from(self.pixels[idx + 1]) * inv)
                .round()
                .clamp(0.0, 255.0) as u8;
            self.pixels[idx + 2] = (f64::from(rgb.2) * a + f64::from(self.pixels[idx + 2]) * inv)
                .round()
                .clamp(0.0, 255.0) as u8;
        }
    }

    fn fill_polygons(&mut self, contours: &[Vec<(f64, f64)>], rgb: (u8, u8, u8), alpha: f64) {
        let mut min_y = f64::INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        for poly in contours {
            for &(_, y) in poly {
                if y < min_y {
                    min_y = y;
                }
                if y > max_y {
                    max_y = y;
                }
            }
        }
        if !min_y.is_finite() || !max_y.is_finite() {
            return;
        }
        let y0 = (min_y.floor() as i32).max(0);
        let y1 = (max_y.ceil() as i32).min(self.height as i32 - 1);
        let mut xs: Vec<f64> = Vec::new();
        for iy in y0..=y1 {
            let sy = f64::from(iy) + 0.5;
            xs.clear();
            for poly in contours {
                let n = poly.len();
                if n < 3 {
                    continue;
                }
                for i in 0..n {
                    let (x1, y1p) = poly[i];
                    let (x2, y2p) = poly[(i + 1) % n];
                    if (y1p <= sy && y2p > sy) || (y2p <= sy && y1p > sy) {
                        let t = (sy - y1p) / (y2p - y1p);
                        xs.push(x1 + t * (x2 - x1));
                    }
                }
            }
            if xs.len() < 2 {
                continue;
            }
            xs.sort_by(f64::total_cmp);
            for pair in xs.chunks_exact(2) {
                let x_start = (pair[0].floor() as i32).max(0);
                let x_end = (pair[1].ceil() as i32).min(self.width as i32 - 1);
                for ix in x_start..=x_end {
                    let cx = f64::from(ix) + 0.5;
                    if cx >= pair[0] && cx <= pair[1] {
                        self.blend_pixel(ix, iy, rgb, alpha);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stroke_segment(
        &mut self,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        width: f64,
        rgb: (u8, u8, u8),
        alpha: f64,
    ) {
        if ![x1, y1, x2, y2, width].iter().all(|v| v.is_finite()) {
            return;
        }
        let half = (width.clamp(0.5, 256.0) * 0.5).max(0.5);
        let pad = half + 1.0;
        let min_x = (x1.min(x2) - pad).floor() as i32;
        let max_x = (x1.max(x2) + pad).ceil() as i32;
        let min_y = (y1.min(y2) - pad).floor() as i32;
        let max_y = (y1.max(y2) + pad).ceil() as i32;
        let x0 = min_x.max(0);
        let x_hi = max_x.min(self.width as i32 - 1);
        let y0 = min_y.max(0);
        let y_hi = max_y.min(self.height as i32 - 1);
        let dx = x2 - x1;
        let dy = y2 - y1;
        let len2 = dx * dx + dy * dy;

        for iy in y0..=y_hi {
            let py = f64::from(iy) + 0.5;
            for ix in x0..=x_hi {
                let px = f64::from(ix) + 0.5;
                let dist = if len2 < 1e-9 {
                    (px - x1).hypot(py - y1)
                } else {
                    let t = (((px - x1) * dx + (py - y1) * dy) / len2).clamp(0.0, 1.0);
                    (px - (x1 + t * dx)).hypot(py - (y1 + t * dy))
                };
                if dist <= half + 0.5 {
                    let cov = (half + 0.5 - dist).clamp(0.0, 1.0);
                    self.blend_pixel(ix, iy, rgb, alpha * cov);
                }
            }
        }
    }

    fn stroke_polyline(
        &mut self,
        pts: &[(f64, f64)],
        closed: bool,
        width: f64,
        dasharray: &[f64],
        rgb: (u8, u8, u8),
        alpha: f64,
    ) {
        if pts.len() < 2 {
            return;
        }
        let mut segs: Vec<((f64, f64), (f64, f64))> = Vec::with_capacity(pts.len());
        for w in pts.windows(2) {
            segs.push((w[0], w[1]));
        }
        if closed && pts.len() >= 3 {
            segs.push((pts[pts.len() - 1], pts[0]));
        }
        if dasharray.is_empty() {
            for (p1, p2) in segs {
                self.stroke_segment(p1.0, p1.1, p2.0, p2.1, width, rgb, alpha);
            }
            return;
        }
        let mut dash_idx = 0usize;
        let mut draw_on = true;
        let mut rem = dasharray[0].max(1.0);
        for (mut p1, p2) in segs {
            if ![p1.0, p1.1, p2.0, p2.1].iter().all(|v| v.is_finite()) {
                continue;
            }
            let mut seg_len = (p2.0 - p1.0).hypot(p2.1 - p1.1);
            let mut steps = 0usize;
            while seg_len > 1e-6 && steps < MAX_DASH_STEPS_PER_SEG {
                steps += 1;
                let step = seg_len.min(rem);
                let frac = step / seg_len;
                let nx = p1.0 + (p2.0 - p1.0) * frac;
                let ny = p1.1 + (p2.1 - p1.1) * frac;
                if draw_on {
                    self.stroke_segment(p1.0, p1.1, nx, ny, width, rgb, alpha);
                }
                p1 = (nx, ny);
                seg_len -= step;
                rem -= step;
                if rem <= 1e-6 {
                    dash_idx = (dash_idx + 1) % dasharray.len();
                    draw_on = !draw_on;
                    rem = dasharray[dash_idx].max(1.0);
                }
            }
        }
    }
}

fn flatten_path_ops(ops: &[PathOp], tf: Affine2D) -> Vec<(Vec<(f64, f64)>, bool)> {
    let mut contours: Vec<(Vec<(f64, f64)>, bool)> = Vec::new();
    let mut cur: Vec<(f64, f64)> = Vec::new();
    let mut last = (0.0f64, 0.0f64);
    for op in ops {
        match *op {
            PathOp::MoveTo(x, y) => {
                if !cur.is_empty() {
                    contours.push((std::mem::take(&mut cur), false));
                }
                let p = tf.apply(x, y);
                cur.push(p);
                last = p;
            }
            PathOp::LineTo(x, y) => {
                let p = tf.apply(x, y);
                if cur.is_empty() {
                    cur.push(last);
                }
                cur.push(p);
                last = p;
            }
            PathOp::CubicTo(x1, y1, x2, y2, x3, y3) => {
                let p0 = last;
                let p1 = tf.apply(x1, y1);
                let p2 = tf.apply(x2, y2);
                let p3 = tf.apply(x3, y3);
                if cur.is_empty() {
                    cur.push(p0);
                }
                let approx_len = (p1.0 - p0.0).hypot(p1.1 - p0.1)
                    + (p2.0 - p1.0).hypot(p2.1 - p1.1)
                    + (p3.0 - p2.0).hypot(p3.1 - p2.1);
                let steps = ((approx_len / 2.5).ceil() as usize).clamp(8, 48);
                for s in 1..=steps {
                    let t = s as f64 / steps as f64;
                    let mt = 1.0 - t;
                    let mt2 = mt * mt;
                    let t2 = t * t;
                    let px = mt2 * mt * p0.0
                        + 3.0 * mt2 * t * p1.0
                        + 3.0 * mt * t2 * p2.0
                        + t2 * t * p3.0;
                    let py = mt2 * mt * p0.1
                        + 3.0 * mt2 * t * p1.1
                        + 3.0 * mt * t2 * p2.1
                        + t2 * t * p3.1;
                    cur.push((px, py));
                }
                last = p3;
            }
            PathOp::Close => {
                if !cur.is_empty() {
                    let start = cur[0];
                    contours.push((std::mem::take(&mut cur), true));
                    last = start;
                }
            }
        }
    }
    if !cur.is_empty() {
        contours.push((cur, false));
    }
    contours
}

/// Smooth proportional sans-serif vector stroke glyph polylines in a normalized
/// coordinate box `x in [0..6], y in [0..10]` (cap height `y = 2..9`, x-height `y = 4.4..9`,
/// baseline `y = 9`, descender `y = 11`). Returns `(advance_units, strokes)`.
fn vector_sans_glyph(b: u8) -> (f64, &'static [&'static [(f64, f64)]]) {
    match b {
        b' ' => (3.2, &[]),
        b'!' => (2.4, &[&[(1.2, 2.0), (1.2, 6.8)], &[(1.2, 8.4), (1.2, 8.9)]]),
        b'"' => (3.4, &[&[(1.1, 2.0), (1.1, 4.0)], &[(2.3, 2.0), (2.3, 4.0)]]),
        b'#' => (
            5.6,
            &[
                &[(1.8, 2.2), (1.2, 8.8)],
                &[(4.2, 2.2), (3.6, 8.8)],
                &[(0.5, 4.4), (5.0, 4.4)],
                &[(0.3, 6.6), (4.8, 6.6)],
            ],
        ),
        b'$' => (
            5.4,
            &[
                &[
                    (4.5, 3.2),
                    (3.6, 2.3),
                    (1.8, 2.3),
                    (0.9, 3.3),
                    (1.2, 4.6),
                    (4.2, 5.8),
                    (4.6, 7.2),
                    (3.6, 8.6),
                    (1.6, 8.6),
                    (0.7, 7.6),
                ],
                &[(2.7, 1.4), (2.7, 9.6)],
            ],
        ),
        b'%' => (
            6.6,
            &[
                &[(5.4, 2.2), (1.2, 8.8)],
                &[
                    (1.4, 2.3),
                    (2.2, 2.8),
                    (2.2, 3.9),
                    (1.4, 4.4),
                    (0.6, 3.9),
                    (0.6, 2.8),
                    (1.4, 2.3),
                ],
                &[
                    (5.2, 6.5),
                    (6.0, 7.0),
                    (6.0, 8.1),
                    (5.2, 8.6),
                    (4.4, 8.1),
                    (4.4, 7.0),
                    (5.2, 6.5),
                ],
            ],
        ),
        b'&' => (
            5.8,
            &[&[
                (5.2, 8.8),
                (1.5, 4.5),
                (1.3, 3.2),
                (2.1, 2.2),
                (3.3, 2.2),
                (4.0, 3.1),
                (3.5, 4.3),
                (1.0, 6.3),
                (0.9, 7.8),
                (2.0, 8.9),
                (3.6, 8.6),
                (5.0, 6.5),
            ]],
        ),
        b'\'' => (2.0, &[&[(1.0, 2.0), (1.0, 3.9)]]),
        b'(' => (
            3.0,
            &[&[(2.3, 1.8), (1.3, 3.4), (0.9, 5.6), (1.3, 7.8), (2.3, 9.5)]],
        ),
        b')' => (
            3.0,
            &[&[(0.7, 1.8), (1.7, 3.4), (2.1, 5.6), (1.7, 7.8), (0.7, 9.5)]],
        ),
        b'*' => (
            4.4,
            &[
                &[(2.2, 2.4), (2.2, 5.8)],
                &[(0.7, 3.3), (3.7, 4.9)],
                &[(3.7, 3.3), (0.7, 4.9)],
            ],
        ),
        b'+' => (5.2, &[&[(2.6, 3.3), (2.6, 7.7)], &[(0.5, 5.5), (4.7, 5.5)]]),
        b',' => (2.4, &[&[(1.3, 8.2), (1.2, 9.2), (0.7, 10.1)]]),
        b'-' => (3.8, &[&[(0.6, 5.8), (3.2, 5.8)]]),
        b'.' => (2.4, &[&[(1.2, 8.5), (1.2, 8.9)]]),
        b'/' => (3.6, &[&[(3.1, 2.0), (0.5, 9.2)]]),
        b'0' => (
            5.4,
            &[&[
                (2.7, 2.1),
                (4.1, 2.6),
                (4.7, 4.2),
                (4.7, 6.8),
                (4.1, 8.4),
                (2.7, 8.9),
                (1.3, 8.4),
                (0.7, 6.8),
                (0.7, 4.2),
                (1.3, 2.6),
                (2.7, 2.1),
            ]],
        ),
        b'1' => (
            5.0,
            &[
                &[(1.3, 3.6), (2.7, 2.1), (2.7, 8.9)],
                &[(1.3, 8.9), (4.1, 8.9)],
            ],
        ),
        b'2' => (
            5.4,
            &[&[
                (0.9, 3.5),
                (1.7, 2.2),
                (3.5, 2.2),
                (4.5, 3.2),
                (4.4, 4.7),
                (0.8, 8.9),
                (4.7, 8.9),
            ]],
        ),
        b'3' => (
            5.4,
            &[
                &[
                    (0.9, 3.1),
                    (1.9, 2.1),
                    (3.6, 2.2),
                    (4.5, 3.3),
                    (4.3, 4.6),
                    (3.1, 5.3),
                    (2.1, 5.3),
                ],
                &[
                    (3.1, 5.3),
                    (4.4, 6.0),
                    (4.7, 7.3),
                    (3.8, 8.7),
                    (1.8, 8.9),
                    (0.8, 7.9),
                ],
            ],
        ),
        b'4' => (5.4, &[&[(3.8, 8.9), (3.8, 2.1), (0.6, 6.7), (4.9, 6.7)]]),
        b'5' => (
            5.4,
            &[&[
                (4.4, 2.1),
                (1.2, 2.1),
                (0.9, 5.2),
                (2.1, 4.6),
                (3.7, 4.8),
                (4.6, 6.0),
                (4.6, 7.5),
                (3.6, 8.8),
                (1.8, 8.9),
                (0.8, 7.9),
            ]],
        ),
        b'6' => (
            5.4,
            &[&[
                (4.4, 3.0),
                (3.4, 2.1),
                (1.9, 2.2),
                (0.9, 3.6),
                (0.7, 6.5),
                (1.4, 8.4),
                (2.8, 8.9),
                (4.2, 8.3),
                (4.7, 6.9),
                (4.2, 5.4),
                (2.7, 4.9),
                (1.3, 5.4),
                (0.7, 6.5),
            ]],
        ),
        b'7' => (5.4, &[&[(0.7, 2.1), (4.7, 2.1), (2.0, 8.9)]]),
        b'8' => (
            5.4,
            &[&[
                (2.7, 5.3),
                (1.4, 4.7),
                (0.9, 3.5),
                (1.5, 2.3),
                (2.7, 2.1),
                (3.9, 2.3),
                (4.5, 3.5),
                (4.0, 4.7),
                (2.7, 5.3),
                (1.2, 6.0),
                (0.7, 7.3),
                (1.4, 8.6),
                (2.7, 8.9),
                (4.0, 8.6),
                (4.7, 7.3),
                (4.2, 6.0),
                (2.7, 5.3),
            ]],
        ),
        b'9' => (
            5.4,
            &[&[
                (4.7, 4.6),
                (4.0, 5.8),
                (2.6, 6.2),
                (1.2, 5.6),
                (0.7, 4.2),
                (1.2, 2.6),
                (2.6, 2.1),
                (4.1, 2.7),
                (4.7, 4.6),
                (4.6, 7.1),
                (3.7, 8.6),
                (2.1, 8.9),
                (1.0, 8.2),
            ]],
        ),
        b':' => (2.4, &[&[(1.2, 4.8), (1.2, 5.1)], &[(1.2, 8.5), (1.2, 8.9)]]),
        b';' => (
            2.4,
            &[
                &[(1.2, 4.8), (1.2, 5.1)],
                &[(1.3, 8.3), (1.2, 9.2), (0.7, 10.1)],
            ],
        ),
        b'<' => (5.2, &[&[(4.5, 3.4), (0.7, 5.5), (4.5, 7.6)]]),
        b'=' => (5.2, &[&[(0.6, 4.6), (4.6, 4.6)], &[(0.6, 6.5), (4.6, 6.5)]]),
        b'>' => (5.2, &[&[(0.7, 3.4), (4.5, 5.5), (0.7, 7.6)]]),
        b'?' => (
            5.0,
            &[
                &[
                    (0.9, 3.5),
                    (1.6, 2.2),
                    (3.3, 2.2),
                    (4.2, 3.2),
                    (4.1, 4.4),
                    (2.6, 5.6),
                    (2.5, 6.8),
                ],
                &[(2.5, 8.5), (2.5, 8.9)],
            ],
        ),
        b'@' => (
            7.2,
            &[
                &[
                    (4.7, 6.7),
                    (4.7, 4.2),
                    (3.7, 3.6),
                    (2.5, 4.2),
                    (2.2, 5.7),
                    (2.7, 6.9),
                    (3.9, 6.9),
                    (4.7, 5.9),
                ],
                &[
                    (4.7, 6.5),
                    (5.5, 7.0),
                    (6.3, 6.2),
                    (6.4, 4.2),
                    (5.5, 2.5),
                    (3.6, 2.0),
                    (1.7, 2.7),
                    (0.8, 4.7),
                    (1.1, 7.1),
                    (2.4, 8.6),
                    (4.6, 8.8),
                    (6.0, 8.2),
                ],
            ],
        ),
        b'A' => (
            6.0,
            &[
                &[(0.5, 8.9), (3.0, 2.0), (5.5, 8.9)],
                &[(1.4, 6.5), (4.6, 6.5)],
            ],
        ),
        b'B' => (
            5.8,
            &[
                &[
                    (0.9, 8.9),
                    (0.9, 2.1),
                    (3.5, 2.1),
                    (4.6, 2.7),
                    (4.7, 3.9),
                    (3.9, 5.0),
                    (0.9, 5.2),
                ],
                &[
                    (3.7, 5.2),
                    (4.9, 5.9),
                    (5.0, 7.4),
                    (4.1, 8.7),
                    (2.9, 8.9),
                    (0.9, 8.9),
                ],
            ],
        ),
        b'C' => (
            6.0,
            &[&[
                (5.3, 3.4),
                (4.3, 2.2),
                (2.6, 2.1),
                (1.3, 2.9),
                (0.7, 4.7),
                (0.7, 6.4),
                (1.3, 8.1),
                (2.6, 8.9),
                (4.3, 8.8),
                (5.3, 7.6),
            ]],
        ),
        b'D' => (
            6.0,
            &[&[
                (0.9, 8.9),
                (0.9, 2.1),
                (3.1, 2.1),
                (4.5, 2.8),
                (5.2, 4.5),
                (5.2, 6.5),
                (4.5, 8.2),
                (3.1, 8.9),
                (0.9, 8.9),
            ]],
        ),
        b'E' => (
            5.5,
            &[
                &[(4.8, 2.1), (0.9, 2.1), (0.9, 8.9), (4.9, 8.9)],
                &[(0.9, 5.3), (4.3, 5.3)],
            ],
        ),
        b'F' => (
            5.2,
            &[
                &[(4.6, 2.1), (0.9, 2.1), (0.9, 8.9)],
                &[(0.9, 5.3), (4.1, 5.3)],
            ],
        ),
        b'G' => (
            6.2,
            &[&[
                (5.4, 3.3),
                (4.4, 2.2),
                (2.7, 2.1),
                (1.3, 2.9),
                (0.7, 4.7),
                (0.7, 6.5),
                (1.4, 8.2),
                (2.8, 8.9),
                (4.5, 8.6),
                (5.4, 7.5),
                (5.4, 5.7),
                (3.3, 5.7),
            ]],
        ),
        b'H' => (
            6.0,
            &[
                &[(0.9, 2.1), (0.9, 8.9)],
                &[(5.1, 2.1), (5.1, 8.9)],
                &[(0.9, 5.4), (5.1, 5.4)],
            ],
        ),
        b'I' => (2.6, &[&[(1.3, 2.1), (1.3, 8.9)]]),
        b'J' => (
            4.6,
            &[&[
                (3.7, 2.1),
                (3.7, 7.2),
                (3.1, 8.5),
                (1.9, 8.9),
                (0.8, 8.3),
                (0.6, 7.2),
            ]],
        ),
        b'K' => (
            5.8,
            &[
                &[(0.9, 2.1), (0.9, 8.9)],
                &[(5.0, 2.1), (0.9, 6.1)],
                &[(2.2, 4.9), (5.2, 8.9)],
            ],
        ),
        b'L' => (5.0, &[&[(0.9, 2.1), (0.9, 8.9), (4.6, 8.9)]]),
        b'M' => (
            7.2,
            &[&[(0.9, 8.9), (0.9, 2.1), (3.6, 8.2), (6.3, 2.1), (6.3, 8.9)]],
        ),
        b'N' => (6.0, &[&[(0.9, 8.9), (0.9, 2.1), (5.1, 8.9), (5.1, 2.1)]]),
        b'O' => (
            6.4,
            &[&[
                (3.2, 2.1),
                (4.7, 2.7),
                (5.5, 4.4),
                (5.5, 6.6),
                (4.7, 8.3),
                (3.2, 8.9),
                (1.7, 8.3),
                (0.9, 6.6),
                (0.9, 4.4),
                (1.7, 2.7),
                (3.2, 2.1),
            ]],
        ),
        b'P' => (
            5.6,
            &[&[
                (0.9, 8.9),
                (0.9, 2.1),
                (3.6, 2.1),
                (4.7, 2.8),
                (4.9, 4.0),
                (4.5, 5.1),
                (3.5, 5.6),
                (0.9, 5.6),
            ]],
        ),
        b'Q' => (
            6.4,
            &[
                &[
                    (3.2, 2.1),
                    (4.7, 2.7),
                    (5.5, 4.4),
                    (5.5, 6.6),
                    (4.7, 8.3),
                    (3.2, 8.9),
                    (1.7, 8.3),
                    (0.9, 6.6),
                    (0.9, 4.4),
                    (1.7, 2.7),
                    (3.2, 2.1),
                ],
                &[(3.7, 7.1), (5.7, 9.3)],
            ],
        ),
        b'R' => (
            5.8,
            &[
                &[
                    (0.9, 8.9),
                    (0.9, 2.1),
                    (3.6, 2.1),
                    (4.7, 2.8),
                    (4.9, 4.0),
                    (4.5, 5.0),
                    (3.5, 5.5),
                    (0.9, 5.5),
                ],
                &[(3.2, 5.5), (5.1, 8.9)],
            ],
        ),
        b'S' => (
            5.6,
            &[&[
                (4.8, 3.2),
                (3.9, 2.2),
                (2.2, 2.1),
                (1.1, 2.8),
                (0.9, 3.9),
                (1.6, 4.9),
                (3.9, 5.6),
                (4.9, 6.5),
                (4.9, 7.9),
                (3.8, 8.8),
                (2.0, 8.9),
                (0.8, 7.9),
            ]],
        ),
        b'T' => (5.4, &[&[(0.4, 2.1), (5.0, 2.1)], &[(2.7, 2.1), (2.7, 8.9)]]),
        b'U' => (
            6.0,
            &[&[
                (0.9, 2.1),
                (0.9, 6.8),
                (1.6, 8.4),
                (3.0, 8.9),
                (4.4, 8.4),
                (5.1, 6.8),
                (5.1, 2.1),
            ]],
        ),
        b'V' => (5.8, &[&[(0.6, 2.1), (2.9, 8.9), (5.2, 2.1)]]),
        b'W' => (
            7.8,
            &[&[(0.5, 2.1), (2.1, 8.9), (3.9, 3.2), (5.7, 8.9), (7.3, 2.1)]],
        ),
        b'X' => (5.6, &[&[(0.7, 2.1), (4.9, 8.9)], &[(4.9, 2.1), (0.7, 8.9)]]),
        b'Y' => (
            5.6,
            &[
                &[(0.6, 2.1), (2.8, 5.6), (5.0, 2.1)],
                &[(2.8, 5.6), (2.8, 8.9)],
            ],
        ),
        b'Z' => (5.4, &[&[(0.7, 2.1), (4.7, 2.1), (0.7, 8.9), (4.8, 8.9)]]),
        b'[' => (3.0, &[&[(2.3, 1.9), (1.0, 1.9), (1.0, 9.5), (2.3, 9.5)]]),
        b'\\' => (3.6, &[&[(0.5, 2.0), (3.1, 9.2)]]),
        b']' => (3.0, &[&[(0.7, 1.9), (2.0, 1.9), (2.0, 9.5), (0.7, 9.5)]]),
        b'^' => (4.4, &[&[(0.7, 4.6), (2.2, 2.1), (3.7, 4.6)]]),
        b'_' => (5.0, &[&[(0.4, 9.6), (4.6, 9.6)]]),
        b'`' => (2.6, &[&[(0.8, 2.1), (1.8, 3.4)]]),
        b'a' => (
            5.0,
            &[
                &[(0.9, 5.1), (1.8, 4.3), (3.3, 4.3), (4.1, 5.0), (4.2, 8.9)],
                &[
                    (4.2, 6.3),
                    (1.7, 6.4),
                    (0.8, 7.1),
                    (0.9, 8.3),
                    (2.0, 8.9),
                    (3.4, 8.7),
                    (4.2, 7.8),
                ],
            ],
        ),
        b'b' => (
            5.2,
            &[
                &[(0.9, 2.0), (0.9, 8.9)],
                &[
                    (0.9, 5.4),
                    (1.8, 4.4),
                    (3.2, 4.3),
                    (4.2, 5.2),
                    (4.4, 6.6),
                    (4.2, 8.1),
                    (3.2, 8.9),
                    (1.8, 8.8),
                    (0.9, 7.8),
                ],
            ],
        ),
        b'c' => (
            4.8,
            &[&[
                (4.2, 5.3),
                (3.4, 4.4),
                (2.1, 4.3),
                (1.0, 5.2),
                (0.8, 6.6),
                (1.0, 8.1),
                (2.1, 8.9),
                (3.4, 8.8),
                (4.2, 7.9),
            ]],
        ),
        b'd' => (
            5.2,
            &[
                &[(4.3, 2.0), (4.3, 8.9)],
                &[
                    (4.3, 5.4),
                    (3.4, 4.4),
                    (2.0, 4.3),
                    (1.0, 5.2),
                    (0.8, 6.6),
                    (1.0, 8.1),
                    (2.0, 8.9),
                    (3.4, 8.8),
                    (4.3, 7.8),
                ],
            ],
        ),
        b'e' => (
            5.0,
            &[&[
                (0.8, 6.4),
                (4.3, 6.4),
                (4.2, 5.2),
                (3.4, 4.4),
                (2.1, 4.3),
                (1.1, 5.1),
                (0.8, 6.5),
                (1.1, 8.1),
                (2.3, 8.9),
                (3.6, 8.8),
                (4.2, 8.1),
            ]],
        ),
        b'f' => (
            3.2,
            &[
                &[(2.8, 2.1), (1.9, 2.1), (1.4, 2.8), (1.4, 8.9)],
                &[(0.4, 4.4), (2.7, 4.4)],
            ],
        ),
        b'g' => (
            5.2,
            &[
                &[
                    (4.3, 4.4),
                    (4.3, 9.6),
                    (3.6, 10.7),
                    (2.2, 11.0),
                    (1.1, 10.5),
                ],
                &[
                    (4.3, 5.4),
                    (3.4, 4.4),
                    (2.0, 4.3),
                    (1.0, 5.2),
                    (0.8, 6.6),
                    (1.0, 8.0),
                    (2.0, 8.8),
                    (3.4, 8.7),
                    (4.3, 7.7),
                ],
            ],
        ),
        b'h' => (
            5.0,
            &[
                &[(0.9, 2.0), (0.9, 8.9)],
                &[(0.9, 5.4), (1.8, 4.4), (3.2, 4.4), (4.1, 5.2), (4.1, 8.9)],
            ],
        ),
        b'i' => (2.2, &[&[(1.1, 4.4), (1.1, 8.9)], &[(1.1, 2.5), (1.1, 2.9)]]),
        b'j' => (
            2.4,
            &[
                &[(1.4, 4.4), (1.4, 9.8), (1.0, 10.8), (0.3, 10.9)],
                &[(1.4, 2.5), (1.4, 2.9)],
            ],
        ),
        b'k' => (
            4.8,
            &[
                &[(0.9, 2.0), (0.9, 8.9)],
                &[(4.1, 4.4), (0.9, 7.1)],
                &[(2.0, 6.2), (4.3, 8.9)],
            ],
        ),
        b'l' => (2.2, &[&[(1.1, 2.0), (1.1, 8.9)]]),
        b'm' => (
            7.4,
            &[
                &[(0.9, 4.4), (0.9, 8.9)],
                &[(0.9, 5.3), (1.7, 4.4), (2.9, 4.4), (3.7, 5.2), (3.7, 8.9)],
                &[(3.7, 5.3), (4.5, 4.4), (5.7, 4.4), (6.5, 5.2), (6.5, 8.9)],
            ],
        ),
        b'n' => (
            5.0,
            &[
                &[(0.9, 4.4), (0.9, 8.9)],
                &[(0.9, 5.4), (1.8, 4.4), (3.2, 4.4), (4.1, 5.2), (4.1, 8.9)],
            ],
        ),
        b'o' => (
            5.2,
            &[&[
                (2.6, 4.3),
                (3.9, 4.9),
                (4.4, 6.6),
                (3.9, 8.3),
                (2.6, 8.9),
                (1.3, 8.3),
                (0.8, 6.6),
                (1.3, 4.9),
                (2.6, 4.3),
            ]],
        ),
        b'p' => (
            5.2,
            &[
                &[(0.9, 4.4), (0.9, 11.0)],
                &[
                    (0.9, 5.4),
                    (1.8, 4.4),
                    (3.2, 4.3),
                    (4.2, 5.2),
                    (4.4, 6.6),
                    (4.2, 8.1),
                    (3.2, 8.9),
                    (1.8, 8.8),
                    (0.9, 7.8),
                ],
            ],
        ),
        b'q' => (
            5.2,
            &[
                &[(4.3, 4.4), (4.3, 11.0)],
                &[
                    (4.3, 5.4),
                    (3.4, 4.4),
                    (2.0, 4.3),
                    (1.0, 5.2),
                    (0.8, 6.6),
                    (1.0, 8.1),
                    (2.0, 8.9),
                    (3.4, 8.8),
                    (4.3, 7.8),
                ],
            ],
        ),
        b'r' => (
            3.4,
            &[
                &[(0.9, 4.4), (0.9, 8.9)],
                &[(0.9, 5.7), (1.7, 4.5), (2.9, 4.4)],
            ],
        ),
        b's' => (
            4.6,
            &[&[
                (4.0, 5.2),
                (3.2, 4.4),
                (1.7, 4.4),
                (0.9, 5.1),
                (1.1, 6.0),
                (3.6, 6.7),
                (4.1, 7.5),
                (3.7, 8.6),
                (2.3, 8.9),
                (1.0, 8.6),
                (0.6, 7.9),
            ]],
        ),
        b't' => (
            3.2,
            &[
                &[(1.4, 2.7), (1.4, 8.0), (1.9, 8.8), (2.8, 8.8)],
                &[(0.4, 4.4), (2.7, 4.4)],
            ],
        ),
        b'u' => (
            5.0,
            &[
                &[(0.9, 4.4), (0.9, 7.7), (1.6, 8.8), (3.0, 8.8), (4.1, 7.8)],
                &[(4.1, 4.4), (4.1, 8.9)],
            ],
        ),
        b'v' => (4.8, &[&[(0.6, 4.4), (2.4, 8.9), (4.2, 4.4)]]),
        b'w' => (
            6.8,
            &[&[(0.5, 4.4), (1.8, 8.9), (3.4, 4.9), (5.0, 8.9), (6.3, 4.4)]],
        ),
        b'x' => (4.8, &[&[(0.7, 4.4), (4.1, 8.9)], &[(4.1, 4.4), (0.7, 8.9)]]),
        b'y' => (
            4.8,
            &[
                &[(0.6, 4.4), (2.4, 8.8)],
                &[(4.2, 4.4), (1.9, 10.4), (1.2, 11.0), (0.6, 11.0)],
            ],
        ),
        b'z' => (4.6, &[&[(0.7, 4.4), (3.9, 4.4), (0.7, 8.9), (4.0, 8.9)]]),
        b'{' => (
            3.4,
            &[&[
                (2.7, 1.9),
                (1.9, 2.3),
                (1.7, 4.8),
                (0.8, 5.6),
                (1.7, 6.4),
                (1.9, 8.9),
                (2.7, 9.4),
            ]],
        ),
        b'|' => (2.4, &[&[(1.2, 1.8), (1.2, 9.6)]]),
        b'}' => (
            3.4,
            &[&[
                (0.7, 1.9),
                (1.5, 2.3),
                (1.7, 4.8),
                (2.6, 5.6),
                (1.7, 6.4),
                (1.5, 8.9),
                (0.7, 9.4),
            ]],
        ),
        b'~' => (5.2, &[&[(0.6, 5.9), (1.7, 4.9), (3.5, 6.2), (4.6, 5.2)]]),
        _ => (
            4.8,
            &[&[(0.8, 2.2), (4.0, 2.2), (4.0, 8.8), (0.8, 8.8), (0.8, 2.2)]],
        ),
    }
}

type StrokeGlyph = (f64, &'static [&'static [(f64, f64)]]);

/// Stroke-vector outlines for mathematical, Greek, and typographic Unicode glyphs so the pure-Rust
/// 600-DPI PNG rasterizer renders crisp publication math typography matching the SVG & Type-1 PDF.
fn vector_unicode_glyph(ch: char) -> Option<StrokeGlyph> {
    match ch {
        '\u{2265}' => Some((
            5.4,
            &[
                &[(0.8, 2.8), (4.6, 5.0), (0.8, 7.2)],
                &[(0.8, 8.6), (4.6, 8.6)],
            ],
        )),
        '\u{2264}' => Some((
            5.4,
            &[
                &[(4.6, 2.8), (0.8, 5.0), (4.6, 7.2)],
                &[(0.8, 8.6), (4.6, 8.6)],
            ],
        )),
        '\u{2260}' => Some((
            5.4,
            &[
                &[(0.8, 4.4), (4.6, 4.4)],
                &[(0.8, 6.8), (4.6, 6.8)],
                &[(4.0, 2.4), (1.4, 8.8)],
            ],
        )),
        '\u{2248}' => Some((
            5.4,
            &[
                &[(0.7, 4.6), (1.8, 3.6), (3.6, 5.0), (4.7, 4.0)],
                &[(0.7, 7.0), (1.8, 6.0), (3.6, 7.4), (4.7, 6.4)],
            ],
        )),
        '\u{2192}' | '\u{27F6}' => Some((
            7.0,
            &[
                &[(0.7, 5.7), (6.1, 5.7)],
                &[(4.2, 3.8), (6.2, 5.7), (4.2, 7.6)],
            ],
        )),
        '\u{2190}' | '\u{27F5}' => Some((
            7.0,
            &[
                &[(0.9, 5.7), (6.3, 5.7)],
                &[(2.8, 3.8), (0.8, 5.7), (2.8, 7.6)],
            ],
        )),
        '\u{2194}' | '\u{27F7}' => Some((
            7.6,
            &[
                &[(0.9, 5.7), (6.7, 5.7)],
                &[(2.6, 4.0), (0.8, 5.7), (2.6, 7.4)],
                &[(5.0, 4.0), (6.8, 5.7), (5.0, 7.4)],
            ],
        )),
        '\u{00B1}' => Some((
            5.4,
            &[
                &[(0.9, 4.8), (4.5, 4.8)],
                &[(2.7, 2.8), (2.7, 6.8)],
                &[(0.9, 8.4), (4.5, 8.4)],
            ],
        )),
        '\u{00D7}' => Some((5.0, &[&[(1.0, 3.8), (4.0, 7.6)], &[(4.0, 3.8), (1.0, 7.6)]])),
        '\u{2212}' => Some((5.2, &[&[(0.8, 5.7), (4.4, 5.7)]])),
        '\u{2013}' => Some((5.2, &[&[(0.7, 5.7), (4.5, 5.7)]])),
        '\u{2014}' => Some((7.2, &[&[(0.6, 5.7), (6.6, 5.7)]])),
        '\u{0394}' => Some((6.0, &[&[(3.0, 2.1), (0.7, 8.9), (5.3, 8.9), (3.0, 2.1)]])),
        '\u{03B2}' => Some((
            5.2,
            &[
                &[
                    (1.1, 10.7),
                    (1.1, 3.1),
                    (2.0, 2.1),
                    (3.4, 2.1),
                    (4.1, 2.9),
                    (4.0, 4.1),
                    (3.0, 4.9),
                    (1.7, 5.1),
                ],
                &[
                    (3.0, 4.9),
                    (4.2, 5.7),
                    (4.4, 7.2),
                    (3.6, 8.6),
                    (2.2, 8.9),
                    (1.1, 8.2),
                ],
            ],
        )),
        '\u{03A9}' => Some((
            6.4,
            &[&[
                (0.6, 8.9),
                (2.2, 8.9),
                (1.3, 7.4),
                (1.0, 5.4),
                (1.5, 3.3),
                (2.5, 2.2),
                (3.9, 2.2),
                (4.9, 3.3),
                (5.4, 5.4),
                (5.1, 7.4),
                (4.2, 8.9),
                (5.8, 8.9),
            ]],
        )),
        '\u{03C6}' | '\u{03D5}' => Some((
            5.6,
            &[
                &[
                    (2.8, 4.2),
                    (1.5, 4.6),
                    (0.9, 6.0),
                    (1.1, 7.6),
                    (2.1, 8.8),
                    (3.5, 8.8),
                    (4.5, 7.6),
                    (4.7, 6.0),
                    (4.1, 4.6),
                    (2.8, 4.2),
                ],
                &[(3.2, 2.4), (2.4, 10.8)],
            ],
        )),
        '\u{03B1}' => Some((
            5.4,
            &[&[
                (4.4, 4.5),
                (3.4, 7.8),
                (2.4, 8.9),
                (1.4, 8.7),
                (0.8, 7.5),
                (0.9, 5.8),
                (1.6, 4.6),
                (2.7, 4.5),
                (3.6, 5.7),
                (4.2, 8.3),
                (4.8, 8.9),
            ]],
        )),
        '\u{03BC}' => Some((
            5.4,
            &[
                &[(1.1, 4.4), (1.1, 10.9)],
                &[(1.1, 7.6), (1.8, 8.8), (3.1, 8.8), (4.1, 7.6)],
                &[(4.1, 4.4), (4.1, 8.5), (4.7, 8.9)],
            ],
        )),
        '\u{03C3}' => Some((
            5.6,
            &[&[
                (4.9, 4.4),
                (2.3, 4.4),
                (1.1, 5.3),
                (0.9, 6.8),
                (1.4, 8.3),
                (2.5, 8.9),
                (3.7, 8.4),
                (4.2, 7.0),
                (3.9, 5.4),
                (2.9, 4.4),
            ]],
        )),
        '\u{03B3}' => Some((
            5.0,
            &[
                &[(0.7, 4.4), (2.4, 8.6), (2.4, 10.8)],
                &[(4.3, 4.4), (2.4, 8.6)],
            ],
        )),
        '\u{03C0}' => Some((
            5.6,
            &[
                &[(0.6, 4.5), (5.0, 4.5)],
                &[(1.7, 4.5), (1.5, 8.9)],
                &[(3.9, 4.5), (3.9, 8.4), (4.5, 8.9)],
            ],
        )),
        '\u{03BB}' => Some((
            5.2,
            &[
                &[(1.2, 2.1), (2.0, 2.1), (4.3, 8.9)],
                &[(2.9, 5.2), (0.9, 8.9)],
            ],
        )),
        '\u{2229}' => Some((
            5.2,
            &[&[
                (1.0, 8.8),
                (1.0, 4.8),
                (1.6, 3.4),
                (2.6, 2.9),
                (3.6, 3.4),
                (4.2, 4.8),
                (4.2, 8.8),
            ]],
        )),
        '\u{222A}' => Some((
            5.2,
            &[&[
                (1.0, 2.9),
                (1.0, 6.9),
                (1.6, 8.3),
                (2.6, 8.8),
                (3.6, 8.3),
                (4.2, 6.9),
                (4.2, 2.9),
            ]],
        )),
        '\u{2208}' => Some((
            5.0,
            &[
                &[
                    (4.2, 3.2),
                    (2.2, 3.2),
                    (1.0, 4.4),
                    (0.9, 5.9),
                    (1.2, 7.5),
                    (2.2, 8.5),
                    (4.2, 8.5),
                ],
                &[(1.0, 5.9), (4.0, 5.9)],
            ],
        )),
        '\u{221E}' => Some((
            6.8,
            &[&[
                (3.4, 5.7),
                (2.4, 4.3),
                (1.2, 4.4),
                (0.7, 5.7),
                (1.2, 7.0),
                (2.4, 7.1),
                (3.4, 5.7),
                (4.4, 4.3),
                (5.6, 4.4),
                (6.1, 5.7),
                (5.6, 7.0),
                (4.4, 7.1),
                (3.4, 5.7),
            ]],
        )),
        '\u{2020}' => Some((4.4, &[&[(2.2, 2.0), (2.2, 9.4)], &[(0.8, 4.2), (3.6, 4.2)]])),
        '\u{2021}' => Some((
            4.4,
            &[
                &[(2.2, 2.0), (2.2, 9.4)],
                &[(0.8, 4.0), (3.6, 4.0)],
                &[(0.8, 6.8), (3.6, 6.8)],
            ],
        )),
        '\u{25C6}' => Some((
            5.8,
            &[
                &[(2.9, 2.6), (5.0, 5.6), (2.9, 8.6), (0.8, 5.6), (2.9, 2.6)],
                &[(2.9, 3.8), (4.1, 5.6), (2.9, 7.4), (1.7, 5.6), (2.9, 3.8)],
                &[(2.9, 4.8), (3.4, 5.6), (2.9, 6.4), (2.4, 5.6), (2.9, 4.8)],
            ],
        )),
        '\u{00B0}' => Some((
            3.6,
            &[&[
                (1.8, 2.2),
                (2.6, 2.7),
                (2.6, 3.7),
                (1.8, 4.2),
                (1.0, 3.7),
                (1.0, 2.7),
                (1.8, 2.2),
            ]],
        )),
        '\u{00B7}' | '\u{22C5}' => Some((2.8, &[&[(1.4, 5.6)]])),
        '\u{2018}' | '\u{2019}' => Some((2.2, &[&[(1.1, 2.2), (1.1, 3.8)]])),
        _ => None,
    }
}

fn rasterize_svg_text(
    canvas: &mut RgbCanvas,
    x: f64,
    y: f64,
    content: &str,
    style: &SvgStyle,
    tf: Affine2D,
) {
    let Some(rgb) = style.fill else {
        return;
    };
    let alpha = style.eff_fill_alpha();
    if alpha <= 0.001 || content.is_empty() {
        return;
    }

    // Decompose into positioned glyph strokes supporting native Unicode math/Greek & super/subscripts.
    struct RasterGlyph {
        adv: f64,
        scale: f64,
        dy_units: f64,
        strokes: &'static [&'static [(f64, f64)]],
    }
    let mut glyphs: Vec<RasterGlyph> = Vec::with_capacity(content.len());
    for ch in content.chars() {
        if let Some((is_sup, base_ch)) = unicode_sup_sub_ascii(ch) {
            let (adv, strokes) = vector_sans_glyph(base_ch as u8);
            let sc = 0.70;
            let dy = if is_sup { -2.7 } else { 2.3 };
            glyphs.push(RasterGlyph {
                adv: adv * sc,
                scale: sc,
                dy_units: dy,
                strokes,
            });
        } else if let Some((adv, strokes)) = vector_unicode_glyph(ch) {
            glyphs.push(RasterGlyph {
                adv,
                scale: 1.0,
                dy_units: 0.0,
                strokes,
            });
        } else if ch.is_ascii() && (ch as u32) >= 0x20 && (ch as u32) <= 0x7E {
            let (adv, strokes) = vector_sans_glyph(ch as u8);
            glyphs.push(RasterGlyph {
                adv,
                scale: 1.0,
                dy_units: 0.0,
                strokes,
            });
        } else if let Some(sub) = transliterate_non_winansi(ch) {
            for b in sub.bytes() {
                let (adv, strokes) = vector_sans_glyph(b);
                glyphs.push(RasterGlyph {
                    adv,
                    scale: 1.0,
                    dy_units: 0.0,
                    strokes,
                });
            }
        } else {
            let (adv, strokes) = vector_sans_glyph(b' ');
            glyphs.push(RasterGlyph {
                adv,
                scale: 1.0,
                dy_units: 0.0,
                strokes,
            });
        }
    }

    // Scale glyph unit box (cap height = 7.0 units, baseline at y = 9.0) to match SVG font-size.
    let unit = style.font_size / 9.2;
    let total_w: f64 = glyphs.iter().map(|g| g.adv * unit).sum();
    let start_x = match style.text_anchor {
        SvgTextAnchor::Start => x,
        SvgTextAnchor::Middle => x - total_w * 0.5,
        SvgTextAnchor::End => x - total_w,
    };
    let top_y = y - 9.0 * unit;
    let base_stroke_w = ((style.font_size * tf.avg_scale())
        * if style.font_bold { 0.125 } else { 0.088 })
    .clamp(0.95, 24.0);

    let mut cur_gx = start_x;
    for g in &glyphs {
        let gx = cur_gx;
        cur_gx += g.adv * unit;
        let g_unit = unit * g.scale;
        let g_top = top_y + (9.0 * (1.0 - g.scale) + g.dy_units) * unit;
        let sw = (base_stroke_w * g.scale).clamp(0.85, 24.0);
        for poly in g.strokes {
            if poly.len() == 1 {
                let (px, py) = tf.apply(gx + poly[0].0 * g_unit, g_top + poly[0].1 * g_unit);
                canvas.stroke_segment(px, py, px, py, sw * 1.15, rgb, alpha);
            } else {
                for seg in poly.windows(2) {
                    let (x1, y1) = tf.apply(gx + seg[0].0 * g_unit, g_top + seg[0].1 * g_unit);
                    let (x2, y2) = tf.apply(gx + seg[1].0 * g_unit, g_top + seg[1].1 * g_unit);
                    canvas.stroke_segment(x1, y1, x2, y2, sw, rgb, alpha);
                }
            }
        }
    }
}

/// Encodes a raw packed 24-bit RGB pixel buffer into a pure-Rust lossless PNG with `pHYs` DPI chunk.
fn encode_rgb_buffer_to_png(pixels: &[u8], px_w: usize, px_h: usize, dpi: u32) -> Vec<u8> {
    let row_stride = px_w * 3;
    let mut raw_scanlines = Vec::with_capacity((row_stride + 1) * px_h);
    for row in 0..px_h {
        raw_scanlines.push(0u8);
        let off = row * row_stride;
        raw_scanlines.extend_from_slice(&pixels[off..off + row_stride]);
    }
    let deflated = deflate_raw(&raw_scanlines);
    let mut zlib_stream = Vec::with_capacity(deflated.len() + 6);
    zlib_stream.push(0x78);
    zlib_stream.push(0x01);
    zlib_stream.extend_from_slice(&deflated);
    zlib_stream.extend_from_slice(&adler32(&raw_scanlines).to_be_bytes());

    let mut png = Vec::with_capacity(zlib_stream.len() + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(px_w as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(px_h as u32).to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    let ppm = ((f64::from(dpi.clamp(72, 2400))) / 0.0254).round() as u32;
    let mut phys = [0u8; 9];
    phys[0..4].copy_from_slice(&ppm.to_be_bytes());
    phys[4..8].copy_from_slice(&ppm.to_be_bytes());
    phys[8] = 1;
    push_png_chunk(&mut png, b"pHYs", &phys);

    push_png_chunk(&mut png, b"IDAT", &zlib_stream);
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Pure-Rust native PDF embedded-image extractor (zero external tools): extracts 8-bit
/// `/FlateDecode` DeviceRGB/DeviceGray image XObjects from a PDF and composites them cleanly
/// into a single lossless PNG (e.g. multi-panel IGV PDFs such as `fig_b2`/`fig_b3`).
pub(crate) fn extract_pdf_embedded_images_as_png(pdf_bytes: &[u8]) -> Option<Vec<u8>> {
    if !pdf_bytes.starts_with(b"%PDF-") {
        return None;
    }
    let find_sub = |hay: &[u8], needle: &[u8], start: usize| -> Option<usize> {
        if start >= hay.len() || needle.is_empty() || hay.len() < needle.len() {
            return None;
        }
        hay[start..]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| start + p)
    };
    let parse_int_key = |dict: &str, key: &str| -> Option<usize> {
        let mut pos = 0usize;
        while let Some(rel) = dict[pos..].find(key) {
            let after = pos + rel + key.len();
            if dict
                .as_bytes()
                .get(after)
                .is_some_and(|b| b.is_ascii_alphabetic())
            {
                pos = after;
                continue;
            }
            let rest = dict[after..].trim_start();
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<usize>() {
                return Some(v);
            }
            pos = after;
        }
        None
    };

    let mut extracted: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    while let Some(sub_pos) = find_sub(pdf_bytes, b"/Subtype", pos) {
        pos = sub_pos + 8;
        // Find enclosing balanced `<<` ... `>>` (handles nested `/DecodeParms << ... >>`)
        let dict_start = {
            let mut i = sub_pos;
            let mut depth = 0i32;
            let mut found = None;
            while i >= 2 {
                i -= 1;
                if pdf_bytes[i - 1] == b'>' && pdf_bytes[i] == b'>' {
                    depth += 1;
                    i -= 1;
                } else if pdf_bytes[i - 1] == b'<' && pdf_bytes[i] == b'<' {
                    if depth == 0 {
                        found = Some(i - 1);
                        break;
                    }
                    depth -= 1;
                    i -= 1;
                }
            }
            match found {
                Some(s) => s,
                None => continue,
            }
        };
        let dict_end = {
            let mut i = dict_start + 2;
            let mut depth = 1i32;
            let mut found = None;
            while i + 1 < pdf_bytes.len() && i < dict_start + 4096 {
                if pdf_bytes[i] == b'<' && pdf_bytes[i + 1] == b'<' {
                    depth += 1;
                    i += 2;
                } else if pdf_bytes[i] == b'>' && pdf_bytes[i + 1] == b'>' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        found = Some(i);
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            match found {
                Some(e) => e,
                None => continue,
            }
        };
        let dict_str = String::from_utf8_lossy(&pdf_bytes[dict_start..dict_end]);
        if !dict_str.contains("/Image") {
            continue;
        }
        // Skip tiny 1-bit or alpha mask images
        let bpc = parse_int_key(&dict_str, "/BitsPerComponent").unwrap_or(8);
        if bpc != 8 {
            continue;
        }
        let is_rgb = dict_str.contains("/DeviceRGB");
        let is_gray = dict_str.contains("/DeviceGray");
        if !is_rgb && !is_gray {
            continue;
        }
        if !dict_str.contains("/FlateDecode") {
            continue;
        }
        let w = parse_int_key(&dict_str, "/Width").unwrap_or(0);
        let h = parse_int_key(&dict_str, "/Height").unwrap_or(0);
        if w < 16 || h < 16 || w > 8192 || h > 8192 {
            continue;
        }
        let predictor = parse_int_key(&dict_str, "/Predictor").unwrap_or(1);
        let Some(stream_kw) = find_sub(pdf_bytes, b"stream", dict_end) else {
            continue;
        };
        if stream_kw > dict_end + 32 {
            continue;
        }
        let mut data_start = stream_kw + 6;
        if pdf_bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if pdf_bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let Some(endstream_pos) = find_sub(pdf_bytes, b"endstream", data_start) else {
            continue;
        };
        let mut data_end = endstream_pos;
        while data_end > data_start && matches!(pdf_bytes[data_end - 1], b'\n' | b'\r') {
            data_end -= 1;
        }
        let raw_stream = &pdf_bytes[data_start..data_end];
        if raw_stream.len() < 6 {
            continue;
        }
        let hdr_len = if (raw_stream[1] & 0x20) != 0 { 6 } else { 2 };
        if raw_stream.len() <= hdr_len + 4 {
            continue;
        }
        let channels = if is_rgb { 3 } else { 1 };
        let stride = w.checked_mul(channels)?;
        let expected_pixels = stride.checked_mul(h)?;
        let expected_inflated = if predictor >= 10 {
            (stride + 1).checked_mul(h)?
        } else {
            expected_pixels
        };
        if expected_inflated > 48 * 1024 * 1024 {
            continue;
        }
        let Ok(inflated) = inflate_raw(
            &raw_stream[hdr_len..raw_stream.len() - 4],
            expected_inflated + 1024,
        ) else {
            continue;
        };
        if inflated.len() < expected_inflated {
            continue;
        }
        let decoded_pixels = if predictor >= 10 {
            // PNG row predictors (10..15): 1-byte filter prefix + `stride` bytes per scanline
            let mut prev_row = vec![0u8; stride];
            let mut cur_row = vec![0u8; stride];
            let mut out = Vec::with_capacity(expected_pixels);
            let mut ok_rows = true;
            for row in 0..h {
                let row_off = row * (stride + 1);
                let filter = inflated[row_off];
                let raw_line = &inflated[row_off + 1..row_off + 1 + stride];
                for i in 0..stride {
                    let x = raw_line[i];
                    let a = if i >= channels {
                        cur_row[i - channels]
                    } else {
                        0
                    };
                    let b = prev_row[i];
                    let c = if i >= channels {
                        prev_row[i - channels]
                    } else {
                        0
                    };
                    cur_row[i] = match filter {
                        0 => x,
                        1 => x.wrapping_add(a),
                        2 => x.wrapping_add(b),
                        3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                        4 => x.wrapping_add(paeth_predictor(a, b, c)),
                        _ => {
                            ok_rows = false;
                            break;
                        }
                    };
                }
                if !ok_rows {
                    break;
                }
                out.extend_from_slice(&cur_row);
                std::mem::swap(&mut prev_row, &mut cur_row);
            }
            if !ok_rows || out.len() != expected_pixels {
                continue;
            }
            out
        } else {
            inflated[..expected_pixels].to_vec()
        };
        let rgb = if is_rgb {
            decoded_pixels
        } else {
            let mut out = Vec::with_capacity(w * h * 3);
            for &g in &decoded_pixels[..w * h] {
                out.extend_from_slice(&[g, g, g]);
            }
            out
        };
        extracted.push((w, h, rgb));
        pos = endstream_pos + 9;
        if extracted.len() >= 4 {
            break;
        }
    }

    if extracted.is_empty() {
        return None;
    }
    if extracted.len() == 1 {
        let (w, h, rgb) = &extracted[0];
        return Some(encode_rgb_buffer_to_png(rgb, *w, *h, 200));
    }
    // Composite multiple page panels vertically onto a clean white canvas
    let total_w = extracted.iter().map(|(w, _, _)| *w).max().unwrap_or(1);
    let pad = 16usize;
    let total_h: usize = extracted.iter().map(|(_, h, _)| *h).sum::<usize>()
        + pad * extracted.len().saturating_sub(1);
    if total_w.saturating_mul(total_h) > 36_000_000 {
        let (w, h, rgb) = &extracted[0];
        return Some(encode_rgb_buffer_to_png(rgb, *w, *h, 200));
    }
    let mut canvas = vec![255u8; total_w * total_h * 3];
    let mut cur_y = 0usize;
    for (w, h, rgb) in &extracted {
        let off_x = (total_w - *w) / 2;
        for row in 0..*h {
            let src_off = row * (*w) * 3;
            let dst_off = ((cur_y + row) * total_w + off_x) * 3;
            canvas[dst_off..dst_off + (*w) * 3].copy_from_slice(&rgb[src_off..src_off + (*w) * 3]);
        }
        cur_y += *h + pad;
    }
    Some(encode_rgb_buffer_to_png(&canvas, total_w, total_h, 200))
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let checksum = crc32(&out[crc_start..]);
    out.extend_from_slice(&checksum.to_be_bytes());
}

/// Rasterizes an SVG vector graphic directly into a pure-Rust lossless 24-bit RGB PNG with
/// an exact `pHYs` physical-resolution chunk (`round(dpi / 0.0254)` px/m, e.g. `23622` px/m
/// for 600 DPI) compressed with `heyho_core::deflate::deflate_raw` and `heyho_core::crc32`.
pub fn svg_to_png_bytes(svg: &str, dpi: u32) -> Result<Vec<u8>> {
    if dpi == 0 || dpi > 2400 {
        return Err(HeyHoError::InvalidFormat(format!(
            "PNG DPI must be in 1..=2400 (got {dpi})"
        )));
    }
    let scene = parse_svg_scene(svg)?;
    let raw_w = ((scene.page_w_pt / 72.0) * f64::from(dpi))
        .round()
        .max(16.0);
    let raw_h = ((scene.page_h_pt / 72.0) * f64::from(dpi))
        .round()
        .max(16.0);
    let raw_pixels = (raw_w as u64).saturating_mul(raw_h as u64);
    let cap_scale = if raw_pixels > SVG_MAX_PNG_PIXELS {
        (SVG_MAX_PNG_PIXELS as f64 / raw_pixels as f64).sqrt()
    } else {
        1.0
    };
    let px_w = (raw_w * cap_scale).round().max(16.0) as usize;
    let px_h = (raw_h * cap_scale).round().max(16.0) as usize;

    let pt_to_px = Affine2D::scale(px_w as f64 / scene.page_w_pt, px_h as f64 / scene.page_h_pt);
    let mut canvas = RgbCanvas::new_white(px_w, px_h);

    for prim in &scene.primitives {
        match prim {
            SvgPrimitive::Path {
                ops,
                style,
                transform,
            } => {
                let tf_px = pt_to_px.multiply(*transform);
                let contours = flatten_path_ops(ops, tf_px);
                if let Some(rgb) = style.fill {
                    let fa = style.eff_fill_alpha();
                    if fa > 0.001 {
                        let polys: Vec<Vec<(f64, f64)>> =
                            contours.iter().map(|(pts, _)| pts.clone()).collect();
                        canvas.fill_polygons(&polys, rgb, fa);
                    }
                }
                if let Some(rgb) = style.stroke {
                    let sa = style.eff_stroke_alpha();
                    if style.stroke_width > 0.0 && sa > 0.001 {
                        let scale = tf_px.avg_scale();
                        let sw_px = (style.stroke_width * scale).max(1.0);
                        let dashes: Vec<f64> =
                            style.stroke_dasharray.iter().map(|d| d * scale).collect();
                        for (pts, closed) in &contours {
                            canvas.stroke_polyline(pts, *closed, sw_px, &dashes, rgb, sa);
                        }
                    }
                }
            }
            SvgPrimitive::Text {
                x,
                y,
                content,
                style,
                transform,
            } => {
                let tf_px = pt_to_px.multiply(*transform);
                rasterize_svg_text(&mut canvas, *x, *y, content, style, tf_px);
            }
        }
    }

    // Encode PNG scanlines (filter type 0 = None per row)
    let row_stride = px_w * 3;
    let mut raw_scanlines = Vec::with_capacity((row_stride + 1) * px_h);
    for row in 0..px_h {
        raw_scanlines.push(0u8);
        let off = row * row_stride;
        raw_scanlines.extend_from_slice(&canvas.pixels[off..off + row_stride]);
    }
    let deflated = deflate_raw(&raw_scanlines);
    let mut zlib_stream = Vec::with_capacity(deflated.len() + 6);
    zlib_stream.push(0x78); // CM=8 (DEFLATE), CINFO=7 (32K window)
    zlib_stream.push(0x01); // FCHECK so (0x78*256 + 0x01) % 31 == 0
    zlib_stream.extend_from_slice(&deflated);
    zlib_stream.extend_from_slice(&adler32(&raw_scanlines).to_be_bytes());

    let mut png = Vec::with_capacity(zlib_stream.len() + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(px_w as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(px_h as u32).to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 2; // RGB Truecolor
    ihdr[10] = 0; // Deflate compression
    ihdr[11] = 0; // Adaptive filter method 0
    ihdr[12] = 0; // Non-interlaced
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    // Exact physical pixel density chunk: round(dpi / 0.0254) pixels per meter (unit=1)
    let ppm = ((f64::from(dpi)) / 0.0254).round() as u32;
    let mut phys = [0u8; 9];
    phys[0..4].copy_from_slice(&ppm.to_be_bytes());
    phys[4..8].copy_from_slice(&ppm.to_be_bytes());
    phys[8] = 1; // meters
    push_png_chunk(&mut png, b"pHYs", &phys);

    push_png_chunk(&mut png, b"IDAT", &zlib_stream);
    push_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preflight::{find_ghostscript, inspect_pdf_bytes};
    use std::fs;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn verify_pdf_xref_integrity(bytes: &[u8]) {
        assert!(bytes.starts_with(b"%PDF-1.4\n"), "missing %PDF-1.4 header");
        let text = String::from_utf8_lossy(bytes);
        assert!(text.ends_with("%%EOF\n"), "missing %%EOF terminator");

        let startxref_pos = text.rfind("startxref\n").expect("missing startxref");
        let after = &text[startxref_pos + "startxref\n".len()..];
        let xref_offset: usize = after
            .lines()
            .next()
            .expect("missing xref offset line")
            .trim()
            .parse()
            .expect("invalid xref offset integer");
        assert_eq!(
            &bytes[xref_offset..xref_offset + 5],
            b"xref\n",
            "startxref does not point to exact 'xref\\n' byte offset"
        );

        // Verify every single 'n' entry in xref points to exact `<obj_id> 0 obj`
        let xref_tail = std::str::from_utf8(&bytes[xref_offset..])
            .expect("xref/trailer section must be valid ASCII/UTF-8");
        let mut lines = xref_tail.lines();
        assert_eq!(lines.next(), Some("xref"));
        let count_line = lines.next().expect("missing xref range");
        let parts: Vec<&str> = count_line.split_whitespace().collect();
        let total: usize = parts[1].parse().unwrap();
        let mut entry_idx = 0usize;
        for line in lines {
            if line.starts_with("trailer") {
                break;
            }
            if entry_idx == 0 {
                assert_eq!(line, "0000000000 65535 f ");
            } else {
                let off: usize = line[..10].parse().expect("invalid 10-digit xref offset");
                let expected_prefix = format!("{entry_idx} 0 obj\n");
                assert_eq!(
                    &bytes[off..off + expected_prefix.len()],
                    expected_prefix.as_bytes(),
                    "xref entry {entry_idx} offset {off} mismatch"
                );
            }
            entry_idx += 1;
        }
        assert_eq!(entry_idx, total, "xref entry count mismatch");
    }

    #[test]
    fn native_pdf_emits_multipage_roman_arabic_booktabs_code_outlines_and_passes_gs() {
        let mut md = String::new();
        md.push_str("---\ntitle: PressForge Native Zero-TeX Specimen\nauthor: Yonatan Ariel Wolberg\n---\n\n");
        md.push_str("<!-- section:page-number roman start=1 -->\n\n");
        md.push_str("# Abstract\n\n");
        md.push_str("This frontmatter specimen exercises **bold**, *italic*, `inline_code`, and WinAnsi glyphs such as Zan\u{00E9}, em-dash \u{2014}, and \u{20AC}100.\n\n");
        for i in 1..=28 {
            let _ = writeln!(
                md,
                "Frontmatter paragraph {i}: Pure-Rust layout engines must wrap long prose lines across A4 portrait margins cleanly without requiring pdflatex or external crates.\n"
            );
        }

        md.push_str("<!-- section:page-number arabic start=1 -->\n\n");
        md.push_str("# Chapter 1: Architecture\n\n");
        md.push_str("## 1.1 Lists and Code Blocks\n\n");
        md.push_str("- First bullet item with **strong emphasis**\n");
        md.push_str("- Second bullet item with [clickable label](https://example.org)\n\n");
        md.push_str("1. Ordered step one\n");
        md.push_str("2. Ordered step two\n\n");
        md.push_str(
            "```rust\nfn main() {\n    println!(\"10 pt Courier monospace block\");\n}\n```\n\n",
        );
        md.push_str("### 1.1.1 Booktabs Multi-Page Table\n\n");
        md.push_str("#### Table Details\n\n");
        md.push_str("| Caller | Precision | Recall | Notes |\n");
        md.push_str("| --- | --- | --- | --- |\n");
        for r in 1..=45 {
            let _ = writeln!(
                md,
                "| Tool_{r:02} | 0.9{d}1 | 0.8{d}4 | Multi-page Booktabs row {r} verifying repeating headers |",
                d = r % 10
            );
        }

        let pdf = markdown_to_native_pdf_bytes(&md, "Fallback Title").unwrap();
        verify_pdf_xref_integrity(&pdf);

        let text = String::from_utf8_lossy(&pdf);
        // Verify preflight cleanliness: valid header, multiple pages, ZERO Type-3 bitmap fonts
        let report = inspect_pdf_bytes(&pdf);
        assert!(report.passed, "preflight issues: {:?}", report.issues);
        assert_eq!(report.type3_bitmap_fonts, 0);
        assert!(
            report.page_count_estimate >= 4,
            "expected >= 4 pages for multi-page overflow + Booktabs table, got {}",
            report.page_count_estimate
        );

        // Verify Roman + Arabic /PageLabels AND page footers
        assert!(text.contains("/PageLabels << /Nums [ 0 << /S /r /St 1 >>"));
        assert!(text.contains("/S /D /St 1 >>"));
        assert!(text.contains("(i) Tj"));
        assert!(text.contains("(ii) Tj"));
        assert!(text.contains("(1) Tj"));

        // Verify 10 pt Courier code block
        assert!(text.contains("/F4 10.00 Tf"));

        // Verify Booktabs ruled table + repeating header on continuation page
        assert!(text.contains("1.20 w"));
        assert!(text.contains("0.60 w"));
        assert!(
            text.matches("(Caller) Tj").count() >= 2,
            "Booktabs table header 'Caller' must repeat on continuation page"
        );
        assert!(text.contains("(\\(Table continued\\)) Tj"));

        // Verify clickable /Outlines bookmark tree with /Dest [page /XYZ]
        assert!(text.contains("/Type /Outlines"));
        assert!(text.contains("/PageMode /UseOutlines"));
        assert!(text.contains("/Title (Abstract)"));
        assert!(text.contains("/Title (Chapter 1: Architecture)"));
        assert!(text.contains("/Title (1.1 Lists and Code Blocks)"));
        assert!(text.contains("/Title (1.1.1 Booktabs Multi-Page Table)"));
        assert!(text.contains("/Title (Table Details)"));
        assert!(text.contains("/Dest ["));
        assert!(text.contains("/XYZ 0 "));

        // Write atomically via write_native_pdf and verify Ghostscript renders with exit code 0!
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_pdf = std::env::temp_dir().join(format!(
            "heyho_native_pdf_{}_{}.pdf",
            std::process::id(),
            nanos
        ));
        let doc = parse_markdown(&md);
        write_native_pdf(&doc, &tmp_pdf).unwrap();
        assert!(tmp_pdf.is_file());

        if let Some(gs) = find_ghostscript() {
            let output = Command::new(gs)
                .args(["-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=nullpage"])
                .arg(&tmp_pdf)
                .output()
                .expect("failed to execute Ghostscript");
            assert!(
                output.status.success(),
                "Ghostscript failed on generated PDF (exit {:?}): stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                output.stderr.is_empty(),
                "Ghostscript emitted warnings/errors: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let _ = fs::remove_file(&tmp_pdf);
    }

    #[test]
    fn native_pdf_handles_empty_document_and_landscape_section_cleanly() {
        let empty = Document::default();
        let pdf_empty = document_to_native_pdf_bytes(&empty).unwrap();
        verify_pdf_xref_integrity(&pdf_empty);
        assert!(inspect_pdf_bytes(&pdf_empty).passed);

        let md = "<!-- section:landscape -->\n\n# Wide Table\n\n| A | B |\n|---|---|\n| 1 | 2 |\n";
        let pdf_land = markdown_to_native_pdf_bytes(md, "Landscape Test").unwrap();
        verify_pdf_xref_integrity(&pdf_land);
        let s = String::from_utf8_lossy(&pdf_land);
        assert!(s.contains("/MediaBox [0 0 841.89 595.28]"));
        assert!(s.contains("/Title (Landscape Test)"));
    }

    #[test]
    fn svg_to_vector_pdf_and_600_dpi_png_preserve_primitives_zero_type3_and_exact_phys() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="80mm" height="50mm" viewBox="0 0 320 200">
  <rect width="320" height="200" fill="#ffffff"/>
  <g transform="translate(20,10)">
    <rect x="10" y="20" width="80" height="50" rx="4" fill="#0072B2" fill-opacity="0.85" stroke="#1c2430" stroke-width="1.5"/>
    <line x1="10" y1="120" x2="260" y2="120" stroke="#1c2430" stroke-width="1.2" stroke-dasharray="4,3"/>
    <polyline fill="none" stroke="#E69F00" stroke-width="2" points="20,110 100,80 180,95 250,40"/>
    <polygon points="160,150 185,120 210,150" fill="#009E73"/>
    <circle cx="130" cy="45" r="14" fill="#D55E00" stroke="#ffffff" stroke-width="1"/>
    <ellipse cx="220" cy="55" rx="22" ry="12" fill="#56B4E9"/>
    <path d="M 30 160 Q 75 130 120 160 C 135 170 145 150 155 160 Z" fill="#CC79A7" stroke="#000000" stroke-width="1"/>
    <text x="140" y="16" text-anchor="middle" font-size="13" font-weight="700" fill="#1c2430">VectorPlot Native PDF</text>
    <text x="6" y="90" text-anchor="middle" font-size="10" transform="rotate(-90 6 90)" fill="#334155">Recall</text>
  </g>
</svg>"##;

        // 1. Vector PDF checks: valid %PDF-1.4, xref integrity, 0 Type-3 fonts, exact mm->pt MediaBox
        let pdf = svg_to_vector_pdf_bytes(svg).unwrap();
        verify_pdf_xref_integrity(&pdf);
        let report = inspect_pdf_bytes(&pdf);
        assert!(report.passed, "PDF preflight issues: {:?}", report.issues);
        assert_eq!(report.type3_bitmap_fonts, 0);
        let pdf_txt = String::from_utf8_lossy(&pdf);
        // 80mm = 226.77pt, 50mm = 141.73pt
        assert!(
            pdf_txt.contains("/MediaBox [0 0 226.77 141.73]"),
            "got {pdf_txt}"
        );
        assert!(pdf_txt.contains("(VectorPlot Native PDF) Tj"));
        assert!(pdf_txt.contains("(Recall) Tj"));
        assert!(pdf_txt.contains("/ExtGState"));

        if let Some(gs) = find_ghostscript() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let tmp = std::env::temp_dir().join(format!(
                "heyho_svg_vec_{}_{}.pdf",
                std::process::id(),
                nanos
            ));
            fs::write(&tmp, &pdf).unwrap();
            let out = Command::new(gs)
                .args(["-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=nullpage"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = fs::remove_file(&tmp);
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "Ghostscript failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // 2. Lossless 600-DPI PNG checks: signature, IHDR exact px dims, pHYs = 23622 px/m, CRC32 valid
        let png = svg_to_png_bytes(svg, 600).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        // Parse IHDR (starts at byte 8: len=4, type=4, data=13)
        assert_eq!(&png[12..16], b"IHDR");
        let px_w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
        let px_h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
        // 80mm @ 600 DPI = 1889.76 -> 1890 px; 50mm @ 600 DPI = 1181.10 -> 1181 px
        assert_eq!(px_w, 1890);
        assert_eq!(px_h, 1181);
        // Verify pHYs chunk reports exact 600 DPI (round(600 / 0.0254) = 23622 px/m)
        let phys_pos = png
            .windows(4)
            .position(|w| w == b"pHYs")
            .expect("missing pHYs chunk");
        let ppm_x = u32::from_be_bytes([
            png[phys_pos + 4],
            png[phys_pos + 5],
            png[phys_pos + 6],
            png[phys_pos + 7],
        ]);
        let ppm_y = u32::from_be_bytes([
            png[phys_pos + 8],
            png[phys_pos + 9],
            png[phys_pos + 10],
            png[phys_pos + 11],
        ]);
        let unit = png[phys_pos + 12];
        assert_eq!(ppm_x, 23_622);
        assert_eq!(ppm_y, 23_622);
        assert_eq!(unit, 1);
    }

    #[test]
    fn rt4_pdf_native_blocks_huge_viewbox_oom_dasharray_hang_xxe_and_pdf_stream_injection() {
        // 1. Huge 1e9 x 1e9 viewBox PNG OOM bomb rejected fail-closed immediately (0 allocation!)
        let huge_vb = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e9 1e9"><rect width="1e9" height="1e9" fill="#0072B2"/></svg>"##;
        let t0 = std::time::Instant::now();
        assert!(matches!(
            svg_to_png_bytes(huge_vb, 600),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            svg_to_vector_pdf_bytes(huge_vb),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(t0.elapsed().as_millis() < 1_000);

        // Huge explicit width/height rejected fail-closed
        let huge_wh = r##"<svg xmlns="http://www.w3.org/2000/svg" width="1e9" height="1e9"><rect width="10" height="10"/></svg>"##;
        assert!(matches!(
            svg_to_png_bytes(huge_wh, 600),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 2. Lowercase <!doctype / <!entity XXE rejected fail-closed
        let xxe_svg = r#"<!doctype svg [<!entity xxe "boom">]><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"/>"#;
        assert!(matches!(
            svg_to_vector_pdf_bytes(xxe_svg),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 3. Extreme dasharray segment & huge font-size DoS bombs bounded fast (<250ms)
        let dash_bomb = r##"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100" viewBox="0 0 100 100"><line x1="0" y1="0" x2="1000000" y2="1000000" stroke="#000000" stroke-dasharray="1 1"/></svg>"##;
        let t_dash = std::time::Instant::now();
        let dash_png = svg_to_png_bytes(dash_bomb, 72).unwrap();
        assert!(dash_png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(t_dash.elapsed().as_millis() < 2_000);

        let font_bomb = r##"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100" viewBox="0 0 100 100"><text x="10" y="50" font-size="1e9">A</text></svg>"##;
        assert!(matches!(
            svg_to_png_bytes(font_bomb, 72),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 4. PDF content-stream injection (`) Tj ET\nendstream\nendobj\n99 0 obj << /JS (pwn) >> (`)
        let injection = ") Tj ET\nendstream\nendobj\n99 0 obj << /S /JavaScript /JS (app.alert(1)) >>\nendobj\n(";
        let evil_svg = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="200" height="80" viewBox="0 0 200 80"><text x="10" y="40" font-size="12">{}</text></svg>"##,
            heyho_core::xml::xml_escape(injection)
        );
        let vec_pdf = svg_to_vector_pdf_bytes(&evil_svg).unwrap();
        verify_pdf_xref_integrity(&vec_pdf);
        let vec_txt = String::from_utf8_lossy(&vec_pdf);
        // Exactly ONE stream/endstream pair in the entire single-page vector PDF (no stream breakout!)
        assert_eq!(vec_txt.matches("\nendstream").count(), 1);
        assert!(!vec_txt.contains("\n99 0 obj"));
        assert!(vec_txt.contains(r"\) Tj ET"));

        // Same PDF stream injection check via markdown_to_native_pdf_bytes (Document IR + /Info + /Outlines)
        let evil_md = format!("# {injection}\n\n{injection}\n");
        let doc_pdf = markdown_to_native_pdf_bytes(&evil_md, injection).unwrap();
        verify_pdf_xref_integrity(&doc_pdf);
        let doc_txt = String::from_utf8_lossy(&doc_pdf);
        assert_eq!(doc_txt.matches("\nendstream").count(), 1);
        assert!(!doc_txt.contains("\n99 0 obj"));
        assert!(!doc_txt.contains("/S /JavaScript /JS (app.alert(1))"));
    }

    #[test]
    fn svg_unicode_math_and_scripts_render_with_symbol_type1_and_ts_zero_type3() {
        let svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="120mm" height="40mm" viewBox="0 0 420 140">
  <rect width="420" height="140" fill="#ffffff"/>
  <text x="210" y="42" text-anchor="middle" font-size="11" font-weight="700" fill="#0F172A">F₂ (β = 2): k ≥ 3, p ≤ 10⁻⁵, Δ → −18.6% (±0.4×), |φ|, Ωⱼ, ◆</text>
  <text x="210" y="92" text-anchor="middle" font-size="10" fill="#334155">log₁₀ scale: 10³ → 10⁵ † ‡</text>
</svg>"##;
        let pdf = svg_to_vector_pdf_bytes(svg).unwrap();
        verify_pdf_xref_integrity(&pdf);
        let report = inspect_pdf_bytes(&pdf);
        assert!(report.passed, "PDF preflight issues: {:?}", report.issues);
        assert_eq!(report.type3_bitmap_fonts, 0);
        let pdf_txt = String::from_utf8_lossy(&pdf);
        assert!(
            pdf_txt.contains("/BaseFont /Symbol"),
            "missing /Symbol Type-1 font"
        );
        assert!(pdf_txt.contains("/F5 "), "missing /F5 Symbol switch");
        assert!(pdf_txt.contains(" Ts "), "missing Ts super/subscript rise");
        assert!(
            !pdf_txt.contains("(?) Tj"),
            "Unicode math glyphs must not degrade to `?`"
        );
        if let Some(gs) = find_ghostscript() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let tmp = std::env::temp_dir().join(format!(
                "heyho_svg_math_{}_{}.pdf",
                std::process::id(),
                nanos
            ));
            fs::write(&tmp, &pdf).unwrap();
            let out = Command::new(gs)
                .args(["-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=nullpage"])
                .arg(&tmp)
                .output()
                .unwrap();
            let _ = fs::remove_file(&tmp);
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "Ghostscript failed on Symbol/Ts PDF: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let png = svg_to_png_bytes(svg, 300).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
