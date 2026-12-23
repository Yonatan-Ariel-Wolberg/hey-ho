//! `PressForge` / `Typeset Studio` Native Zero-TeX Multi-Page `%PDF-1.4` Writer.
//!
//! Emits standards-compliant `%PDF-1.4` documents using the PDF Standard Type-1 base fonts
//! (`/Helvetica`, `/Helvetica-Bold`, `/Helvetica-Oblique`, `/Courier`) with exact byte-offset
//! `xref` tables, `%%EOF`, multi-page layout, wrapped styled paragraphs, H1–H4 headings,
//! bullet/ordered lists, 10 pt monospace code blocks, Booktabs ruled tables with repeating
//! headers across page breaks, Roman (`i, ii, ...`) vs Arabic (`1, 2, ...`) section page
//! numbering (both page footers and `/PageLabels`), and clickable `/Outlines` bookmark trees
//! (`/Dest [page /XYZ]`) — requiring ZERO external `pdflatex` installation!
//!
//! Zero external crates.io dependencies — built strictly on `heyho-core` and Rust `std`.
//! Dual-licensed `MIT OR Apache-2.0`.

use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TocFieldKind,
};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::fs_safe::atomic_write_bytes;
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
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // 0x20..0x2F
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, // 0x30..0x3F
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, // 0x40..0x4F
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, // 0x50..0x5F
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, // 0x60..0x6F
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,      // 0x70..0x7E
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
struct RenderedPage {
    width: f64,
    height: f64,
    stream: String,
    page_num_format: PageNumberFormat,
    page_number: u32,
    suppress_footer: bool,
    has_content: bool,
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
        }
    }

    fn content_width(&self) -> f64 {
        self.width - 2.0 * MARGIN_X
    }
}

struct PdfLayoutEngine {
    pages: Vec<RenderedPage>,
    outlines: Vec<OutlineItem>,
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

        let suppress =
            self.different_first_page || self.page_num_format == PageNumberFormat::None;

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

    fn draw_line(
        &mut self,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        width: f64,
        rgb: (f64, f64, f64),
    ) {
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
        // Optional document title banner if doc starts with non-heading body and has an explicit title
        let starts_with_h1 = doc
            .blocks
            .iter()
            .find(|b| !matches!(b, Block::SectionBreak(_) | Block::TocField(_)))
            .is_some_and(|b| matches!(b, Block::Heading { level: 1, .. }));

        if !starts_with_h1
            && !doc.title.trim().is_empty()
            && doc.title.trim() != "Untitled Document"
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
                    self.emit_styled_paragraph(inlines, MARGIN_X, self.content_width(), BODY_FONT_SIZE, BODY_LEADING, 6.0);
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
                    self.emit_code_block("math", expr);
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
                    short_caption,
                    ..
                } => {
                    let label = short_caption
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| (!alt.trim().is_empty()).then_some(alt.as_str()))
                        .unwrap_or(src.as_str());
                    self.emit_figure_placeholder(label);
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
                        self.draw_line(
                            x,
                            baseline - 1.5,
                            x + w,
                            baseline - 1.5,
                            0.5,
                            seg.rgb,
                        );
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

        let caption_h = if table.caption.as_deref().is_some_and(|c| !c.trim().is_empty()) {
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
                let baseline =
                    top_y - cell_pad_y - size * 0.78 - (line_idx as f64) * TABLE_LEADING;
                self.draw_text_run(x + cell_pad_x, baseline, line, font, size, rgb);
            }
            x += col_w;
        }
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

        // Object ID layout:
        // 1: Catalog
        // 2: Pages
        // 3..=6: Type-1 standard fonts (/F1..F4)
        // 7: Info dictionary
        // 8 .. 8 + 2*num_pages - 1: (Page_i, Content_i) pairs
        // outlines_root_id (if num_outlines > 0): 8 + 2*num_pages
        // outline items: outlines_root_id + 1 ..= outlines_root_id + num_outlines
        let page_obj_id = |i: usize| -> usize { 8 + 2 * i };
        let content_obj_id = |i: usize| -> usize { 8 + 2 * i + 1 };
        let outlines_root_id = if num_outlines > 0 {
            Some(8 + 2 * num_pages)
        } else {
            None
        };
        let total_objects = 7
            + 2 * num_pages
            + if num_outlines > 0 {
                1 + num_outlines
            } else {
                0
            };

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
            let page_dict = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w:.2} {h:.2}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> /ProcSet [/PDF /Text] >> /Contents {cid} 0 R >>",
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
                let mut d = format!(
                    "<< /Title ({title_esc}) /Parent {} 0 R",
                    node.parent_obj_id
                );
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

        // Exact byte-offset xref table (strict 20-byte entries per PDF 1.4 §3.4.3)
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

    let root_first = root_children.first().copied().map_or(root_obj_id + 1, item_obj_id);
    let root_last = root_children.last().copied().map_or(root_obj_id + n, item_obj_id);
    OutlineTree {
        root_first,
        root_last,
        nodes,
    }
}

fn build_page_labels_nums(pages: &[RenderedPage]) -> String {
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
            Inline::Bold(s) => (s.as_str(), PdfFont::HelveticaBold, base_size, default_rgb, false),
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
            Inline::Strike(s) => (s.as_str(), default_font, base_size, (0.45, 0.45, 0.48), false),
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
    } else if ch == '\u{2013}' || ch == '\u{2022}' {
        556.0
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
/// remain crisp and legible across all Type-1 Helvetica/Courier viewers.
fn transliterate_non_winansi(ch: char) -> Option<&'static str> {
    match ch {
        '\u{2264}' => Some("<="),
        '\u{2265}' => Some(">="),
        '\u{2260}' => Some("!="),
        '\u{2248}' => Some("~="),
        '\u{2192}' => Some("->"),
        '\u{2190}' => Some("<-"),
        '\u{2194}' => Some("<->"),
        '\u{221E}' => Some("inf"),
        '\u{03B1}' => Some("alpha"),
        '\u{03B2}' => Some("beta"),
        '\u{03B3}' => Some("gamma"),
        '\u{03B4}' => Some("delta"),
        '\u{03C0}' => Some("pi"),
        '\u{03C3}' => Some("sigma"),
        '\u{03A3}' => Some("Sigma"),
        '\u{0394}' => Some("Delta"),
        '\u{2212}' => Some("-"),
        '\u{00A0}' | '\u{2009}' | '\u{202F}' => Some(" "),
        _ => None,
    }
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
        md.push_str("```rust\nfn main() {\n    println!(\"10 pt Courier monospace block\");\n}\n```\n\n");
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
}
