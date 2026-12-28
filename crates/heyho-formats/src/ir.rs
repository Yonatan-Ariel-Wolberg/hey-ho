//! **Core Document IR** (shared across MarkWeave, Folio Canvas, Typeset Studio, SlideCraft, GridCalc, PressForge) — Format-independent AST for documents, sections, slides, and spreadsheets.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory value types with zero I/O, bounded Roman/alphabetic page formatters, and code/math-isolated prose extraction for leak auditing
//! - **Key Public APIs:** `Document`, `Block`, `Inline`, `Table`, `TableCellSpan`, `VerticalMerge`, `SectionDirective`, `SectionOrientation`, `PageNumberFormat`, `TocFieldKind`, `Slide`, `Spreadsheet`, `Sheet`, `CellValue`, `to_roman`, `to_alpha`
//!
//! Defines the canonical intermediate representation consumed and emitted by all codecs across `.md`, `.html`, `.tex`, `.docx`, `.odt`, `.epub`, `.pdf`, `.pptx`, and `.xlsx` compatibility pipelines.

use std::collections::BTreeMap;

/// Page orientation for a document section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionOrientation {
    Portrait,
    Landscape,
}

/// Page numbering format for a document section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageNumberFormat {
    /// Lowercase Roman numerals (`i, ii, iii` — LaTeX `roman`, OOXML `lowerRoman`, ODF `i`).
    LowerRoman,
    /// Uppercase Roman numerals (`I, II, III` — LaTeX `Roman`, OOXML `upperRoman`, ODF `I`).
    UpperRoman,
    /// Arabic decimal numerals (`1, 2, 3` — LaTeX `arabic`, OOXML `decimal`, ODF `1`).
    Decimal,
    /// Lowercase alphabetic (`a, b, c` — LaTeX `alph`, OOXML `lowerLetter`, ODF `a`).
    LowerLetter,
    /// Uppercase alphabetic (`A, B, C` — LaTeX `Alph`, OOXML `upperLetter`, ODF `A`).
    UpperLetter,
    /// Suppressed page numbering (`none` / `gobble` / `<w:titlePg/>`).
    None,
}

impl PageNumberFormat {
    /// Parses a Markdown/LaTeX page-numbering token (`roman`, `arabic`, `Roman`, `alph`, `Alph`, `none`, `gobble`).
    #[must_use]
    pub fn parse_token(tok: &str) -> Option<Self> {
        match tok.trim() {
            "roman" | "lowerRoman" | "i" => Some(Self::LowerRoman),
            "Roman" | "upperRoman" | "I" => Some(Self::UpperRoman),
            "arabic" | "decimal" | "1" => Some(Self::Decimal),
            "alph" | "lowerLetter" | "a" => Some(Self::LowerLetter),
            "Alph" | "upperLetter" | "A" => Some(Self::UpperLetter),
            "none" | "gobble" | "empty" => Some(Self::None),
            _ => None,
        }
    }

    /// Canonical Markdown directive token.
    #[must_use]
    pub fn as_directive_token(self) -> &'static str {
        match self {
            Self::LowerRoman => "roman",
            Self::UpperRoman => "Roman",
            Self::Decimal => "arabic",
            Self::LowerLetter => "alph",
            Self::UpperLetter => "Alph",
            Self::None => "none",
        }
    }

    /// OOXML `<w:pgNumType w:fmt="..."/>` value (`None` when suppressed).
    #[must_use]
    pub fn to_ooxml_fmt(self) -> Option<&'static str> {
        match self {
            Self::LowerRoman => Some("lowerRoman"),
            Self::UpperRoman => Some("upperRoman"),
            Self::Decimal => Some("decimal"),
            Self::LowerLetter => Some("lowerLetter"),
            Self::UpperLetter => Some("upperLetter"),
            Self::None => None,
        }
    }

    /// Parses an OOXML `w:fmt` attribute value.
    #[must_use]
    pub fn from_ooxml_fmt(fmt: &str) -> Option<Self> {
        match fmt {
            "lowerRoman" => Some(Self::LowerRoman),
            "upperRoman" => Some(Self::UpperRoman),
            "decimal" => Some(Self::Decimal),
            "lowerLetter" => Some(Self::LowerLetter),
            "upperLetter" => Some(Self::UpperLetter),
            _ => None,
        }
    }

    /// OASIS ODF 1.2 `style:num-format` attribute value.
    #[must_use]
    pub fn to_odf_num_format(self) -> &'static str {
        match self {
            Self::LowerRoman => "i",
            Self::UpperRoman => "I",
            Self::Decimal => "1",
            Self::LowerLetter => "a",
            Self::UpperLetter => "A",
            Self::None => "",
        }
    }

    /// LaTeX `\pagenumbering{...}` argument.
    #[must_use]
    pub fn to_latex_numbering(self) -> &'static str {
        match self {
            Self::LowerRoman => "roman",
            Self::UpperRoman => "Roman",
            Self::Decimal => "arabic",
            Self::LowerLetter => "alph",
            Self::UpperLetter => "Alph",
            Self::None => "gobble",
        }
    }

    /// Dynamically formats any positive page number `n` (`1..=3999` for Roman,
    /// arbitrary positive `n` for decimal/alphabetic) without hardcoding upper bounds.
    #[must_use]
    pub fn format_page(self, n: u32) -> String {
        match self {
            Self::None => String::new(),
            Self::Decimal => n.to_string(),
            Self::LowerRoman => to_roman(n).to_ascii_lowercase(),
            Self::UpperRoman => to_roman(n),
            Self::LowerLetter => to_alpha(n).to_ascii_lowercase(),
            Self::UpperLetter => to_alpha(n),
        }
    }
}

/// Dynamic uppercase Roman numeral conversion for `1..=3999` (falls back to decimal outside range).
#[must_use]
pub fn to_roman(mut n: u32) -> String {
    // Standard subtractive Roman notation spans 1..=3999; fall back to decimal outside range.
    if n == 0 || n > 3999 {
        return n.to_string();
    }
    // Descending greedy table including subtractive pairs (CM, CD, XC, XL, IX, IV).
    const TABLE: [(u32, &str); 13] = [
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ];
    let mut out = String::new();
    for &(val, sym) in &TABLE {
        while n >= val {
            out.push_str(sym);
            n -= val;
        }
    }
    out
}

/// Dynamic spreadsheet-style alphabetic conversion (`1 -> A`, `26 -> Z`, `27 -> AA`, ...).
#[must_use]
pub fn to_alpha(mut n: u32) -> String {
    if n == 0 {
        return String::new();
    }
    // Bijective base-26 (1-indexed, no zero digit): subtract 1 before mod/div so 26 -> Z, 27 -> AA.
    let mut chars = Vec::new();
    while n > 0 {
        let rem = ((n - 1) % 26) as u8;
        chars.push((b'A' + rem) as char);
        n = (n - 1) / 26;
    }
    chars.into_iter().rev().collect()
}

/// Section break directive controlling orientation, page numbering format, start page, and title-page suppression.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SectionDirective {
    pub orientation: Option<SectionOrientation>,
    pub page_number: Option<PageNumberFormat>,
    pub page_start: Option<u32>,
    pub different_first_page: bool,
}

/// Inline text run or annotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inline {
    Text(String),
    Bold(String),
    Italic(String),
    Code(String),
    Strike(String),
    Subscript(String),
    Superscript(String),
    Link { text: String, url: String },
    Citation(Vec<String>),
    Math(String),
    CriticInsert(String),
    CriticDelete(String),
    CriticSub { old: String, new: String },
    CriticComment(String),
    CriticHighlight(String),
}

impl Inline {
    /// Extracts plain readable text from an inline element (accepting CriticMarkup insertions).
    #[must_use]
    pub fn plain_text(&self) -> String {
        match self {
            Self::Text(s)
            | Self::Bold(s)
            | Self::Italic(s)
            | Self::Code(s)
            | Self::Strike(s)
            | Self::Subscript(s)
            | Self::Superscript(s)
            | Self::Math(s)
            | Self::CriticInsert(s)
            | Self::CriticHighlight(s) => s.clone(),
            Self::Link { text, .. } => text.clone(),
            Self::Citation(keys) => format!("[{}]", keys.join("; ")),
            Self::CriticSub { new, .. } => new.clone(),
            Self::CriticDelete(_) | Self::CriticComment(_) => String::new(),
        }
    }
}

/// Vertical merge state for OOXML `<w:vMerge>` (`\multirow`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerticalMerge {
    #[default]
    None,
    /// Starts a vertically merged cell (`<w:vMerge w:val="restart"/>`).
    Restart,
    /// Continues the vertically merged cell from the row above (`<w:vMerge/>`).
    Continue,
}

/// Per-cell span metadata for complex Booktabs / LaTeX tables (`\multicolumn` & `\multirow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableCellSpan {
    /// Horizontal span (`>= 1`; values `> 1` emit `<w:gridSpan w:val="N"/>`).
    pub col_span: usize,
    /// Vertical merge state (`\multirow` -> `<w:vMerge w:val="restart"/>` / `<w:vMerge/>`).
    pub v_merge: VerticalMerge,
    /// True when the source LaTeX row carried `\rowcolor{...}` highlighting (rendered as `#E8F5E9`).
    pub highlighted: bool,
}

impl Default for TableCellSpan {
    fn default() -> Self {
        Self {
            col_span: 1,
            v_merge: VerticalMerge::None,
            highlighted: false,
        }
    }
}

/// Table representation shared across Markdown, LaTeX Booktabs, OOXML, ODF, PPTX, and XLSX.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub caption: Option<String>,
    /// Optional concise caption for List of Tables (`TC \f T` OOXML field / `\caption[Short]{Full}`).
    pub short_caption: Option<String>,
    /// Optional span metadata for `headers` (`\multicolumn` / `\multirow`).
    pub header_spans: Vec<TableCellSpan>,
    /// Optional per-row span metadata parallel to `rows` (`\multicolumn` / `\multirow`).
    pub row_spans: Vec<Vec<TableCellSpan>>,
    /// Optional grouped super-header rows above `headers` (emitted with `<w:tblHeader/>`).
    pub super_headers: Vec<(Vec<String>, Vec<TableCellSpan>)>,
}

/// Automated Word / LaTeX frontmatter index field kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TocFieldKind {
    TableOfContents,
    ListOfFigures,
    ListOfTables,
}

/// Block-level document element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Heading {
        level: u8,
        inlines: Vec<Inline>,
    },
    Paragraph(Vec<Inline>),
    CodeBlock {
        lang: String,
        code: String,
    },
    BlockQuote(Vec<Inline>),
    List {
        ordered: bool,
        items: Vec<Vec<Inline>>,
    },
    Table(Table),
    HorizontalRule,
    SectionBreak(SectionDirective),
    Image {
        alt: String,
        src: String,
        /// Optional raw SVG XML payload for native vector embedding (`<asvg:svgBlip>`).
        svg_data: Option<String>,
        /// Optional concise caption for List of Figures (`TC \f F` OOXML field / `\caption[Short]{Full}`).
        short_caption: Option<String>,
    },
    MathBlock(String),
    TocField(TocFieldKind),
}

/// Format-independent document model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Document {
    pub title: String,
    pub author: String,
    pub date: String,
    pub metadata: BTreeMap<String, String>,
    pub blocks: Vec<Block>,
}

impl Document {
    /// Extracts concatenated plain body text for word-count and parity checks.
    #[must_use]
    pub fn plain_text(&self) -> String {
        let mut out = Vec::new();
        for b in &self.blocks {
            match b {
                Block::Heading { inlines, .. }
                | Block::Paragraph(inlines)
                | Block::BlockQuote(inlines) => {
                    let s: String = inlines.iter().map(Inline::plain_text).collect();
                    if !s.trim().is_empty() {
                        out.push(s);
                    }
                }
                Block::List { items, .. } => {
                    for it in items {
                        let s: String = it.iter().map(Inline::plain_text).collect();
                        if !s.trim().is_empty() {
                            out.push(s);
                        }
                    }
                }
                Block::Table(t) => {
                    out.push(t.headers.join(" "));
                    for row in &t.rows {
                        out.push(row.join(" "));
                    }
                }
                Block::CodeBlock { code, .. } | Block::MathBlock(code) => out.push(code.clone()),
                Block::Image { alt, .. } => {
                    if !alt.is_empty() {
                        out.push(alt.clone());
                    }
                }
                Block::HorizontalRule | Block::SectionBreak(_) | Block::TocField(_) => {}
            }
        }
        out.join("\n")
    }

    /// Extracts prose-only text (excluding fenced code blocks and display/inline math)
    /// for leak auditing without false positives on LaTeX code examples.
    #[must_use]
    pub fn prose_text_for_audit(&self) -> String {
        let mut out = Vec::new();
        // Exclude inline code/math spans alongside fenced code/math blocks so intentional LaTeX
        // documentation examples do not trigger false-positive raw-LaTeX leak audit failures.
        let collect_non_code = |inlines: &[Inline]| -> String {
            inlines
                .iter()
                .filter(|inl| !matches!(inl, Inline::Code(_) | Inline::Math(_)))
                .map(Inline::plain_text)
                .collect()
        };
        for b in &self.blocks {
            match b {
                Block::Heading { inlines, .. }
                | Block::Paragraph(inlines)
                | Block::BlockQuote(inlines) => {
                    let s = collect_non_code(inlines);
                    if !s.trim().is_empty() {
                        out.push(s);
                    }
                }
                Block::List { items, .. } => {
                    for it in items {
                        let s = collect_non_code(it);
                        if !s.trim().is_empty() {
                            out.push(s);
                        }
                    }
                }
                Block::Table(t) => {
                    out.push(t.headers.join(" "));
                    for row in &t.rows {
                        out.push(row.join(" "));
                    }
                }
                Block::Image { alt, .. } => {
                    if !alt.is_empty() {
                        out.push(alt.clone());
                    }
                }
                Block::CodeBlock { .. }
                | Block::MathBlock(_)
                | Block::HorizontalRule
                | Block::SectionBreak(_)
                | Block::TocField(_) => {}
            }
        }
        out.join("\n")
    }

    /// Counts whitespace-delimited words in the document.
    #[must_use]
    pub fn word_count(&self) -> usize {
        self.plain_text().split_whitespace().count()
    }

    /// Counts tables in the document.
    #[must_use]
    pub fn table_count(&self) -> usize {
        self.blocks
            .iter()
            .filter(|b| matches!(b, Block::Table(_)))
            .count()
    }

    /// Counts headings in the document.
    #[must_use]
    pub fn heading_count(&self) -> usize {
        self.blocks
            .iter()
            .filter(|b| matches!(b, Block::Heading { .. }))
            .count()
    }
}

/// Slide representation for PresentationML `.pptx`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slide {
    pub title: String,
    pub bullets: Vec<String>,
    pub tables: Vec<Table>,
    pub notes: String,
}

/// Cell value in a native `.xlsx` spreadsheet.
#[derive(Clone, Debug, PartialEq)]
pub enum CellValue {
    Empty,
    Text(String),
    Number(f64),
    Bool(bool),
    Formula {
        /// Formula expression without leading `=` (e.g., `SUM(B2:B5)`).
        expr: String,
        /// Optional cached numeric value written into `<v>`.
        cached: Option<f64>,
    },
}

/// One worksheet inside an `.xlsx` workbook.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sheet {
    pub name: String,
    pub rows: Vec<Vec<CellValue>>,
    pub freeze_header_row: bool,
}

/// Multi-sheet workbook model for `.xlsx`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Spreadsheet {
    pub sheets: Vec<Sheet>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_roman_and_alpha_page_formatting_covers_1_to_3999() {
        assert_eq!(PageNumberFormat::LowerRoman.format_page(1), "i");
        assert_eq!(PageNumberFormat::LowerRoman.format_page(14), "xiv");
        assert_eq!(PageNumberFormat::LowerRoman.format_page(42), "xlii");
        assert_eq!(PageNumberFormat::LowerRoman.format_page(1999), "mcmxcix");
        assert_eq!(PageNumberFormat::LowerRoman.format_page(3999), "mmmcmxcix");
        assert_eq!(PageNumberFormat::UpperRoman.format_page(42), "XLII");
        assert_eq!(PageNumberFormat::UpperRoman.format_page(3999), "MMMCMXCIX");
        assert_eq!(PageNumberFormat::LowerLetter.format_page(1), "a");
        assert_eq!(PageNumberFormat::LowerLetter.format_page(27), "aa");
        assert_eq!(PageNumberFormat::UpperLetter.format_page(28), "AB");
        assert_eq!(PageNumberFormat::Decimal.format_page(105), "105");
        assert_eq!(PageNumberFormat::None.format_page(5), "");
    }
}
