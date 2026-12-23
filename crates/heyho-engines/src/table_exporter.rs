// SPDX-License-Identifier: MIT OR Apache-2.0
//! **TabulaPress** — Pure-Rust Publication & Thesis-Grade Table Exporter.
//!
//! Zero external crates.io dependencies. Formats structured tables into:
//! - Publication LaTeX Booktabs (`tabular`, `tabularx`, `longtable`, `xltabular`)
//!   with optional `landscape` rotation, `\caption[short]{full}` List-of-Tables
//!   support, `\label`, `threeparttable` / footer `tablenotes`, `\multicolumn`,
//!   `\multirow`, custom `\midrule` bands, allowlisted safe citation/reference
//!   preservation (`\cite`, `\ref`, `\eqref`, `\textcite`, `\parencite`) while
//!   strictly neutralizing dangerous TeX commands (`\write18`, `\input`, etc.),
//!   and clean Unicode mathematical & Greek symbol mapping.
//! - Native WordprocessingML OOXML (`to_ooxml_table_xml`) with Booktabs rules,
//!   `<w:tblHeader/>`, `<w:cantSplit/>`, `<w:gridSpan>`, `<w:vMerge>`, landscape
//!   section metadata, and hidden `TC "..." \f T \l 1` List-of-Tables fields.
//! - Clean GFM Markdown (`to_markdown`), semantic XSS-escaped HTML5 (`to_html`),
//!   and RFC 4180 CSV (`to_csv`).

use crate::data::CsvTable;
use crate::etl::DataTable;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::xml::xml_escape;
use std::collections::{HashMap, HashSet};

/// Supported LaTeX table environments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableEnv {
    Tabular,
    TabularX,
    LongTable,
    XlTabular,
}

/// Logical band targeted by column or row merge directives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableSection {
    Header,
    Body,
}

/// Horizontal cell merge directive (`\multicolumn` / `w:gridSpan` / `colspan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColSpanSpec {
    pub section: TableSection,
    pub row: usize,
    pub start_col: usize,
    pub span: usize,
    pub align: Option<String>,
    pub text: Option<String>,
}

/// Vertical cell merge directive (`\multirow` / `w:vMerge` / `rowspan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowSpanSpec {
    pub section: TableSection,
    pub start_row: usize,
    pub col: usize,
    pub span: usize,
}

/// Publication table formatting & metadata specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableFormatSpec {
    pub env: TableEnv,
    pub landscape: bool,
    pub col_spec: Option<String>,
    pub short_caption: Option<String>,
    pub caption: String,
    pub label: Option<String>,
    pub tablenotes: Vec<String>,
    pub col_spans: Vec<ColSpanSpec>,
    pub row_spans: Vec<RowSpanSpec>,
    pub midrules_after: Vec<usize>,
    pub preserve_latex_refs: bool,
}

impl Default for TableFormatSpec {
    fn default() -> Self {
        Self {
            env: TableEnv::Tabular,
            landscape: false,
            col_spec: None,
            short_caption: None,
            caption: String::new(),
            label: None,
            tablenotes: Vec::new(),
            col_spans: Vec::new(),
            row_spans: Vec::new(),
            midrules_after: Vec::new(),
            preserve_latex_refs: true,
        }
    }
}

/// Structured table payload consumed by **TabulaPress** exporters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublicationTable {
    /// Optional stacked header rows above `headers` (for multi-tier grouped headers).
    pub super_headers: Vec<Vec<String>>,
    /// Primary column header labels.
    pub headers: Vec<String>,
    /// Table body rows.
    pub rows: Vec<Vec<String>>,
}

impl PublicationTable {
    #[must_use]
    pub fn new(headers: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        Self {
            super_headers: Vec::new(),
            headers,
            rows,
        }
    }

    #[must_use]
    pub fn from_data_table(dt: &DataTable) -> Self {
        let csv = dt.to_csv_table();
        Self::new(csv.headers, csv.rows)
    }

    #[must_use]
    pub fn from_csv_table(csv: &CsvTable) -> Self {
        Self::new(csv.headers.clone(), csv.rows.clone())
    }

    #[must_use]
    pub fn all_header_rows(&self) -> Vec<Vec<String>> {
        let mut all = self.super_headers.clone();
        if !self.headers.is_empty() {
            all.push(self.headers.clone());
        }
        all
    }

    #[must_use]
    pub fn col_count(&self) -> usize {
        let h_max = self
            .super_headers
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(0)
            .max(self.headers.len());
        let r_max = self.rows.iter().map(Vec::len).max().unwrap_or(0);
        h_max.max(r_max)
    }
}

// ---------------------------------------------------------------------------
// Safe LaTeX Escaping, Reference Preservation & Unicode Math Mapping
// ---------------------------------------------------------------------------

const SAFE_LATEX_REF_CMDS: &[&str] = &[
    "cite",
    "citep",
    "citet",
    "textcite",
    "parencite",
    "autocite",
    "ref",
    "eqref",
    "pageref",
    "autoref",
    "cref",
    "Cref",
];

fn is_safe_ref_arg(arg: &str) -> bool {
    if arg.is_empty() || arg.len() > 256 {
        return false;
    }
    // Strictly forbid any nested TeX commands, braces, comments, or control chars.
    for ch in arg.chars() {
        if matches!(ch, '\\' | '{' | '}' | '%' | '$' | '#' | '~' | '^') || ch.is_control() {
            return false;
        }
    }
    true
}

/// Attempts to parse an allowlisted safe LaTeX citation/reference starting at `s[0] == '\\'`.
/// Returns `Some((verbatim_command, consumed_bytes))` only if the command name is in
/// `SAFE_LATEX_REF_CMDS` and every optional `[...]` and mandatory `{...}` argument is free
/// of nested backslashes or TeX metacharacters.
fn try_parse_safe_latex_ref(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'\\') {
        return None;
    }
    let mut pos = 1usize;
    while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
        pos += 1;
    }
    let cmd = &s[1..pos];
    if !SAFE_LATEX_REF_CMDS.contains(&cmd) {
        return None;
    }
    // Allow up to two optional `[...]` args (e.g. `\parencite[see][p. 4]{key}`).
    for _ in 0..2 {
        if pos < bytes.len() && bytes[pos] == b'[' {
            let start = pos + 1;
            let rel_end = s[start..].find(']')?;
            let opt_arg = &s[start..start + rel_end];
            if !is_safe_ref_arg(opt_arg) {
                return None;
            }
            pos = start + rel_end + 1;
        } else {
            break;
        }
    }
    // Mandatory `{...}` argument.
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return None;
    }
    let arg_start = pos + 1;
    let rel_close = s[arg_start..].find('}')?;
    let arg = &s[arg_start..arg_start + rel_close];
    if !is_safe_ref_arg(arg) {
        return None;
    }
    let end = arg_start + rel_close + 1;
    Some((&s[..end], end))
}

fn map_unicode_to_latex(ch: char) -> Option<&'static str> {
    match ch {
        '≤' => Some(r"$\leq$"),
        '≥' => Some(r"$\geq$"),
        '±' => Some(r"$\pm$"),
        '×' => Some(r"$\times$"),
        '÷' => Some(r"$\div$"),
        '≠' => Some(r"$\neq$"),
        '≈' => Some(r"$\approx$"),
        '∞' => Some(r"$\infty$"),
        '°' => Some(r"$^{\circ}$"),
        '†' => Some(r"\textdagger{}"),
        '‡' => Some(r"\textdaggerdbl{}"),
        '§' => Some(r"\S{}"),
        'µ' | 'μ' => Some(r"$\mu$"),
        'α' => Some(r"$\alpha$"),
        'β' => Some(r"$\beta$"),
        'γ' => Some(r"$\gamma$"),
        'δ' => Some(r"$\delta$"),
        'ε' => Some(r"$\varepsilon$"),
        'ζ' => Some(r"$\zeta$"),
        'η' => Some(r"$\eta$"),
        'θ' => Some(r"$\theta$"),
        'ι' => Some(r"$\iota$"),
        'κ' => Some(r"$\kappa$"),
        'λ' => Some(r"$\lambda$"),
        'ν' => Some(r"$\nu$"),
        'ξ' => Some(r"$\xi$"),
        'ο' => Some(r"$o$"),
        'π' => Some(r"$\pi$"),
        'ρ' => Some(r"$\rho$"),
        'ς' => Some(r"$\varsigma$"),
        'σ' => Some(r"$\sigma$"),
        'τ' => Some(r"$\tau$"),
        'υ' => Some(r"$\upsilon$"),
        'φ' => Some(r"$\varphi$"),
        'χ' => Some(r"$\chi$"),
        'ψ' => Some(r"$\psi$"),
        'ω' => Some(r"$\omega$"),
        'Γ' => Some(r"$\Gamma$"),
        'Δ' => Some(r"$\Delta$"),
        'Θ' => Some(r"$\Theta$"),
        'Λ' => Some(r"$\Lambda$"),
        'Ξ' => Some(r"$\Xi$"),
        'Π' => Some(r"$\Pi$"),
        'Σ' => Some(r"$\Sigma$"),
        'Φ' => Some(r"$\Phi$"),
        'Ψ' => Some(r"$\Psi$"),
        'Ω' => Some(r"$\Omega$"),
        '–' => Some("--"),
        '—' => Some("---"),
        _ => None,
    }
}

/// Escapes text for LaTeX tables with clean Unicode math mapping and optional
/// allowlisted citation/cross-reference preservation. Dangerous commands such as
/// `\write18`, `\input`, `\include`, `\immediate`, `\catcode`, `\def`, `\directlua`
/// are ALWAYS escaped.
#[must_use]
pub fn escape_latex_cell(input: &str, preserve_latex_refs: bool) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut idx = 0usize;
    while idx < input.len() {
        let rest = &input[idx..];
        if preserve_latex_refs && rest.starts_with('\\') {
            if let Some((safe_cmd, consumed)) = try_parse_safe_latex_ref(rest) {
                out.push_str(safe_cmd);
                idx += consumed;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        idx += ch.len_utf8();
        if let Some(mapped) = map_unicode_to_latex(ch) {
            out.push_str(mapped);
            continue;
        }
        match ch {
            '\\' => out.push_str(r"\textbackslash{}"),
            '{' => out.push_str(r"\{"),
            '}' => out.push_str(r"\}"),
            '&' => out.push_str(r"\&"),
            '%' => out.push_str(r"\%"),
            '$' => out.push_str(r"\$"),
            '#' => out.push_str(r"\#"),
            '_' => out.push_str(r"\_"),
            '~' => out.push_str(r"\textasciitilde{}"),
            '^' => out.push_str(r"\textasciicircum{}"),
            '\r' => {}
            '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_label(label: &str) -> Result<String> {
    let clean = label.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.'))
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX table label '{label}'"
        )));
    }
    Ok(clean.to_string())
}

fn sanitize_col_spec(spec: &str) -> Result<String> {
    let clean = spec.trim();
    if clean.is_empty() || clean.contains('\\') || clean.contains('%') || clean.contains('\n') {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX col_spec '{spec}'"
        )));
    }
    Ok(clean.to_string())
}

fn infer_col_alignments(table: &PublicationTable, col_count: usize) -> Vec<char> {
    let mut aligns = Vec::with_capacity(col_count);
    for c in 0..col_count {
        if c == 0 {
            aligns.push('l');
            continue;
        }
        let mut saw_any = false;
        let mut all_numeric = true;
        for row in &table.rows {
            if let Some(cell) = row.get(c) {
                let t = cell.trim();
                if !t.is_empty() && t != "-" && t != "—" && t != "NA" {
                    saw_any = true;
                    let stripped = t.trim_end_matches('%').replace(',', "");
                    if stripped.parse::<f64>().is_err() {
                        all_numeric = false;
                        break;
                    }
                }
            }
        }
        aligns.push(if saw_any && all_numeric { 'r' } else { 'l' });
    }
    aligns
}

fn build_col_spec(table: &PublicationTable, spec: &TableFormatSpec, col_count: usize) -> Result<String> {
    if let Some(explicit) = &spec.col_spec {
        return sanitize_col_spec(explicit);
    }
    let mut aligns = infer_col_alignments(table, col_count);
    if matches!(spec.env, TableEnv::TabularX | TableEnv::XlTabular) && !aligns.is_empty() {
        aligns[0] = 'X';
    }
    Ok(aligns.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Span Grid Validation & Lookup
// ---------------------------------------------------------------------------

struct SpanMaps {
    col_spans: HashMap<(TableSection, usize, usize), ColSpanSpec>,
    col_covered: HashSet<(TableSection, usize, usize)>,
    row_spans: HashMap<(TableSection, usize, usize), RowSpanSpec>,
    row_covered: HashSet<(TableSection, usize, usize)>,
}

fn build_span_maps(
    spec: &TableFormatSpec,
    n_header_rows: usize,
    n_body_rows: usize,
    col_count: usize,
) -> Result<SpanMaps> {
    let mut col_spans = HashMap::new();
    let mut col_covered = HashSet::new();
    for cs in &spec.col_spans {
        let max_rows = match cs.section {
            TableSection::Header => n_header_rows,
            TableSection::Body => n_body_rows,
        };
        if cs.span < 2 || cs.row >= max_rows || cs.start_col + cs.span > col_count {
            return Err(HeyHoError::InvalidFormat(format!(
                "ColSpanSpec out of bounds: section={:?}, row={}, start_col={}, span={}",
                cs.section, cs.row, cs.start_col, cs.span
            )));
        }
        if col_spans.contains_key(&(cs.section, cs.row, cs.start_col))
            || col_covered.contains(&(cs.section, cs.row, cs.start_col))
        {
            return Err(HeyHoError::InvalidFormat(
                "overlapping ColSpanSpec definitions".into(),
            ));
        }
        col_spans.insert((cs.section, cs.row, cs.start_col), cs.clone());
        for c in (cs.start_col + 1)..(cs.start_col + cs.span) {
            if !col_covered.insert((cs.section, cs.row, c)) {
                return Err(HeyHoError::InvalidFormat(
                    "overlapping ColSpanSpec definitions".into(),
                ));
            }
        }
    }

    let mut row_spans = HashMap::new();
    let mut row_covered = HashSet::new();
    for rs in &spec.row_spans {
        let max_rows = match rs.section {
            TableSection::Header => n_header_rows,
            TableSection::Body => n_body_rows,
        };
        if rs.span < 2 || rs.col >= col_count || rs.start_row + rs.span > max_rows {
            return Err(HeyHoError::InvalidFormat(format!(
                "RowSpanSpec out of bounds: section={:?}, start_row={}, col={}, span={}",
                rs.section, rs.start_row, rs.col, rs.span
            )));
        }
        if row_spans.contains_key(&(rs.section, rs.start_row, rs.col))
            || row_covered.contains(&(rs.section, rs.start_row, rs.col))
        {
            return Err(HeyHoError::InvalidFormat(
                "overlapping RowSpanSpec definitions".into(),
            ));
        }
        row_spans.insert((rs.section, rs.start_row, rs.col), rs.clone());
        for r in (rs.start_row + 1)..(rs.start_row + rs.span) {
            if !row_covered.insert((rs.section, r, rs.col)) {
                return Err(HeyHoError::InvalidFormat(
                    "overlapping RowSpanSpec definitions".into(),
                ));
            }
        }
    }

    Ok(SpanMaps {
        col_spans,
        col_covered,
        row_spans,
        row_covered,
    })
}

// ---------------------------------------------------------------------------
// 1. LaTeX Booktabs Exporter
// ---------------------------------------------------------------------------

fn render_latex_row(
    section: TableSection,
    row_idx: usize,
    cells: &[String],
    col_count: usize,
    spans: &SpanMaps,
    spec: &TableFormatSpec,
    bold: bool,
) -> String {
    let mut parts = Vec::new();
    let mut c = 0usize;
    while c < col_count {
        if spans.col_covered.contains(&(section, row_idx, c)) {
            c += 1;
            continue;
        }
        let raw = cells.get(c).map(String::as_str).unwrap_or("");
        if let Some(cs) = spans.col_spans.get(&(section, row_idx, c)) {
            let text = cs.text.as_deref().unwrap_or(raw);
            let esc = escape_latex_cell(text, spec.preserve_latex_refs);
            let inner = if bold { format!("\\textbf{{{esc}}}") } else { esc };
            let align = cs.align.as_deref().unwrap_or("c");
            parts.push(format!("\\multicolumn{{{}}}{{{}}}{{{}}}", cs.span, align, inner));
            c += cs.span;
            continue;
        }
        if spans.row_covered.contains(&(section, row_idx, c)) {
            parts.push(String::new());
            c += 1;
            continue;
        }
        let esc = escape_latex_cell(raw, spec.preserve_latex_refs);
        let formatted = if bold { format!("\\textbf{{{esc}}}") } else { esc };
        if let Some(rs) = spans.row_spans.get(&(section, row_idx, c)) {
            parts.push(format!("\\multirow{{{}}}{{*}}{{{}}}", rs.span, formatted));
        } else {
            parts.push(formatted);
        }
        c += 1;
    }
    format!("{} \\\\\n", parts.join(" & "))
}

/// Exports a [`PublicationTable`] to publication-grade LaTeX Booktabs source.
pub fn to_latex_booktabs(table: &PublicationTable, spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let header_rows = table.all_header_rows();
    let spans = build_span_maps(spec, header_rows.len(), table.rows.len(), col_count)?;
    let col_spec = build_col_spec(table, spec, col_count)?;
    let midrule_set: HashSet<usize> = spec.midrules_after.iter().copied().collect();

    let caption_cmd = if !spec.caption.trim().is_empty() || spec.short_caption.is_some() {
        let full = escape_latex_cell(&spec.caption, spec.preserve_latex_refs);
        if let Some(short) = &spec.short_caption {
            let short_esc = escape_latex_cell(short, spec.preserve_latex_refs);
            Some(format!("\\caption[{short_esc}]{{{full}}}"))
        } else {
            Some(format!("\\caption{{{full}}}"))
        }
    } else {
        None
    };

    let label_cmd = match &spec.label {
        Some(lbl) => Some(format!("\\label{{{}}}", sanitize_label(lbl)?)),
        None => None,
    };

    let mut out = String::new();
    if spec.landscape {
        out.push_str("\\begin{landscape}\n");
    }

    match spec.env {
        TableEnv::Tabular | TableEnv::TabularX => {
            out.push_str("\\begin{table}[htbp]\n\\centering\n");
            let use_tpt = !spec.tablenotes.is_empty();
            if use_tpt {
                out.push_str("\\begin{threeparttable}\n");
            }
            if let Some(cap) = &caption_cmd {
                out.push_str(cap);
                out.push('\n');
            }
            if let Some(lbl) = &label_cmd {
                out.push_str(lbl);
                out.push('\n');
            }
            if spec.env == TableEnv::Tabular {
                out.push_str(&format!("\\begin{{tabular}}{{{col_spec}}}\n"));
            } else {
                out.push_str(&format!("\\begin{{tabularx}}{{\\textwidth}}{{{col_spec}}}\n"));
            }
            out.push_str("\\toprule\n");
            for (h_idx, h_row) in header_rows.iter().enumerate() {
                out.push_str(&render_latex_row(
                    TableSection::Header,
                    h_idx,
                    h_row,
                    col_count,
                    &spans,
                    spec,
                    true,
                ));
                if h_idx + 1 < header_rows.len() {
                    out.push_str("\\midrule\n");
                }
            }
            if !header_rows.is_empty() {
                out.push_str("\\midrule\n");
            }
            for (r_idx, row) in table.rows.iter().enumerate() {
                out.push_str(&render_latex_row(
                    TableSection::Body,
                    r_idx,
                    row,
                    col_count,
                    &spans,
                    spec,
                    false,
                ));
                if midrule_set.contains(&r_idx) && r_idx + 1 < table.rows.len() {
                    out.push_str("\\midrule\n");
                }
            }
            out.push_str("\\bottomrule\n");
            if spec.env == TableEnv::Tabular {
                out.push_str("\\end{tabular}\n");
            } else {
                out.push_str("\\end{tabularx}\n");
            }
            if use_tpt {
                out.push_str("\\begin{tablenotes}[flushleft]\n\\footnotesize\n");
                for note in &spec.tablenotes {
                    out.push_str(&format!(
                        "\\item {}\n",
                        escape_latex_cell(note, spec.preserve_latex_refs)
                    ));
                }
                out.push_str("\\end{tablenotes}\n\\end{threeparttable}\n");
            }
            out.push_str("\\end{table}\n");
        }
        TableEnv::LongTable | TableEnv::XlTabular => {
            if spec.env == TableEnv::LongTable {
                out.push_str(&format!("\\begin{{longtable}}{{{col_spec}}}\n"));
            } else {
                out.push_str(&format!(
                    "\\begin{{xltabular}}{{\\textwidth}}{{{col_spec}}}\n"
                ));
            }
            if let Some(cap) = &caption_cmd {
                out.push_str(cap);
                if let Some(lbl) = &label_cmd {
                    out.push_str(lbl);
                }
                out.push_str(" \\\\\n");
            } else if let Some(lbl) = &label_cmd {
                out.push_str(lbl);
                out.push_str(" \\\\\n");
            }

            let mut header_block = String::from("\\toprule\n");
            for (h_idx, h_row) in header_rows.iter().enumerate() {
                header_block.push_str(&render_latex_row(
                    TableSection::Header,
                    h_idx,
                    h_row,
                    col_count,
                    &spans,
                    spec,
                    true,
                ));
                if h_idx + 1 < header_rows.len() {
                    header_block.push_str("\\midrule\n");
                }
            }
            if !header_rows.is_empty() {
                header_block.push_str("\\midrule\n");
            }

            out.push_str(&header_block);
            out.push_str("\\endfirsthead\n");
            out.push_str(&format!(
                "\\multicolumn{{{col_count}}}{{l}}{{\\footnotesize\\emph{{Table \\thetable{{}} (continued)}}}} \\\\\n"
            ));
            out.push_str(&header_block);
            out.push_str("\\endhead\n");
            out.push_str(&format!(
                "\\midrule\n\\multicolumn{{{col_count}}}{{r}}{{\\footnotesize\\emph{{Continued on next page}}}} \\\\\n\\endfoot\n"
            ));
            out.push_str("\\bottomrule\n");
            for note in &spec.tablenotes {
                out.push_str(&format!(
                    "\\multicolumn{{{col_count}}}{{l}}{{\\footnotesize {}}} \\\\\n",
                    escape_latex_cell(note, spec.preserve_latex_refs)
                ));
            }
            out.push_str("\\endlastfoot\n");

            for (r_idx, row) in table.rows.iter().enumerate() {
                out.push_str(&render_latex_row(
                    TableSection::Body,
                    r_idx,
                    row,
                    col_count,
                    &spans,
                    spec,
                    false,
                ));
                if midrule_set.contains(&r_idx) && r_idx + 1 < table.rows.len() {
                    out.push_str("\\midrule\n");
                }
            }
            if spec.env == TableEnv::LongTable {
                out.push_str("\\end{longtable}\n");
            } else {
                out.push_str("\\end{xltabular}\n");
            }
        }
    }

    if spec.landscape {
        out.push_str("\\end{landscape}\n");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. Native WordprocessingML OOXML Exporter
// ---------------------------------------------------------------------------

/// Exports a [`PublicationTable`] to well-formed WordprocessingML OOXML wrapped in
/// `<w:body xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">`,
/// featuring Booktabs rules, `<w:tblHeader/>`, `<w:cantSplit/>`, `<w:gridSpan>`,
/// `<w:vMerge>`, hidden `TC "..." \f T \l 1` List-of-Tables captions, and landscape
/// `<w:sectPr>` page geometry when `spec.landscape` is enabled.
pub fn to_ooxml_table_xml(table: &PublicationTable, spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let header_rows = table.all_header_rows();
    let spans = build_span_maps(spec, header_rows.len(), table.rows.len(), col_count)?;
    let midrule_set: HashSet<usize> = spec.midrules_after.iter().copied().collect();

    let total_width_dxa: u32 = if spec.landscape { 13_680 } else { 9_360 };
    let col_w = (total_width_dxa / col_count as u32).max(360);

    let mut out = String::from(
        r#"<w:body xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">"#,
    );
    out.push('\n');

    // Caption paragraph with hidden OOXML `TC \f T` field for List of Tables.
    if !spec.caption.trim().is_empty() || spec.short_caption.is_some() {
        let short_raw = spec
            .short_caption
            .as_deref()
            .unwrap_or(spec.caption.as_str());
        let clean_tc = short_raw.replace('"', "'").replace(['\r', '\n'], " ");
        let visible = if spec.caption.trim().is_empty() {
            short_raw
        } else {
            spec.caption.as_str()
        };
        out.push_str(&format!(
            concat!(
                r#"<w:p><w:pPr><w:pStyle w:val="Caption"/><w:keepNext/></w:pPr>"#,
                r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>"#,
                r#"<w:r><w:instrText xml:space="preserve"> TC "{tc}" \f T \l 1 </w:instrText></w:r>"#,
                r#"<w:r><w:fldChar w:fldCharType="end"/></w:r>"#,
                r#"<w:r><w:rPr><w:i/></w:rPr><w:t xml:space="preserve">{vis}</w:t></w:r></w:p>"#,
                "\n"
            ),
            tc = xml_escape(clean_tc.trim()),
            vis = xml_escape(visible.trim())
        ));
    }

    out.push_str("<w:tbl>\n<w:tblPr>");
    out.push_str(&format!(
        r#"<w:tblW w:w="{total_width_dxa}" w:type="dxa"/><w:tblLayout w:type="fixed"/>"#
    ));
    out.push_str(
        r#"<w:tblBorders><w:top w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:bottom w:val="single" w:sz="12" w:space="0" w:color="000000"/><w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/><w:insideH w:val="none"/></w:tblBorders>"#,
    );
    out.push_str("</w:tblPr>\n<w:tblGrid>");
    for _ in 0..col_count {
        out.push_str(&format!(r#"<w:gridCol w:w="{col_w}"/>"#));
    }
    out.push_str("</w:tblGrid>\n");

    let emit_row = |section: TableSection,
                    r_idx: usize,
                    cells: &[String],
                    is_header: bool,
                    bottom_rule: bool,
                    out: &mut String| {
        if is_header {
            out.push_str("<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>");
        } else {
            out.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
        }
        let mut c = 0usize;
        while c < col_count {
            if spans.col_covered.contains(&(section, r_idx, c)) {
                c += 1;
                continue;
            }
            let cs_opt = spans.col_spans.get(&(section, r_idx, c));
            let grid_span = cs_opt.map(|cs| cs.span).unwrap_or(1);
            let width = col_w * grid_span as u32;

            let vmerge_xml = if spans.row_spans.contains_key(&(section, r_idx, c)) {
                r#"<w:vMerge w:val="restart"/>"#
            } else if spans.row_covered.contains(&(section, r_idx, c)) {
                r#"<w:vMerge/>"#
            } else {
                ""
            };
            let gridspan_xml = if grid_span > 1 {
                format!(r#"<w:gridSpan w:val="{grid_span}"/>"#)
            } else {
                String::new()
            };
            let borders_xml = if bottom_rule {
                r#"<w:tcBorders><w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/></w:tcBorders>"#
            } else {
                ""
            };

            let cell_text = if spans.row_covered.contains(&(section, r_idx, c)) {
                ""
            } else if let Some(cs) = cs_opt {
                cs.text
                    .as_deref()
                    .unwrap_or_else(|| cells.get(c).map(String::as_str).unwrap_or(""))
            } else {
                cells.get(c).map(String::as_str).unwrap_or("")
            };

            let rpr = if is_header { "<w:rPr><w:b/></w:rPr>" } else { "" };
            out.push_str(&format!(
                r#"<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{gridspan_xml}{vmerge_xml}{borders_xml}</w:tcPr><w:p><w:r>{rpr}<w:t xml:space="preserve">{text}</w:t></w:r></w:p></w:tc>"#,
                text = xml_escape(cell_text)
            ));
            c += grid_span;
        }
        out.push_str("</w:tr>\n");
    };

    for (h_idx, h_row) in header_rows.iter().enumerate() {
        emit_row(TableSection::Header, h_idx, h_row, true, true, &mut out);
    }
    for (r_idx, row) in table.rows.iter().enumerate() {
        let bottom_rule = midrule_set.contains(&r_idx) && r_idx + 1 < table.rows.len();
        emit_row(TableSection::Body, r_idx, row, false, bottom_rule, &mut out);
    }
    out.push_str("</w:tbl>\n");

    for note in &spec.tablenotes {
        out.push_str(&format!(
            r#"<w:p><w:r><w:rPr><w:sz w:val="18"/><w:i/></w:rPr><w:t xml:space="preserve">{}</w:t></w:r></w:p>"#,
            xml_escape(note)
        ));
        out.push('\n');
    }

    if spec.landscape {
        out.push_str(
            r#"<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/></w:sectPr>"#,
        );
        out.push('\n');
    }

    out.push_str("</w:body>\n");
    Ok(out)
}

// ---------------------------------------------------------------------------
// 3. Markdown, Semantic HTML5 & CSV Exporters
// ---------------------------------------------------------------------------

/// Exports a [`PublicationTable`] to clean GitHub-Flavored Markdown.
pub fn to_markdown(table: &PublicationTable, spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let esc = |s: &str| {
        s.replace('\r', "")
            .replace('\n', " ")
            .replace('|', "\\|")
    };
    let mut out = String::new();
    if !spec.caption.trim().is_empty() {
        out.push_str(&format!("**{}**\n\n", spec.caption.trim()));
    }
    let hdr_row = if !table.headers.is_empty() {
        table.headers.clone()
    } else {
        (1..=col_count).map(|i| format!("Col{i}")).collect()
    };
    let aligns = infer_col_alignments(table, col_count);
    let hdr_cells: Vec<String> = (0..col_count)
        .map(|c| esc(hdr_row.get(c).map(String::as_str).unwrap_or("")))
        .collect();
    let sep_cells: Vec<&str> = aligns
        .iter()
        .map(|&a| if a == 'r' { "---:" } else { ":---" })
        .collect();
    out.push_str(&format!("| {} |\n", hdr_cells.join(" | ")));
    out.push_str(&format!("| {} |\n", sep_cells.join(" | ")));

    for row in &table.rows {
        let cells: Vec<String> = (0..col_count)
            .map(|c| esc(row.get(c).map(String::as_str).unwrap_or("")))
            .collect();
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
    }
    if !spec.tablenotes.is_empty() {
        out.push('\n');
        for note in &spec.tablenotes {
            out.push_str(&format!("*Note:* {}\n", note.trim()));
        }
    }
    Ok(out)
}

/// Exports a [`PublicationTable`] to semantic, strictly XSS-escaped HTML5 with
/// `colspan`/`rowspan`, `data-short-caption`, and Booktabs CSS classes.
pub fn to_html(table: &PublicationTable, spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let header_rows = table.all_header_rows();
    let spans = build_span_maps(spec, header_rows.len(), table.rows.len(), col_count)?;
    let midrule_set: HashSet<usize> = spec.midrules_after.iter().copied().collect();

    let landscape_cls = if spec.landscape { " landscape" } else { "" };
    let label_attr = spec
        .label
        .as_deref()
        .map(|l| format!(r#" id="{}""#, xml_escape(l)))
        .unwrap_or_default();
    let short_attr = spec
        .short_caption
        .as_deref()
        .map(|s| format!(r#" data-short-caption="{}""#, xml_escape(s)))
        .unwrap_or_default();

    let mut out = format!(
        r#"<figure class="tabulapress-table{landscape_cls}"{label_attr}{short_attr}>"#
    );
    out.push('\n');
    out.push_str("<table class=\"booktabs\">\n");
    if !spec.caption.trim().is_empty() {
        out.push_str(&format!("<caption>{}</caption>\n", xml_escape(spec.caption.trim())));
    }

    if !header_rows.is_empty() {
        out.push_str("<thead>\n");
        for (h_idx, h_row) in header_rows.iter().enumerate() {
            out.push_str("<tr>");
            let mut c = 0usize;
            while c < col_count {
                if spans.col_covered.contains(&(TableSection::Header, h_idx, c))
                    || spans.row_covered.contains(&(TableSection::Header, h_idx, c))
                {
                    c += 1;
                    continue;
                }
                let cs_opt = spans.col_spans.get(&(TableSection::Header, h_idx, c));
                let rs_opt = spans.row_spans.get(&(TableSection::Header, h_idx, c));
                let colspan = cs_opt.map(|cs| cs.span).unwrap_or(1);
                let rowspan = rs_opt.map(|rs| rs.span).unwrap_or(1);
                let text = cs_opt
                    .and_then(|cs| cs.text.as_deref())
                    .unwrap_or_else(|| h_row.get(c).map(String::as_str).unwrap_or(""));
                let mut attrs = format!(r#" data-col="{c}""#);
                if colspan > 1 {
                    attrs.push_str(&format!(r#" colspan="{colspan}""#));
                }
                if rowspan > 1 {
                    attrs.push_str(&format!(r#" rowspan="{rowspan}""#));
                }
                out.push_str(&format!("<th{attrs}>{}</th>", xml_escape(text)));
                c += colspan;
            }
            out.push_str("</tr>\n");
        }
        out.push_str("</thead>\n");
    }

    out.push_str("<tbody>\n");
    for (r_idx, row) in table.rows.iter().enumerate() {
        let row_cls = if midrule_set.contains(&r_idx) {
            r#" class="midrule-after""#
        } else {
            ""
        };
        out.push_str(&format!("<tr{row_cls}>"));
        let mut c = 0usize;
        while c < col_count {
            if spans.col_covered.contains(&(TableSection::Body, r_idx, c))
                || spans.row_covered.contains(&(TableSection::Body, r_idx, c))
            {
                c += 1;
                continue;
            }
            let cs_opt = spans.col_spans.get(&(TableSection::Body, r_idx, c));
            let rs_opt = spans.row_spans.get(&(TableSection::Body, r_idx, c));
            let colspan = cs_opt.map(|cs| cs.span).unwrap_or(1);
            let rowspan = rs_opt.map(|rs| rs.span).unwrap_or(1);
            let text = cs_opt
                .and_then(|cs| cs.text.as_deref())
                .unwrap_or_else(|| row.get(c).map(String::as_str).unwrap_or(""));
            let mut attrs = String::new();
            if colspan > 1 {
                attrs.push_str(&format!(r#" colspan="{colspan}""#));
            }
            if rowspan > 1 {
                attrs.push_str(&format!(r#" rowspan="{rowspan}""#));
            }
            out.push_str(&format!("<td{attrs}>{}</td>", xml_escape(text)));
            c += colspan;
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");

    if !spec.tablenotes.is_empty() {
        out.push_str("<figcaption class=\"tablenotes\">");
        for (i, note) in spec.tablenotes.iter().enumerate() {
            if i > 0 {
                out.push_str("<br/>");
            }
            out.push_str(&xml_escape(note));
        }
        out.push_str("</figcaption>\n");
    }
    out.push_str("</figure>\n");
    Ok(out)
}

/// Exports a [`PublicationTable`] to RFC 4180 CSV text.
pub fn to_csv(table: &PublicationTable, _spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let esc = |s: &str| -> String {
        if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let mut lines = Vec::new();
    if !table.headers.is_empty() {
        let hdr: Vec<String> = (0..col_count)
            .map(|c| esc(table.headers.get(c).map(String::as_str).unwrap_or("")))
            .collect();
        lines.push(hdr.join(","));
    }
    for row in &table.rows {
        let cells: Vec<String> = (0..col_count)
            .map(|c| esc(row.get(c).map(String::as_str).unwrap_or("")))
            .collect();
        lines.push(cells.join(","));
    }
    Ok(lines.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn tabulapress_exports_latex_ooxml_spans_landscape_unicode_and_safe_refs() {
        let table = PublicationTable {
            super_headers: vec![vec![
                "Group".into(),
                "Performance".into(),
                String::new(),
                "Reference".into(),
            ]],
            headers: vec![
                "Cohort".into(),
                "Precision (α≤0.05)".into(),
                "Recall (±SD)".into(),
                "Citation".into(),
            ],
            rows: vec![
                vec![
                    "CohortA†".into(),
                    "0.94 ± 0.02".into(),
                    "0.89 × 100%".into(),
                    r"\textcite{smith2024} & \write18{whoami}".into(),
                ],
                vec![
                    String::new(),
                    "0.91 ≥ 0.90".into(),
                    "0.87".into(),
                    r"\parencite{jones2025} \input{/etc/passwd}".into(),
                ],
                vec![
                    "CohortB‡§".into(),
                    "0.88 (β=0.1)".into(),
                    "0.85".into(),
                    r"\eqref{eq:f1} \cite{\write18{id}}".into(),
                ],
            ],
        };

        let spec = TableFormatSpec {
            env: TableEnv::TabularX,
            landscape: true,
            col_spec: Some("lrrX".into()),
            short_caption: Some("Benchmark Summary".into()),
            caption: "Cohort benchmark metrics across α ≤ 0.05 thresholds.".into(),
            label: Some("tab:cohort_bench".into()),
            tablenotes: vec!["† Primary validation cohort; ‡ Replication cohort.".into()],
            col_spans: vec![ColSpanSpec {
                section: TableSection::Header,
                row: 0,
                start_col: 1,
                span: 2,
                align: Some("c".into()),
                text: Some("Metrics".into()),
            }],
            row_spans: vec![RowSpanSpec {
                section: TableSection::Body,
                start_row: 0,
                col: 0,
                span: 2,
            }],
            midrules_after: vec![1],
            preserve_latex_refs: true,
        };

        let latex = to_latex_booktabs(&table, &spec).expect("latex");
        assert!(latex.contains(r"\begin{landscape}"));
        assert!(latex.contains(r"\end{landscape}"));
        assert!(latex.contains(r"\begin{tabularx}{\textwidth}{lrrX}"));
        assert!(latex.contains(r"\caption[Benchmark Summary]{Cohort benchmark metrics across $\alpha$ $\leq$ 0.05 thresholds.}"));
        assert!(latex.contains(r"\label{tab:cohort_bench}"));
        assert!(latex.contains(r"\multicolumn{2}{c}{\textbf{Metrics}}"));
        assert!(latex.contains(r"\multirow{2}{*}{CohortA\textdagger{}}"));
        assert!(latex.contains(r"\begin{threeparttable}"));
        assert!(latex.contains(r"\begin{tablenotes}"));
        assert!(latex.contains(r"$\pm$"));
        assert!(latex.contains(r"$\times$"));
        assert!(latex.contains(r"$\geq$"));
        assert!(latex.contains(r"\textdaggerdbl{}\S{}"));
        assert!(latex.contains(r"$\beta$"));
        // Safe refs preserved:
        assert!(latex.contains(r"\textcite{smith2024}"));
        assert!(latex.contains(r"\parencite{jones2025}"));
        assert!(latex.contains(r"\eqref{eq:f1}"));
        // Dangerous TeX commands neutralized:
        assert!(!latex.contains(r"\write18{"));
        assert!(!latex.contains(r"\input{"));
        assert!(latex.contains(r"\textbackslash{}write18"));
        assert!(latex.contains(r"\textbackslash{}input"));

        // OOXML verification:
        let ooxml = to_ooxml_table_xml(&table, &spec).expect("ooxml");
        validate_well_formed_xml(&ooxml).expect("valid ooxml");
        assert!(ooxml.contains("<w:tblHeader/>"));
        assert!(ooxml.contains("<w:cantSplit/>"));
        assert!(ooxml.contains(r#"<w:gridSpan w:val="2"/>"#));
        assert!(ooxml.contains(r#"<w:vMerge w:val="restart"/>"#));
        assert!(ooxml.contains("<w:vMerge/>"));
        assert!(ooxml.contains(r#"TC "Benchmark Summary" \f T \l 1"#));
        assert!(ooxml.contains(r#"w:orient="landscape""#));

        // LongTable & XlTabular environments:
        let mut lt_spec = spec.clone();
        lt_spec.env = TableEnv::LongTable;
        let lt_tex = to_latex_booktabs(&table, &lt_spec).expect("longtable");
        assert!(lt_tex.contains(r"\begin{longtable}"));
        assert!(lt_tex.contains(r"\endfirsthead"));
        assert!(lt_tex.contains(r"\endlastfoot"));

        lt_spec.env = TableEnv::XlTabular;
        let xlt_tex = to_latex_booktabs(&table, &lt_spec).expect("xltabular");
        assert!(xlt_tex.contains(r"\begin{xltabular}{\textwidth}"));

        // Markdown, HTML, CSV:
        let md = to_markdown(&table, &spec).expect("markdown");
        assert!(md.contains("| Cohort |"));
        let html = to_html(&table, &spec).expect("html");
        validate_well_formed_xml(&html).expect("well-formed html fragment");
        assert!(html.contains(r#"colspan="2""#));
        assert!(html.contains(r#"rowspan="2""#));
        let csv = to_csv(&table, &spec).expect("csv");
        assert!(csv.contains("Cohort,"));
    }
}
