// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **TabulaPress** — Publication LaTeX Booktabs, OOXML, Markdown, HTML5 & CSV Table Exporters.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict TeX command allowlist neutralizing dangerous primitives (`\write18`, `\input`, `\catcode`, `\directlua`); validated `\label`/`col_spec` syntax; strict `xml_escape` XSS protection in OOXML and HTML5 outputs.
//! - **Key Public APIs:** `TableEnv`, `TableSection`, `ColSpanSpec`, `RowSpanSpec`, `TableFormatSpec`, `PublicationTable`, `escape_latex_cell`, `parse_latex_table_source`, `to_latex_booktabs`, `to_ooxml_table_xml`, `to_markdown`, `to_html`, `to_csv`
//!
//! Formats structured tables into LaTeX Booktabs (`tabular`, `tabularx`, `longtable`,
//! `xltabular`), native OOXML WordprocessingML (`<w:tblHeader/>`, `<w:cantSplit/>`,
//! `<w:gridSpan>`, `<w:vMerge>`), GFM Markdown, semantic HTML5, and RFC 4180 CSV.

use crate::calc_notebook::neutralize_formula_cell;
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
    /// Optional highlighted body rows as `(body_row_idx, latex_color_name)` (e.g. `"processfill"`).
    pub highlight_rows: Vec<(usize, String)>,
    /// Optional bold body cells as `(body_row_idx, col_idx)`.
    pub bold_cells: Vec<(usize, usize)>,
    /// Optional italic body cells as `(body_row_idx, col_idx)`.
    pub italic_cells: Vec<(usize, usize)>,
    pub preserve_latex_refs: bool,
    /// Emit `\begin{threeparttable}` / `\begin{tablenotes}` wrapper when `tablenotes` is non-empty.
    /// Defaults to `false` so exported Booktabs `.tex` tables compile inside standard `main.tex`
    /// templates that do not load `threeparttable`.
    pub use_threeparttable: bool,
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
            highlight_rows: Vec::new(),
            bold_cells: Vec::new(),
            italic_cells: Vec::new(),
            preserve_latex_refs: true,
            use_threeparttable: false,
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

// Explicit command allowlist for safe LaTeX citation/cross-reference passthrough; every
// non-allowlisted command (`\write18`, `\input`, `\include`, `\directlua`) is escaped.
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
        '→' => Some(r"$\rightarrow$"),
        '←' => Some(r"$\leftarrow$"),
        '↔' => Some(r"$\leftrightarrow$"),
        '⇒' => Some(r"$\Rightarrow$"),
        '⇐' => Some(r"$\Leftarrow$"),
        '⇔' => Some(r"$\Leftrightarrow$"),
        '·' => Some(r"$\cdot$"),
        '…' => Some(r"\ldots{}"),
        '∼' => Some(r"$\sim$"),
        '∣' => Some(r"$\mid$"),
        '−' => Some("-"),
        '∈' => Some(r"$\in$"),
        '∉' => Some(r"$\notin$"),
        '∨' => Some(r"$\lor$"),
        '∧' => Some(r"$\land$"),
        '⊂' => Some(r"$\subset$"),
        '⊆' => Some(r"$\subseteq$"),
        '∪' => Some(r"$\cup$"),
        '∩' => Some(r"$\cap$"),
        _ => None,
    }
}

fn unicode_sup_char(c: char) -> Option<char> {
    match c {
        '⁰' => Some('0'),
        '¹' => Some('1'),
        '²' => Some('2'),
        '³' => Some('3'),
        '⁴' => Some('4'),
        '⁵' => Some('5'),
        '⁶' => Some('6'),
        '⁷' => Some('7'),
        '⁸' => Some('8'),
        '⁹' => Some('9'),
        '⁻' => Some('-'),
        '⁺' => Some('+'),
        _ => None,
    }
}

fn unicode_sub_char(c: char) -> Option<char> {
    match c {
        '₀' => Some('0'),
        '₁' => Some('1'),
        '₂' => Some('2'),
        '₃' => Some('3'),
        '₄' => Some('4'),
        '₅' => Some('5'),
        '₆' => Some('6'),
        '₇' => Some('7'),
        '₈' => Some('8'),
        '₉' => Some('9'),
        'ᵢ' => Some('i'),
        'ⱼ' => Some('j'),
        _ => None,
    }
}

/// Attempts to match a strictly allowlisted non-executable LaTeX symbol command (arrows or
/// control space `\ `) starting at `s[0] == '\\'`.
fn try_parse_safe_latex_symbol(s: &str) -> Option<(&'static str, usize)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'\\') {
        return None;
    }
    if bytes.get(1) == Some(&b' ') {
        return Some((" ", 2));
    }
    const SAFE_SYMBOLS: &[(&str, &str)] = &[
        ("\\leftrightarrow", r"$\leftrightarrow$"),
        ("\\Leftrightarrow", r"$\Leftrightarrow$"),
        ("\\rightarrow", r"$\rightarrow$"),
        ("\\Rightarrow", r"$\Rightarrow$"),
        ("\\leftarrow", r"$\leftarrow$"),
        ("\\Leftarrow", r"$\Leftarrow$"),
        ("\\to", r"$\rightarrow$"),
    ];
    for &(cmd, rep) in SAFE_SYMBOLS {
        if s.starts_with(cmd) {
            let end = cmd.len();
            if bytes.get(end).is_none_or(|b| !b.is_ascii_alphabetic()) {
                let consumed = if s[end..].starts_with("{}") {
                    end + 2
                } else {
                    end
                };
                return Some((rep, consumed));
            }
        }
    }
    None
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
            if let Some((safe_sym, consumed)) = try_parse_safe_latex_symbol(rest) {
                out.push_str(safe_sym);
                idx += consumed;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        if unicode_sup_char(ch).is_some() {
            let mut sup = String::new();
            while idx < input.len() {
                let c = input[idx..].chars().next().unwrap();
                if let Some(m) = unicode_sup_char(c) {
                    sup.push(m);
                    idx += c.len_utf8();
                } else {
                    break;
                }
            }
            out.push_str(&format!("$^{{{sup}}}$"));
            continue;
        }
        if unicode_sub_char(ch).is_some() {
            let mut sub = String::new();
            while idx < input.len() {
                let c = input[idx..].chars().next().unwrap();
                if let Some(m) = unicode_sub_char(c) {
                    sub.push(m);
                    idx += c.len_utf8();
                } else {
                    break;
                }
            }
            out.push_str(&format!("$_{{{sub}}}$"));
            continue;
        }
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
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes a LaTeX optional `\caption[...]` short caption by neutralizing all TeX commands/primitives
/// (including `^^`) and wrapping `[` / `]` as `{[}` / `{]}` so optional-argument breakout is impossible.
fn escape_latex_short_caption(input: &str) -> String {
    let escaped = escape_latex_cell(input, false);
    let mut out = String::with_capacity(escaped.len() + 8);
    for ch in escaped.chars() {
        match ch {
            '[' => out.push_str("{[}"),
            ']' => out.push_str("{]}"),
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

/// Parses a validated LaTeX column width specifier `{<finite_positive>(cm|mm|in|em|pt|ex)}`
/// starting at `brace_pos` (which must point to `'{'`), returning the byte index immediately
/// after the matching `'}'`.
fn parse_validated_latex_width(s: &str, brace_pos: usize, ctx: &str) -> Result<usize> {
    let bytes = s.as_bytes();
    if brace_pos >= bytes.len() || bytes[brace_pos] != b'{' {
        return Err(HeyHoError::InvalidFormat(format!(
            "{ctx}: expected {{<width><unit>}}"
        )));
    }
    let start = brace_pos + 1;
    let Some(rel_close) = s[start..].find('}') else {
        return Err(HeyHoError::InvalidFormat(format!(
            "{ctx}: unclosed width specifier"
        )));
    };
    let inner = &s[start..start + rel_close];
    const ALLOWED_UNITS: &[&str] = &["cm", "mm", "in", "em", "pt", "ex"];
    let Some(unit) = ALLOWED_UNITS.iter().copied().find(|u| inner.ends_with(u)) else {
        return Err(HeyHoError::InvalidFormat(format!(
            "{ctx}: width unit must be one of cm, mm, in, em, pt, ex"
        )));
    };
    let num_str = &inner[..inner.len() - unit.len()];
    let dot_count = num_str.bytes().filter(|&b| b == b'.').count();
    let has_digit = num_str.bytes().any(|b| b.is_ascii_digit());
    let valid_chars = num_str.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if !has_digit || dot_count > 1 || !valid_chars {
        return Err(HeyHoError::InvalidFormat(format!(
            "{ctx}: width must be a finite positive decimal"
        )));
    }
    let val: f64 = num_str
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("{ctx}: unparseable width")))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "{ctx}: width must be finite and positive"
        )));
    }
    Ok(start + rel_close + 1)
}

/// Strictly validates a LaTeX `col_spec` against an explicit allowlist grammar:
/// only `l`/`c`/`r`/`X`/`S`, vertical rules `|`, ASCII spaces, and validated width specs
/// `p{<finite_pos>(cm|mm|in|em|pt|ex)}`, `m{...}`, or `b{...}` are accepted.
fn sanitize_col_spec(spec: &str) -> Result<String> {
    if spec.chars().any(char::is_control) {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX col_spec '{spec}': control characters forbidden"
        )));
    }
    let s = spec.trim();
    if s.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "invalid LaTeX col_spec: empty specification".into(),
        ));
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut col_tokens = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'|' => {
                i += 1;
            }
            b'l' | b'c' | b'r' | b'X' | b'S' => {
                col_tokens += 1;
                i += 1;
            }
            b'p' | b'm' | b'b' => {
                let ctx = format!("invalid LaTeX col_spec '{spec}'");
                i = parse_validated_latex_width(s, i + 1, &ctx)?;
                col_tokens += 1;
            }
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid LaTeX col_spec '{spec}': disallowed character/directive"
                )));
            }
        }
    }
    if col_tokens == 0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX col_spec '{spec}': must declare at least one column"
        )));
    }
    Ok(s.to_string())
}

/// Strictly validates a `\multicolumn` alignment specification against an explicit allowlist:
/// optional vertical rules `|` around a single `l`, `c`, `r`, or `p{<finite_positive>(cm|mm|in|em|pt|ex)}`.
fn validate_multicolumn_align(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid ColSpanSpec align '{raw}': control characters forbidden"
        )));
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "invalid ColSpanSpec align: empty alignment specification".into(),
        ));
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] == b'|' {
        i += 1;
    }
    if i >= bytes.len() {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid ColSpanSpec align '{raw}': missing column alignment token"
        )));
    }
    match bytes[i] {
        b'l' | b'c' | b'r' => {
            i += 1;
        }
        b'p' => {
            let ctx = format!("invalid ColSpanSpec align '{raw}'");
            i = parse_validated_latex_width(s, i + 1, &ctx)?;
        }
        _ => {
            return Err(HeyHoError::InvalidFormat(format!(
                "invalid ColSpanSpec align '{raw}': only l, c, r, |, or p{{<width><unit>}} allowed"
            )));
        }
    }
    while i < bytes.len() && bytes[i] == b'|' {
        i += 1;
    }
    if i != bytes.len() {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid ColSpanSpec align '{raw}': unexpected trailing tokens"
        )));
    }
    Ok(s.to_string())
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

fn build_col_spec(
    table: &PublicationTable,
    spec: &TableFormatSpec,
    col_count: usize,
) -> Result<String> {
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

// Pre-validate all horizontal (`ColSpanSpec`) and vertical (`RowSpanSpec`) merges against
// band bounds and mutual overlap once so LaTeX, OOXML, and HTML5 renderers stay consistent.
fn build_span_maps(
    spec: &TableFormatSpec,
    n_header_rows: usize,
    n_body_rows: usize,
    col_count: usize,
) -> Result<SpanMaps> {
    let mut col_spans = HashMap::new();
    let mut col_covered = HashSet::new();
    for cs in &spec.col_spans {
        if let Some(ref align) = cs.align {
            validate_multicolumn_align(align)?;
        }
        let max_rows = match cs.section {
            TableSection::Header => n_header_rows,
            TableSection::Body => n_body_rows,
        };
        let Some(end_col) = cs.start_col.checked_add(cs.span) else {
            return Err(HeyHoError::InvalidFormat(format!(
                "ColSpanSpec overflow: section={:?}, row={}, start_col={}, span={}",
                cs.section, cs.row, cs.start_col, cs.span
            )));
        };
        if cs.span < 2 || cs.row >= max_rows || end_col > col_count {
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
        let next_col = cs
            .start_col
            .checked_add(1)
            .ok_or_else(|| HeyHoError::InvalidFormat("ColSpanSpec start_col overflow".into()))?;
        for c in next_col..end_col {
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
        let Some(end_row) = rs.start_row.checked_add(rs.span) else {
            return Err(HeyHoError::InvalidFormat(format!(
                "RowSpanSpec overflow: section={:?}, start_row={}, col={}, span={}",
                rs.section, rs.start_row, rs.col, rs.span
            )));
        };
        if rs.span < 2 || rs.col >= col_count || end_row > max_rows {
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
        let next_row = rs
            .start_row
            .checked_add(1)
            .ok_or_else(|| HeyHoError::InvalidFormat("RowSpanSpec start_row overflow".into()))?;
        for r in next_row..end_row {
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
        let cell_bold =
            bold || (section == TableSection::Body && spec.bold_cells.contains(&(row_idx, c)));
        let cell_italic =
            section == TableSection::Body && spec.italic_cells.contains(&(row_idx, c));
        let wrap_style = |esc: String| -> String {
            let mut s = esc;
            if cell_italic && !s.is_empty() {
                s = format!("\\textit{{{s}}}");
            }
            if cell_bold && !s.is_empty() {
                s = format!("\\textbf{{{s}}}");
            }
            s
        };
        let raw = cells.get(c).map(String::as_str).unwrap_or("");
        if let Some(cs) = spans.col_spans.get(&(section, row_idx, c)) {
            let text = cs.text.as_deref().unwrap_or(raw);
            let esc = escape_latex_cell(text, spec.preserve_latex_refs);
            let inner = wrap_style(esc);
            let align = cs.align.as_deref().map(str::trim).unwrap_or("c");
            parts.push(format!(
                "\\multicolumn{{{}}}{{{}}}{{{}}}",
                cs.span, align, inner
            ));
            c += cs.span;
            continue;
        }
        if spans.row_covered.contains(&(section, row_idx, c)) {
            parts.push(String::new());
            c += 1;
            continue;
        }
        let esc = escape_latex_cell(raw, spec.preserve_latex_refs);
        let formatted = wrap_style(esc);
        if let Some(rs) = spans.row_spans.get(&(section, row_idx, c)) {
            parts.push(format!("\\multirow{{{}}}{{*}}{{{}}}", rs.span, formatted));
        } else {
            parts.push(formatted);
        }
        c += 1;
    }
    let row_prefix = if section == TableSection::Body {
        if let Some((_, color)) = spec.highlight_rows.iter().find(|(r, _)| *r == row_idx) {
            let safe_col: String = color
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
                .collect();
            if safe_col.is_empty() {
                String::new()
            } else {
                format!("\\rowcolor{{{safe_col}}} ")
            }
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    format!("{row_prefix}{} \\\\\n", parts.join(" & "))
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
            let short_esc = escape_latex_short_caption(short);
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
            let use_tpt = spec.use_threeparttable && !spec.tablenotes.is_empty();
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
            let auto_fit_tabular =
                spec.env == TableEnv::Tabular && col_count >= 5 && !col_spec.contains('X');
            if auto_fit_tabular {
                out.push_str("\\begingroup\\footnotesize\\setlength{\\tabcolsep}{4pt}\n\\resizebox{\\ifdim\\width>\\linewidth\\linewidth\\else\\width\\fi}{!}{%\n");
            }
            if spec.env == TableEnv::Tabular {
                out.push_str(&format!("\\begin{{tabular}}{{{col_spec}}}\n"));
            } else {
                out.push_str(&format!(
                    "\\begin{{tabularx}}{{\\textwidth}}{{{col_spec}}}\n"
                ));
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
            if auto_fit_tabular {
                out.push_str("}%\n\\endgroup\n");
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
            } else if !spec.tablenotes.is_empty() {
                out.push_str("\\par\\vspace{0.35em}\\noindent\\begin{minipage}{\\linewidth}\\footnotesize\\raggedright\n");
                for note in &spec.tablenotes {
                    out.push_str(&format!(
                        "{}\n",
                        escape_latex_cell(note, spec.preserve_latex_refs)
                    ));
                }
                out.push_str("\\end{minipage}\n");
            }
            out.push_str("\\end{table}\n");
        }
        TableEnv::LongTable | TableEnv::XlTabular => {
            let dense_long = col_count >= 7;
            // For wide LongTables (>=9 cols without explicit p{}/X wrapping), replace wide leading `l`
            // columns with bounded `p{...}` columns and compact scriptsize/tiny typography so all
            // columns remain strictly inside the A4/landscape page margins without clipping.
            let eff_col_spec = if spec.env == TableEnv::LongTable
                && col_count >= 9
                && !col_spec.contains("p{")
                && !col_spec.contains('X')
            {
                let mut chars_out = String::new();
                let mut l_seen = 0usize;
                for ch in col_spec.chars() {
                    if ch == 'l' && l_seen < 3 {
                        match l_seen {
                            0 => chars_out.push_str("p{4.8cm}"),
                            1 => chars_out.push_str("p{3.6cm}"),
                            _ => chars_out.push_str("p{2.3cm}"),
                        }
                        l_seen += 1;
                    } else {
                        chars_out.push(ch);
                    }
                }
                chars_out
            } else {
                col_spec.clone()
            };
            if dense_long {
                if col_count >= 10 {
                    out.push_str("{\\scriptsize\\setlength{\\tabcolsep}{2.5pt}\n");
                } else {
                    out.push_str("{\\footnotesize\\setlength{\\tabcolsep}{3.5pt}\n");
                }
            }
            if spec.env == TableEnv::LongTable {
                out.push_str(&format!("\\begin{{longtable}}{{{eff_col_spec}}}\n"));
            } else {
                out.push_str(&format!(
                    "\\begin{{xltabular}}{{\\textwidth}}{{{eff_col_spec}}}\n"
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
                    "\\multicolumn{{{col_count}}}{{>{{\\raggedright\\arraybackslash\\footnotesize}}p{{\\dimexpr\\linewidth-2\\tabcolsep\\relax}}}}{{{}}} \\\\\n",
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
            if dense_long {
                out.push_str("}\n");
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

    // Standard A4/Letter printable content width in twips (1 pt = 20 dxa): 9,360 dxa portrait
    // (~6.5 in) vs 13,680 dxa landscape (~9.5 in), paired with `<w:tblHeader/>` and `<w:cantSplit/>`.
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
                r#"<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>"#,
                r#"<w:r><w:rPr><w:vanish/></w:rPr><w:instrText xml:space="preserve"> TC "{tc}" \f T \l 1 </w:instrText></w:r>"#,
                r#"<w:r><w:rPr><w:vanish/></w:rPr><w:fldChar w:fldCharType="end"/></w:r>"#,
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

            let is_row_hl = section == TableSection::Body
                && spec.highlight_rows.iter().any(|(r, _)| *r == r_idx);
            let shd_xml = if is_row_hl {
                r#"<w:shd w:val="clear" w:color="auto" w:fill="E8F5E9"/>"#
            } else {
                ""
            };
            let cell_bold = is_header
                || (section == TableSection::Body && spec.bold_cells.contains(&(r_idx, c)));
            let cell_italic =
                section == TableSection::Body && spec.italic_cells.contains(&(r_idx, c));
            let rpr = match (cell_bold, cell_italic) {
                (true, true) => "<w:rPr><w:b/><w:i/></w:rPr>",
                (true, false) => "<w:rPr><w:b/></w:rPr>",
                (false, true) => "<w:rPr><w:i/></w:rPr>",
                (false, false) => "",
            };
            out.push_str(&format!(
                r#"<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{gridspan_xml}{vmerge_xml}{shd_xml}{borders_xml}</w:tcPr><w:p><w:r>{rpr}<w:t xml:space="preserve">{text}</w:t></w:r></w:p></w:tc>"#,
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
    let esc = |s: &str| s.replace('\r', "").replace('\n', " ").replace('|', "\\|");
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

    let mut out =
        format!(r#"<figure class="tabulapress-table{landscape_cls}"{label_attr}{short_attr}>"#);
    out.push('\n');
    out.push_str("<table class=\"booktabs\">\n");
    if !spec.caption.trim().is_empty() {
        out.push_str(&format!(
            "<caption>{}</caption>\n",
            xml_escape(spec.caption.trim())
        ));
    }

    if !header_rows.is_empty() {
        out.push_str("<thead>\n");
        for (h_idx, h_row) in header_rows.iter().enumerate() {
            out.push_str("<tr>");
            let mut c = 0usize;
            while c < col_count {
                // Skip cells covered by an earlier `colspan` or `rowspan` so HTML5 table geometry
                // remains strictly rectangular while XML-escaping every emitted cell string.
                if spans
                    .col_covered
                    .contains(&(TableSection::Header, h_idx, c))
                    || spans
                        .row_covered
                        .contains(&(TableSection::Header, h_idx, c))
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

/// Exports a [`PublicationTable`] to RFC 4180 CSV text with spreadsheet formula-injection
/// neutralization enabled by default.
pub fn to_csv(table: &PublicationTable, _spec: &TableFormatSpec) -> Result<String> {
    let col_count = table.col_count();
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "TabulaPress cannot export an empty table with 0 columns".into(),
        ));
    }
    let esc = |s: &str| -> String {
        let safe = neutralize_formula_cell(s);
        if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
            format!("\"{}\"", safe.replace('"', "\"\""))
        } else {
            safe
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

// ---------------------------------------------------------------------------
// 4. Read-Only LaTeX Table Parser (`--from-tex`)
// ---------------------------------------------------------------------------

fn read_tex_balanced_braces(s: &str, open_pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(open_pos) != Some(&b'{') {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_pos + 1;
    let start = i;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((s[start..i].to_string(), i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_tex_opt_bracket(s: &str) -> &str {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('[') {
        let mut depth = 1usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return rest[idx + 1..].trim_start();
                    }
                }
                _ => {}
            }
        }
    }
    t
}

fn strip_tex_line_comment(line: &str) -> &str {
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '%' {
            return &line[..idx];
        }
    }
    line
}

fn unwrap_tex_one_arg(input: &str, cmd: &str) -> String {
    let needle = format!("{cmd}{{");
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((inner, after)) = read_tex_balanced_braces(input, start + cmd.len()) {
            out.push_str(&inner);
            pos = after;
        } else {
            out.push_str(&needle);
            pos = start + needle.len();
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_tex_macro_boundary(input: &str, macro_cmd: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while let Some(rel) = input[pos..].find(macro_cmd) {
        let start = pos + rel;
        let end = start + macro_cmd.len();
        if bytes.get(end).is_some_and(u8::is_ascii_alphabetic) {
            out.push_str(&input[pos..end]);
            pos = end;
            continue;
        }
        out.push_str(&input[pos..start]);
        out.push_str(replacement);
        if input[end..].starts_with("{}") {
            pos = end + 2;
        } else {
            pos = end;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_math_symbol_macros(input: &str) -> String {
    let mut s = input.to_string();
    // Boundary-aware math symbol macros (prevents `\to` clipping `\toprule`, `\le` clipping `\left`,
    // `\mid` clipping `\midrule`, and resolves `\Delta\text{TP}` -> `Δ\text{TP}` before `\text` unwrap).
    for (cmd, sym) in [
        ("\\leftrightarrow", "↔"),
        ("\\Leftrightarrow", "⇔"),
        ("\\rightarrow", "→"),
        ("\\Rightarrow", "⇒"),
        ("\\leftarrow", "←"),
        ("\\Leftarrow", "⇐"),
        ("\\to", "→"),
        ("\\leqslant", "≤"),
        ("\\leq", "≤"),
        ("\\le", "≤"),
        ("\\geqslant", "≥"),
        ("\\geq", "≥"),
        ("\\ge", "≥"),
        ("\\pm", "±"),
        ("\\times", "×"),
        ("\\div", "÷"),
        ("\\approx", "≈"),
        ("\\neq", "≠"),
        ("\\ne", "≠"),
        ("\\infty", "∞"),
        ("\\cdot", "·"),
        ("\\ldots", "…"),
        ("\\dots", "…"),
        ("\\sim", "∼"),
        ("\\mid", "|"),
        ("\\alpha", "α"),
        ("\\beta", "β"),
        ("\\gamma", "γ"),
        ("\\delta", "δ"),
        ("\\varepsilon", "ε"),
        ("\\epsilon", "ε"),
        ("\\zeta", "ζ"),
        ("\\eta", "η"),
        ("\\theta", "θ"),
        ("\\kappa", "κ"),
        ("\\lambda", "λ"),
        ("\\mu", "μ"),
        ("\\nu", "ν"),
        ("\\pi", "π"),
        ("\\rho", "ρ"),
        ("\\sigma", "σ"),
        ("\\tau", "τ"),
        ("\\varphi", "φ"),
        ("\\phi", "φ"),
        ("\\chi", "χ"),
        ("\\psi", "ψ"),
        ("\\omega", "ω"),
        ("\\Gamma", "Γ"),
        ("\\Delta", "Δ"),
        ("\\Sigma", "Σ"),
        ("\\Phi", "Φ"),
        ("\\Psi", "Ψ"),
        ("\\Omega", "Ω"),
        ("\\sum", "Σ"),
        ("\\in", "∈"),
        ("\\notin", "∉"),
        ("\\lor", "∨"),
        ("\\land", "∧"),
        ("\\subset", "⊂"),
        ("\\subseteq", "⊆"),
        ("\\cup", "∪"),
        ("\\cap", "∩"),
        ("\\max", "max"),
        ("\\min", "min"),
        ("\\log", "log"),
        ("\\exp", "exp"),
        ("\\star", "*"),
        ("\\ddagger", "‡"),
        ("\\dagger", "†"),
        ("\\qquad", " "),
        ("\\quad", " "),
        ("\\enspace", " "),
        ("\\thinspace", " "),
        ("\\left", ""),
        ("\\right", ""),
        ("\\S", "§"),
    ] {
        s = replace_tex_macro_boundary(&s, cmd, sym);
    }
    s
}

fn clean_parsed_latex_text(raw: &str) -> String {
    let mut s = replace_math_symbol_macros(raw);
    // Unwrap 2-arg \frac{a}{b} -> (a)/(b)
    while let Some(pos) = s.find("\\frac") {
        let mut cur = pos + "\\frac".len();
        cur += s[cur..].len() - s[cur..].trim_start().len();
        if let Some((num, after_num)) = read_tex_balanced_braces(&s, cur) {
            let mut cur2 = after_num;
            cur2 += s[cur2..].len() - s[cur2..].trim_start().len();
            if let Some((den, after_den)) = read_tex_balanced_braces(&s, cur2) {
                let rep = format!("({num})/({den})");
                s.replace_range(pos..after_den, &rep);
                continue;
            }
        }
        break;
    }
    for cmd in [
        "\\textbf",
        "\\textit",
        "\\emph",
        "\\texttt",
        "\\code",
        "\\textrm",
        "\\textsf",
        "\\textsc",
        "\\textup",
        "\\textnormal",
        "\\mathrm",
        "\\mathbf",
        "\\mathit",
        "\\mathbb",
        "\\mathcal",
        "\\overline",
        "\\bar",
        "\\hat",
        "\\tilde",
        "\\underline",
        "\\text",
        "\\url",
        "\\fittowidth",
    ] {
        for _ in 0..3 {
            let next = unwrap_tex_one_arg(&s, cmd);
            if next == s {
                break;
            }
            s = next;
        }
    }
    // Unwrap \shortstack / \makecell / \thead (with optional alignment bracket)
    for cmd in ["\\shortstack", "\\makecell", "\\thead"] {
        while let Some(pos) = s.find(cmd) {
            let after = &s[pos + cmd.len()..];
            let rest = strip_tex_opt_bracket(after);
            let brace_pos = s.len() - rest.len();
            if let Some((inner, end)) = read_tex_balanced_braces(&s, brace_pos) {
                let rep = inner.replace("\\\\", " ");
                s.replace_range(pos..end, &rep);
            } else {
                break;
            }
        }
    }
    // Strip `\fontsize{a}{b}`
    while let Some(pos) = s.find("\\fontsize") {
        let mut end = pos + "\\fontsize".len();
        for _ in 0..2 {
            let ws = s[end..].len() - s[end..].trim_start().len();
            if let Some((_, after)) = read_tex_balanced_braces(&s, end + ws) {
                end = after;
            }
        }
        s.replace_range(pos..end, " ");
    }
    // Strip common styling toggles (boundary-aware so prefixes like `\small` don't clip longer macros)
    for tok in [
        "\\tiny",
        "\\scriptsize",
        "\\footnotesize",
        "\\small",
        "\\normalsize",
        "\\large",
        "\\Large",
        "\\bfseries",
        "\\itshape",
        "\\ttfamily",
        "\\sffamily",
        "\\rmfamily",
        "\\UrlFont",
        "\\raggedright",
        "\\raggedleft",
        "\\centering",
        "\\selectfont",
        "\\noindent",
        "\\par",
    ] {
        s = replace_tex_macro_boundary(&s, tok, "");
    }
    // Normalize common math/typographic symbols to UTF-8
    for (pat, rep) in [
        ("$^{\\dagger}$", "†"),
        ("$^\\dagger$", "†"),
        ("$\\dagger$", "†"),
        ("\\textdaggerdbl{}", "‡"),
        ("\\textdaggerdbl", "‡"),
        ("\\textdagger{}", "†"),
        ("\\textdagger", "†"),
        ("$^{\\ddagger}$", "‡"),
        ("$^\\ddagger$", "‡"),
        ("$\\ddagger$", "‡"),
        ("$\\leq$", "≤"),
        ("$\\le$", "≤"),
        ("$\\leqslant$", "≤"),
        ("$\\geq$", "≥"),
        ("$\\ge$", "≥"),
        ("$\\geqslant$", "≥"),
        ("$\\pm$", "±"),
        ("$\\times$", "×"),
        ("$\\div$", "÷"),
        ("$\\neq$", "≠"),
        ("$\\approx$", "≈"),
        ("$\\infty$", "∞"),
        ("$^{\\circ}$", "°"),
        ("$^\\circ$", "°"),
        ("$\\alpha$", "α"),
        ("$\\beta$", "β"),
        ("$\\gamma$", "γ"),
        ("$\\delta$", "δ"),
        ("$\\mu$", "μ"),
        ("$\\sigma$", "σ"),
        ("$\\Delta$", "Δ"),
        ("$\\rightarrow$", "→"),
        ("$\\to$", "→"),
        ("$\\leftarrow$", "←"),
        ("$\\leftrightarrow$", "↔"),
        ("$\\Rightarrow$", "⇒"),
        ("$\\Leftarrow$", "⇐"),
        ("$\\Leftrightarrow$", "⇔"),
        ("$\\mid$", "|"),
        ("\\S{}", "§"),
        ("\\S~", "§ "),
        ("\\textasciitilde{}", "~"),
        ("\\textasciicircum{}", "^"),
        ("\\textbackslash{}", "\\"),
        ("\\%", "%"),
        ("\\_", "_"),
        ("\\&", "&"),
        ("\\#", "#"),
        ("\\$", "$"),
        ("\\{", "{"),
        ("\\}", "}"),
        ("{,}", ","),
        ("{:}", ":"),
        ("---", "—"),
        ("--", "–"),
        ("~", " "),
        ("\\ ", " "),
        ("\\,", " "),
        ("\\;", " "),
        ("\\:", " "),
        ("\\!", ""),
    ] {
        s = s.replace(pat, rep);
    }
    s = replace_math_symbol_macros(&s);
    // Normalize LaTeX superscripts `^{...}` / `^x` and subscripts `_{...}` / `_x` into clean
    // Unicode so re-emission to LaTeX/CSV/MD never prints literal `\textasciicircum{}` or `\{...\}`.
    s = normalize_tex_scripts(&s);
    // Strip remaining bare `$` math delimiters around simple expressions
    s = s.replace('$', "");
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn to_unicode_superscript(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        match ch {
            '0' => out.push('⁰'),
            '1' => out.push('¹'),
            '2' => out.push('²'),
            '3' => out.push('³'),
            '4' => out.push('⁴'),
            '5' => out.push('⁵'),
            '6' => out.push('⁶'),
            '7' => out.push('⁷'),
            '8' => out.push('⁸'),
            '9' => out.push('⁹'),
            '-' | '−' => out.push('⁻'),
            '+' => out.push('⁺'),
            ' ' | '{' | '}' => {}
            other => out.push(other),
        }
    }
    out
}

fn to_unicode_subscript(raw: &str) -> Option<String> {
    let mut out = String::new();
    for ch in raw.chars() {
        match ch {
            '0' => out.push('₀'),
            '1' => out.push('₁'),
            '2' => out.push('₂'),
            '3' => out.push('₃'),
            '4' => out.push('₄'),
            '5' => out.push('₅'),
            '6' => out.push('₆'),
            '7' => out.push('₇'),
            '8' => out.push('₈'),
            '9' => out.push('₉'),
            'i' => out.push('ᵢ'),
            'j' => out.push('ⱼ'),
            _ => return None,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn normalize_tex_scripts(input: &str) -> String {
    let mut s = input.to_string();
    // Handle `^{...}`
    while let Some(pos) = s.find("^{") {
        if let Some((inner, end)) = read_tex_balanced_braces(&s, pos + 1) {
            let rep = to_unicode_superscript(inner.trim());
            s.replace_range(pos..end, &rep);
        } else {
            break;
        }
    }
    // Handle single-char `^x` (e.g. `N=43^*`, `10^2`, `10^7`)
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '^' {
            if let Some(&next_ch) = chars.peek() {
                if next_ch != '^' && !next_ch.is_whitespace() {
                    chars.next();
                    out.push_str(&to_unicode_superscript(&next_ch.to_string()));
                    continue;
                }
            }
        }
        out.push(ch);
    }
    s = out;
    // Handle `_{...}` (convert numeric/i/j subscripts to Unicode; unwrap textual subscripts cleanly)
    while let Some(pos) = s.find("_{") {
        if let Some((inner, end)) = read_tex_balanced_braces(&s, pos + 1) {
            let trimmed = inner.trim();
            let rep = to_unicode_subscript(trimmed).unwrap_or_else(|| format!("_{trimmed}"));
            s.replace_range(pos..end, &rep);
        } else {
            break;
        }
    }
    // Convert common math tokens like `F_2` -> `F₂`, `log_2` -> `log₂`, `Ω_j` -> `Ωⱼ`
    s = s
        .replace("F_2", "F₂")
        .replace("log_2", "log₂")
        .replace("Ω_j", "Ωⱼ");
    s
}

fn split_tex_row_break(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'\\' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    if depth == 0 {
                        let after = if bytes.get(i + 2) == Some(&b'*') {
                            i + 3
                        } else {
                            i + 2
                        };
                        return Some((&s[..i], &s[after..]));
                    }
                    i += 2;
                    continue;
                } else if i + 1 < bytes.len() && (bytes[i + 1] == b'{' || bytes[i + 1] == b'}') {
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_tex_amp(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    let mut depth = 0usize;
    for ch in line.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '{' => {
                depth += 1;
                cur.push(ch);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            '&' if depth == 0 => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}

fn extract_tex_rowcolor(s: &str) -> (Option<String>, &str) {
    let trimmed = s.trim_start();
    let Some(rest) = trimmed.strip_prefix("\\rowcolor") else {
        return (None, trimmed);
    };
    let rest = strip_tex_opt_bracket(rest);
    if let Some((color, after)) = read_tex_balanced_braces(rest, 0) {
        let safe: String = color
            .trim()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
            .collect();
        let chosen = if safe.is_empty() { None } else { Some(safe) };
        return (chosen, rest[after..].trim_start());
    }
    (None, trimmed)
}

fn detect_tex_cell_style(raw: &str) -> (bool, bool) {
    let is_bold = raw.contains("\\textbf{") || raw.contains("\\bfseries");
    let is_italic =
        raw.contains("\\textit{") || raw.contains("\\emph{") || raw.contains("\\itshape");
    (is_bold, is_italic)
}

fn parse_tex_multicolumn(cell: &str) -> Option<(usize, String, String)> {
    let pos = cell.find("\\multicolumn{")?;
    let (n_str, p1) = read_tex_balanced_braces(cell, pos + "\\multicolumn".len())?;
    let n = n_str.trim().parse::<usize>().ok()?.max(1);
    let rest1 = cell[p1..].trim_start();
    let p_align = cell.len() - rest1.len();
    let (align, p2) = read_tex_balanced_braces(cell, p_align)?;
    let rest2 = cell[p2..].trim_start();
    let p_inner = cell.len() - rest2.len();
    let (inner, _) = read_tex_balanced_braces(cell, p_inner)?;
    Some((n, align.trim().to_string(), inner))
}

fn parse_tex_multirow(cell: &str) -> Option<(usize, String)> {
    let pos = cell.find("\\multirow")?;
    let after = &cell[pos + "\\multirow".len()..];
    if !matches!(after.as_bytes().first(), Some(b'{' | b'[' | b' ')) {
        return None;
    }
    let rest = strip_tex_opt_bracket(after);
    let (n_str, p1) = read_tex_balanced_braces(rest, 0)?;
    let n = n_str.trim().parse::<i32>().ok()?;
    if n < 2 {
        return None;
    }
    let rest2 = strip_tex_opt_bracket(&rest[p1..]);
    let (_, p2) = read_tex_balanced_braces(rest2, 0)?;
    let rest3 = strip_tex_opt_bracket(&rest2[p2..]);
    let (inner, _) = read_tex_balanced_braces(rest3, 0)?;
    Some((n as usize, inner))
}

/// Splits a multi-table LaTeX source into individual `(chunk_tex, inherited_landscape)` blocks,
/// supporting multiple `\begin{table}...\end{table}`, `\begin{sidewaystable}...\end{sidewaystable}`,
/// `\begin{longtable}...\end{longtable}`, `\begin{xltabular}...\end{xltabular}`, or standalone
/// `tabular`/`tabularx` blocks (including blocks wrapped in `\begin{landscape}...\end{landscape}`).
fn split_latex_table_blocks(stripped: &str) -> Vec<(String, bool)> {
    const TABLE_ENVS: &[&str] = &[
        "table*",
        "table",
        "sidewaystable*",
        "sidewaystable",
        "xltabular",
        "longtable",
        "tabularx",
        "tabular*",
        "tabular",
    ];
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    let mut in_landscape = false;

    while pos < stripped.len() {
        let next_begin_land = stripped[pos..].find("\\begin{landscape}").map(|p| pos + p);
        let next_end_land = stripped[pos..].find("\\end{landscape}").map(|p| pos + p);

        let mut earliest_tbl: Option<(usize, &str)> = None;
        for &env in TABLE_ENVS {
            let needle = format!("\\begin{{{env}}}");
            if let Some(rel) = stripped[pos..].find(&needle) {
                let abs = pos + rel;
                if earliest_tbl.is_none_or(|(best, _)| abs < best) {
                    earliest_tbl = Some((abs, env));
                }
            }
        }

        let Some((tbl_start, env)) = earliest_tbl else {
            break;
        };

        // Advance landscape state across any `\begin{landscape}` / `\end{landscape}` before `tbl_start`.
        let mut scan = pos;
        while scan < tbl_start {
            let bl = stripped[scan..tbl_start]
                .find("\\begin{landscape}")
                .map(|p| scan + p);
            let el = stripped[scan..tbl_start]
                .find("\\end{landscape}")
                .map(|p| scan + p);
            match (bl, el) {
                (Some(b), Some(e)) => {
                    if b < e {
                        in_landscape = true;
                        scan = b + "\\begin{landscape}".len();
                    } else {
                        in_landscape = false;
                        scan = e + "\\end{landscape}".len();
                    }
                }
                (Some(b), None) => {
                    in_landscape = true;
                    scan = b + "\\begin{landscape}".len();
                }
                (None, Some(e)) => {
                    in_landscape = false;
                    scan = e + "\\end{landscape}".len();
                }
                (None, None) => break,
            }
        }
        let _ = (next_begin_land, next_end_land);

        let open_tok = format!("\\begin{{{env}}}");
        let close_tok = format!("\\end{{{env}}}");
        let mut search = tbl_start + open_tok.len();
        let mut depth = 1usize;
        let mut block_end = stripped.len();

        while search < stripped.len() {
            let next_o = stripped[search..].find(&open_tok).map(|p| search + p);
            let next_c = stripped[search..].find(&close_tok).map(|p| search + p);
            match (next_o, next_c) {
                (Some(o), Some(c)) if o < c => {
                    depth += 1;
                    search = o + open_tok.len();
                }
                (_, Some(c)) => {
                    depth = depth.saturating_sub(1);
                    search = c + close_tok.len();
                    if depth == 0 {
                        block_end = search;
                        break;
                    }
                }
                _ => break,
            }
        }

        let is_sideways = env.starts_with("sidewaystable");
        blocks.push((
            stripped[tbl_start..block_end].to_string(),
            in_landscape || is_sideways,
        ));
        pos = block_end;
    }

    blocks
}

/// Strictly read-only parser extracting ALL tables (`(PublicationTable, TableFormatSpec)`)
/// from a single-table or multi-table LaTeX `.tex` file (e.g. `tab_c7_dragen_matched_stage_sensitivity.tex`).
pub fn parse_latex_tables_all(tex: &str) -> Result<Vec<(PublicationTable, TableFormatSpec)>> {
    let stripped: String = tex
        .lines()
        .map(strip_tex_line_comment)
        .collect::<Vec<_>>()
        .join("\n");

    let chunks = split_latex_table_blocks(&stripped);
    if chunks.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "no LaTeX tabular/tabularx/longtable/xltabular environment found in input".into(),
        ));
    }

    let mut out = Vec::with_capacity(chunks.len());
    let mut last_err = None;
    for (chunk, inherited_landscape) in chunks {
        match parse_single_latex_table_chunk(&chunk, inherited_landscape) {
            Ok(parsed) => out.push(parsed),
            Err(e) => last_err = Some(e),
        }
    }
    if out.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            HeyHoError::InvalidFormat("no parseable LaTeX table environments found in input".into())
        }));
    }
    Ok(out)
}

/// Strictly read-only parser extracting the first [`PublicationTable`] and [`TableFormatSpec`]
/// from a LaTeX `.tex` table (`tabular`, `tabularx`, `longtable`, `xltabular`, optional
/// `landscape`, `threeparttable`/`tablenotes`, `\caption[short]{full}`, `\label`,
/// `\multicolumn`, and `\multirow`).
pub fn parse_latex_table_source(tex: &str) -> Result<(PublicationTable, TableFormatSpec)> {
    parse_latex_tables_all(tex)?
        .into_iter()
        .next()
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "no LaTeX tabular/tabularx/longtable/xltabular environment found in input".into(),
            )
        })
}

fn parse_single_latex_table_chunk(
    stripped: &str,
    inherited_landscape: bool,
) -> Result<(PublicationTable, TableFormatSpec)> {
    let mut spec = TableFormatSpec::default();
    if inherited_landscape
        || stripped.contains("\\begin{landscape}")
        || stripped.contains("\\begin{sidewaystable")
    {
        spec.landscape = true;
    }

    // Extract \caption[short]{full}
    if let Some(pos) = stripped.find("\\caption") {
        let mut rest = &stripped[pos + "\\caption".len()..];
        if let Some(r) = rest.strip_prefix('*') {
            rest = r;
        }
        rest = rest.trim_start();
        if let Some(after_lb) = rest.strip_prefix('[') {
            let mut depth = 1usize;
            let mut end_idx = None;
            for (idx, ch) in after_lb.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(e) = end_idx {
                let short_clean = clean_parsed_latex_text(&after_lb[..e]);
                if !short_clean.is_empty() {
                    spec.short_caption = Some(short_clean);
                }
                rest = after_lb[e + 1..].trim_start();
            }
        }
        if let Some((cap, _)) = read_tex_balanced_braces(rest, 0) {
            spec.caption = clean_parsed_latex_text(&cap);
        }
    }

    // Extract \label{...}
    if let Some(pos) = stripped.find("\\label{") {
        if let Some((lbl, _)) = read_tex_balanced_braces(stripped, pos + "\\label".len()) {
            if let Ok(clean_lbl) = sanitize_label(&lbl) {
                spec.label = Some(clean_lbl);
            }
        }
    }

    // Extract tablenotes (or trailing `\begin{minipage}` table footnote)
    if let Some(tn_start) = stripped.find("\\begin{tablenotes}") {
        if let Some(tn_end_rel) = stripped[tn_start..].find("\\end{tablenotes}") {
            let block = &stripped[tn_start + "\\begin{tablenotes}".len()..tn_start + tn_end_rel];
            for item_part in block.split("\\item").skip(1) {
                let body = strip_tex_opt_bracket(item_part);
                let note = clean_parsed_latex_text(body);
                if !note.is_empty() {
                    spec.tablenotes.push(note);
                }
            }
        }
    }

    // Locate inner tabular environment + column spec
    let mut body_slice: Option<&str> = None;
    let mut tabular_end_pos: usize = stripped.len();
    for (env_name, env_kind, skip_args) in [
        ("xltabular", TableEnv::XlTabular, 2usize),
        ("tabularx", TableEnv::TabularX, 2usize),
        ("longtable", TableEnv::LongTable, 1usize),
        ("tabular*", TableEnv::Tabular, 2usize),
        ("tabular", TableEnv::Tabular, 1usize),
    ] {
        let open = format!("\\begin{{{env_name}}}");
        let close = format!("\\end{{{env_name}}}");
        if let Some(pos) = stripped.find(&open) {
            spec.env = env_kind;
            let mut cur = pos + open.len();
            let mut last_arg = String::new();
            for _ in 0..skip_args {
                let rest = strip_tex_opt_bracket(&stripped[cur..]);
                cur = stripped.len() - rest.len();
                if let Some((arg, after)) = read_tex_balanced_braces(stripped, cur) {
                    last_arg = arg;
                    cur = after;
                }
            }
            if let Ok(valid_cs) = sanitize_col_spec(&last_arg) {
                spec.col_spec = Some(valid_cs);
            }
            let end = stripped[cur..]
                .rfind(&close)
                .map(|e| cur + e)
                .unwrap_or(stripped.len());
            body_slice = Some(&stripped[cur..end]);
            tabular_end_pos = (end + close.len()).min(stripped.len());
            break;
        }
    }

    if spec.tablenotes.is_empty() && tabular_end_pos < stripped.len() {
        let after_tab = &stripped[tabular_end_pos..];
        if let Some(mp_start) = after_tab.find("\\begin{minipage}") {
            let mut cur = mp_start + "\\begin{minipage}".len();
            let rest_opt = strip_tex_opt_bracket(&after_tab[cur..]);
            cur = after_tab.len() - rest_opt.len();
            if let Some((_, after_w)) = read_tex_balanced_braces(after_tab, cur) {
                if let Some(mp_end_rel) = after_tab[after_w..].find("\\end{minipage}") {
                    let note = clean_parsed_latex_text(&after_tab[after_w..after_w + mp_end_rel]);
                    if !note.is_empty() {
                        spec.tablenotes.push(note);
                    }
                }
            }
        }
    }

    let body = body_slice.ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "no LaTeX tabular/tabularx/longtable/xltabular environment found in input".into(),
        )
    })?;

    enum LtZone {
        Normal,
        SkipRepeatedHead,
        SkipFoot,
        LastFoot,
    }
    let mut lt_zone = LtZone::Normal;
    type ParsedLatexRow = (
        Vec<String>,
        Vec<(usize, usize, Option<String>)>,
        Vec<(usize, usize)>,
        Vec<usize>,
        Vec<usize>,
        Option<String>,
    );
    let mut raw_rows: Vec<ParsedLatexRow> = Vec::new();
    let mut header_row_count: Option<usize> = None;
    let mut row_accum = String::new();
    let mut lastfoot_accum = String::new();
    let mut pending_row_color: Option<String> = None;

    for raw_line in body.lines() {
        let mut t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("\\endfirsthead") {
            if header_row_count.is_none() && !raw_rows.is_empty() {
                header_row_count = Some(raw_rows.len());
            }
            lt_zone = LtZone::SkipRepeatedHead;
            row_accum.clear();
            pending_row_color = None;
            continue;
        }
        if t.starts_with("\\endhead") {
            lt_zone = LtZone::SkipFoot;
            row_accum.clear();
            pending_row_color = None;
            continue;
        }
        if t.starts_with("\\endfoot") {
            lt_zone = LtZone::LastFoot;
            lastfoot_accum.clear();
            row_accum.clear();
            pending_row_color = None;
            continue;
        }
        if t.starts_with("\\endlastfoot") {
            if !lastfoot_accum.is_empty() {
                let foot_raw = lastfoot_accum
                    .trim()
                    .trim_end_matches("\\\\")
                    .trim();
                let extracted = if let Some((_, _, inner)) = parse_tex_multicolumn(foot_raw) {
                    clean_parsed_latex_text(&inner)
                } else {
                    clean_parsed_latex_text(foot_raw)
                };
                let low = extracted.to_ascii_lowercase();
                if !extracted.is_empty()
                    && !low.contains("continued on next page")
                    && !low.contains("continued from previous")
                    && !spec.tablenotes.contains(&extracted)
                {
                    spec.tablenotes.push(extracted);
                }
                lastfoot_accum.clear();
            }
            lt_zone = LtZone::Normal;
            row_accum.clear();
            pending_row_color = None;
            continue;
        }
        match lt_zone {
            LtZone::SkipRepeatedHead => continue,
            LtZone::SkipFoot => {
                if body.contains("\\endlastfoot") || body.contains("\\endfoot") {
                    continue;
                }
                lt_zone = LtZone::Normal;
            }
            LtZone::LastFoot => {
                if !matches!(t, "\\toprule" | "\\midrule" | "\\bottomrule" | "\\hline") {
                    if !lastfoot_accum.is_empty() {
                        lastfoot_accum.push(' ');
                    }
                    lastfoot_accum.push_str(t);
                }
                continue;
            }
            LtZone::Normal => {}
        }
        if t == "\\midrule" {
            if header_row_count.is_none() && !raw_rows.is_empty() {
                header_row_count = Some(raw_rows.len());
            } else if let Some(hc) = header_row_count {
                if raw_rows.len() > hc {
                    let body_idx = raw_rows.len() - hc - 1;
                    if !spec.midrules_after.contains(&body_idx) {
                        spec.midrules_after.push(body_idx);
                    }
                }
            }
            continue;
        }
        if t.starts_with("\\rowcolor") {
            let (col_opt, rem) = extract_tex_rowcolor(t);
            if col_opt.is_some() {
                pending_row_color = col_opt;
            }
            if rem.is_empty() {
                continue;
            }
            t = rem;
        }
        if matches!(t, "\\toprule" | "\\bottomrule" | "\\hline")
            || t.starts_with("\\caption")
            || t.starts_with("\\label{")
            || t.starts_with("\\cmidrule")
            || t.starts_with("\\addlinespace")
            || (t.starts_with("\\multicolumn") && t.to_ascii_lowercase().contains("continued"))
        {
            continue;
        }

        if !row_accum.is_empty() {
            row_accum.push(' ');
        }
        row_accum.push_str(t);

        while let Some((row_text, rest)) = split_tex_row_break(&row_accum) {
            let trimmed_init = row_text
                .trim()
                .trim_start_matches("\\toprule")
                .trim_start_matches("\\midrule")
                .trim_start_matches("\\hline")
                .trim();
            let (inline_col, trimmed_row) = extract_tex_rowcolor(trimmed_init);
            let row_color = inline_col.or_else(|| pending_row_color.take());
            if !trimmed_row.is_empty()
                && !trimmed_row.starts_with("\\caption")
                && !trimmed_row.starts_with("\\label{")
                && !trimmed_row
                    .to_ascii_lowercase()
                    .contains("continued on next")
                && !trimmed_row
                    .to_ascii_lowercase()
                    .contains("continued from previous")
            {
                let mut cells = Vec::new();
                let mut row_c_spans = Vec::new();
                let mut row_r_spans = Vec::new();
                let mut row_bold_cols = Vec::new();
                let mut row_italic_cols = Vec::new();
                let mut col_idx = 0usize;
                for raw_cell in split_tex_amp(trimmed_row) {
                    let trimmed_cell = raw_cell.trim();
                    if let Some((span, align, inner)) = parse_tex_multicolumn(trimmed_cell) {
                        let (b, it) = detect_tex_cell_style(&inner);
                        if b {
                            row_bold_cols.push(col_idx);
                        }
                        if it {
                            row_italic_cols.push(col_idx);
                        }
                        let text = clean_parsed_latex_text(&inner);
                        let valid_align = validate_multicolumn_align(&align).ok();
                        if span >= 2 {
                            row_c_spans.push((col_idx, span, valid_align));
                        }
                        cells.push(text);
                        for _ in 1..span {
                            cells.push(String::new());
                        }
                        col_idx += span;
                    } else if let Some((rspan, inner)) = parse_tex_multirow(trimmed_cell) {
                        let (b, it) = detect_tex_cell_style(&inner);
                        if b {
                            row_bold_cols.push(col_idx);
                        }
                        if it {
                            row_italic_cols.push(col_idx);
                        }
                        let text = clean_parsed_latex_text(&inner);
                        row_r_spans.push((col_idx, rspan));
                        cells.push(text);
                        col_idx += 1;
                    } else {
                        let (b, it) = detect_tex_cell_style(trimmed_cell);
                        if b {
                            row_bold_cols.push(col_idx);
                        }
                        if it {
                            row_italic_cols.push(col_idx);
                        }
                        cells.push(clean_parsed_latex_text(trimmed_cell));
                        col_idx += 1;
                    }
                }
                if !cells.is_empty() {
                    raw_rows.push((
                        cells,
                        row_c_spans,
                        row_r_spans,
                        row_bold_cols,
                        row_italic_cols,
                        row_color,
                    ));
                }
            }
            row_accum = strip_tex_opt_bracket(rest).trim().to_string();
        }
    }

    if raw_rows.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "parsed LaTeX table contains zero rows".into(),
        ));
    }

    let col_count = raw_rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    if col_count == 0 {
        return Err(HeyHoError::InvalidFormat(
            "parsed LaTeX table contains zero columns".into(),
        ));
    }
    for row in &mut raw_rows {
        row.0.resize(col_count, String::new());
    }

    let hdr_cnt = header_row_count
        .unwrap_or(1)
        .clamp(1, raw_rows.len().min(3));
    let header_slice: Vec<_> = raw_rows.drain(0..hdr_cnt).collect();
    let body_slice_rows = raw_rows;

    let mut table = PublicationTable::default();
    let mut candidate_c_spans = Vec::new();
    let mut candidate_r_spans = Vec::new();

    for (h_idx, (cells, cs, rs, _, _, _)) in header_slice.into_iter().enumerate() {
        for (start_col, span, align) in cs {
            candidate_c_spans.push(ColSpanSpec {
                section: TableSection::Header,
                row: h_idx,
                start_col,
                span,
                align,
                text: None,
            });
        }
        for (col, span) in rs {
            candidate_r_spans.push(RowSpanSpec {
                section: TableSection::Header,
                start_row: h_idx,
                col,
                span,
            });
        }
        if h_idx + 1 == hdr_cnt {
            table.headers = cells;
        } else {
            table.super_headers.push(cells);
        }
    }

    for (r_idx, (cells, cs, rs, bold_cols, italic_cols, row_color)) in
        body_slice_rows.into_iter().enumerate()
    {
        for (start_col, span, align) in cs {
            candidate_c_spans.push(ColSpanSpec {
                section: TableSection::Body,
                row: r_idx,
                start_col,
                span,
                align,
                text: None,
            });
        }
        for (col, span) in rs {
            candidate_r_spans.push(RowSpanSpec {
                section: TableSection::Body,
                start_row: r_idx,
                col,
                span,
            });
        }
        for bc in bold_cols {
            spec.bold_cells.push((r_idx, bc));
        }
        for ic in italic_cols {
            spec.italic_cells.push((r_idx, ic));
        }
        if let Some(color) = row_color {
            spec.highlight_rows.push((r_idx, color));
        }
        table.rows.push(cells);
    }

    // Retain only valid, in-bounds, non-overlapping spans so downstream exporters always succeed.
    let n_hdr = table.all_header_rows().len();
    let n_body = table.rows.len();
    for cs in candidate_c_spans {
        spec.col_spans.push(cs);
        if build_span_maps(&spec, n_hdr, n_body, col_count).is_err() {
            spec.col_spans.pop();
        }
    }
    for rs in candidate_r_spans {
        spec.row_spans.push(rs);
        if build_span_maps(&spec, n_hdr, n_body, col_count).is_err() {
            spec.row_spans.pop();
        }
    }

    Ok((table, spec))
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
            use_threeparttable: true,
            ..TableFormatSpec::default()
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

    #[test]
    fn rt1_table_exporter_blocks_multicolumn_align_latex_injection() {
        let table = PublicationTable::new(
            vec!["A".into(), "B".into(), "C".into()],
            vec![vec!["1".into(), "2".into(), "3".into()]],
        );

        for bad_align in [
            r"c}{\write18{canary}}\iffalse{",
            r"l\input{/etc/passwd}",
            "p{0cm}",
            "p{-2cm}",
            "p{3px}",
            "p{NaNcm}",
            "p{1cm}c",
            "lc",
            "|",
            "",
            "c\n",
        ] {
            let mut spec = TableFormatSpec::default();
            spec.col_spans.push(ColSpanSpec {
                section: TableSection::Header,
                row: 0,
                start_col: 0,
                span: 2,
                align: Some(bad_align.into()),
                text: Some("Injected".into()),
            });
            assert!(
                matches!(
                    to_latex_booktabs(&table, &spec),
                    Err(HeyHoError::InvalidFormat(_))
                ),
                "expected align '{bad_align}' to be rejected"
            );
        }

        // Valid allowlisted alignments succeed cleanly.
        for good_align in [
            "l",
            "c",
            "r",
            "|c|",
            "||l|",
            "p{3cm}",
            "|p{2.5in}|",
            "p{12pt}",
            "p{4mm}",
            "p{1.5em}",
            "p{6ex}",
        ] {
            let mut spec = TableFormatSpec::default();
            spec.col_spans.push(ColSpanSpec {
                section: TableSection::Header,
                row: 0,
                start_col: 0,
                span: 2,
                align: Some(good_align.into()),
                text: Some("Safe".into()),
            });
            let tex = to_latex_booktabs(&table, &spec).expect("valid align should pass");
            assert!(tex.contains(&format!(
                "\\multicolumn{{2}}{{{good_align}}}{{\\textbf{{Safe}}}}"
            )));
        }
    }

    #[test]
    fn rt1_table_exporter_rejects_col_and_row_span_usize_overflow() {
        let table = PublicationTable::new(
            vec!["A".into(), "B".into()],
            vec![vec!["1".into(), "2".into()], vec!["3".into(), "4".into()]],
        );

        let mut col_overflow_spec = TableFormatSpec::default();
        col_overflow_spec.col_spans.push(ColSpanSpec {
            section: TableSection::Body,
            row: 0,
            start_col: usize::MAX,
            span: 2,
            align: Some("c".into()),
            text: None,
        });
        assert!(matches!(
            to_latex_booktabs(&table, &col_overflow_spec),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            to_ooxml_table_xml(&table, &col_overflow_spec),
            Err(HeyHoError::InvalidFormat(_))
        ));

        let mut row_overflow_spec = TableFormatSpec::default();
        row_overflow_spec.row_spans.push(RowSpanSpec {
            section: TableSection::Body,
            start_row: usize::MAX,
            col: 0,
            span: 2,
        });
        assert!(matches!(
            to_latex_booktabs(&table, &row_overflow_spec),
            Err(HeyHoError::InvalidFormat(_))
        ));
        assert!(matches!(
            to_html(&table, &row_overflow_spec),
            Err(HeyHoError::InvalidFormat(_))
        ));
    }

    #[test]
    fn rt2_table_exporter_enforces_col_spec_short_caption_and_csv_formula_guards() {
        let table = PublicationTable::new(
            vec!["Sample".into(), "Formula".into(), "Signed".into()],
            vec![
                vec![
                    "S1".into(),
                    "\u{feff}=CMD|' /C calc'!A0".into(),
                    "-3.14".into(),
                ],
                vec![
                    "\u{200b}+SUM(1,2)".into(),
                    "  @HYPERLINK(\"http://evil\")".into(),
                    "-3.14\n=1+1".into(),
                ],
            ],
        );

        // Hostile col_spec injection payloads must be rejected.
        for bad_spec in [
            "l}^^5cwrite18{id}{l",
            "@{injected}lr",
            ">{foo}l",
            "*{2}{l}",
            "p{0cm}l",
            "m{-1cm}l",
            "b{2px}l",
            "l{r}",
            "|",
            "",
            "l\nr",
            "l^r",
        ] {
            let spec = TableFormatSpec {
                col_spec: Some(bad_spec.into()),
                ..TableFormatSpec::default()
            };
            assert!(
                matches!(
                    to_latex_booktabs(&table, &spec),
                    Err(HeyHoError::InvalidFormat(_))
                ),
                "expected hostile col_spec '{bad_spec}' to be rejected"
            );
        }

        // Valid allowlisted col_spec grammar passes cleanly.
        let valid_spec = TableFormatSpec {
            col_spec: Some("l | c r X S p{3.5cm} m{2em} b{12pt}".into()),
            short_caption: Some(r"Cohort [n=50]]\write18{id}^^5cinput{/etc/passwd}".into()),
            caption: "Full caption.".into(),
            ..TableFormatSpec::default()
        };
        let tex = to_latex_booktabs(&table, &valid_spec).expect("valid col_spec should succeed");
        assert!(tex.contains(r"\begin{tabular}{l | c r X S p{3.5cm} m{2em} b{12pt}}"));
        assert!(tex.contains(r"\caption[Cohort {[}n=50{]}{]}\textbackslash{}write18\{id\}\textasciicircum{}\textasciicircum{}5cinput\{/etc/passwd\}]"));
        assert!(!tex.contains(r"\write18{"));
        assert!(!tex.contains("^^"));

        // Default CSV export neutralizes all formula-triggering cells (including BOM/ZWSP/whitespace/newline)
        // while preserving pure finite signed numbers.
        let csv = to_csv(&table, &TableFormatSpec::default()).expect("csv");
        assert!(csv.contains("'\u{feff}=CMD|' /C calc'!A0"));
        assert!(csv.contains(",-3.14\n"));
        assert!(csv.contains("'\u{200b}+SUM(1,2)"));
        assert!(csv.contains("'  @HYPERLINK("));
        assert!(csv.contains("\"'-3.14\n=1+1\""));
    }

    #[test]
    fn parses_curated_latex_table_source_and_emits_tex_csv_md_html() {
        let raw_tex = r"\begin{landscape}
\begin{table}[htbp]
\centering
\begin{threeparttable}
\caption[Stratified caller accuracy]{Stratified caller accuracy across $\alpha \leq 0.05$.}
\label{tab:caller_strat}
\begin{tabularx}{\textwidth}{lrr}
\toprule
\textbf{Caller} & \textbf{Recall} & \textbf{Precision} \\
\midrule
ExomeDepth & 0.91 $\pm$ 0.02 & 0.88 \\
GATK-gCNV & 0.94 & 0.92 \\
\bottomrule
\end{tabularx}
\begin{tablenotes}
\item Evaluated on benchmark truth calls.
\end{tablenotes}
\end{threeparttable}
\end{table}
\end{landscape}
";
        let (table, spec) = parse_latex_table_source(raw_tex).unwrap();
        assert!(spec.landscape);
        assert_eq!(spec.env, TableEnv::TabularX);
        assert_eq!(spec.label.as_deref(), Some("tab:caller_strat"));
        assert_eq!(
            spec.short_caption.as_deref(),
            Some("Stratified caller accuracy")
        );
        assert_eq!(table.headers, vec!["Caller", "Recall", "Precision"]);
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.rows[0][1], "0.91 ± 0.02");
        assert_eq!(spec.tablenotes.len(), 1);

        let tex_out = to_latex_booktabs(&table, &spec).unwrap();
        assert!(tex_out.contains("\\begin{landscape}"));
        assert!(tex_out.contains("\\label{tab:caller_strat}"));
        let csv_out = to_csv(&table, &spec).unwrap();
        assert!(csv_out.contains("Caller,Recall,Precision"));
        assert!(csv_out.contains("ExomeDepth,0.91 ± 0.02,0.88"));
        let md_out = to_markdown(&table, &spec).unwrap();
        assert!(md_out.contains("| Caller | Recall | Precision |"));
        let html_out = to_html(&table, &spec).unwrap();
        validate_well_formed_xml(&html_out).unwrap();
    }

    #[test]
    fn parses_multi_table_tex_cleans_arrows_and_control_spaces_without_threeparttable_by_default() {
        let multi_tex = r"\begin{landscape}
\begin{table}[htbp]
\caption[Part 1]{Pre-IAF vs.\ Benign shift ($\text{FP} \rightarrow 100$).}
\label{tab:part_one}
\begin{tabular}{lcc}
\toprule
\textbf{Stage} & \textbf{Shift} & \textbf{Count} \\
\midrule
Filtered vs.\ Benign & $10 \to 2$ & 1{,}250 \\
\bottomrule
\end{tabular}
\par\noindent\begin{minipage}{\linewidth}\scriptsize Note: pre-IAF vs.\ post-IAF.\end{minipage}
\end{table}
\end{landscape}

\begin{landscape}
\begin{table}[htbp]
\caption[Part 2]{Soft QC check ($\text{A} \rightarrow \text{B}$).}
\label{tab:part_two}
\begin{tabular}{lcc}
\toprule
\textbf{Caller} & \textbf{Delta} & \textbf{FP} \\
\midrule
CANOES & $400 \rightarrow 200$ & 200 \\
\bottomrule
\end{tabular}
\end{table}
\end{landscape}
";
        let tables = parse_latex_tables_all(multi_tex).unwrap();
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].1.label.as_deref(), Some("tab:part_one"));
        assert_eq!(tables[1].1.label.as_deref(), Some("tab:part_two"));
        assert!(tables[0].0.rows[0][0].contains("vs. Benign"));
        assert!(tables[0].0.rows[0][1].contains("10 → 2"));
        assert!(tables[1].0.rows[0][1].contains("400 → 200"));
        assert!(!tables[0].1.use_threeparttable);

        let tex0 = to_latex_booktabs(&tables[0].0, &tables[0].1).unwrap();
        let tex1 = to_latex_booktabs(&tables[1].0, &tables[1].1).unwrap();
        assert!(!tex0.contains("\\begin{threeparttable}"));
        assert!(!tex0.contains("\\textbackslash{}"));
        assert!(tex0.contains("vs. Benign"));
        assert!(tex0.contains(r"$\rightarrow$"));
        assert!(!tex1.contains("\\begin{threeparttable}"));
        assert!(!tex1.contains("\\textbackslash{}"));
        assert!(tex1.contains(r"$\rightarrow$"));

        // Direct escape_latex_cell also handles `\rightarrow` and `\ ` cleanly without `\textbackslash{}`
        assert_eq!(
            escape_latex_cell(r"vs.\ Benign ($a \rightarrow b$)", true),
            r"vs. Benign (\$a $\rightarrow$ b\$)"
        );
    }
}
