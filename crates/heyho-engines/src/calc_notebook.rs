// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **GridCalc** & **LabBench** — Sparse Formula Engine, Pivot Builder, `.ipynb` v4.5 Codec & Local Runtime Bridges.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; `MAX_RANGE_CELLS = 50_000` OOM guard and `MAX_EVAL_DEPTH = 64` + `#CIRC!` cycle detection; CSV formula-injection neutralization; zero shell interpolation, `--` barriers, hard timeouts, and 16 MiB output caps on optional local runtimes.
//! - **Key Public APIs:** `MAX_RANGE_CELLS`, `MAX_EVAL_DEPTH`, `neutralize_formula_cell`, `CalcValue`, `CalcSheet`, `PivotAgg`, `build_pivot_table`, `NotebookOutput`, `NotebookCell`, `Notebook`, `SubprocessOutcome`, `detect_python`, `detect_rscript`, `run_python_plot`, `run_r_plot`, `execute_notebook_python`, `detect_whisper_cli`, `build_whisper_args`, `transcribe_audio_offline`, `detect_os_tts`, `build_tts_args`, `speak_text_offline`
//!
//! Implements pure-Rust spreadsheet formulas (`SUM`, `XLOOKUP`, `INDEX`/`MATCH`, `*IFS`, `UNIQUE`,
//! `SORT`, `FILTER`), 1D/2D pivot tables, `.ipynb` v4.5 notebook interoperability, and graceful
//! optional local Python (`MPLBACKEND=Agg`), R (`--vanilla`), `whisper.cpp`, and OS TTS adapters.

use crate::data::CsvTable;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::atomic_write;
use heyho_core::json::{parse_json, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum number of cells materialized by [`CalcSheet::get_range`] to prevent OOM DoS.
pub const MAX_RANGE_CELLS: usize = 50_000;
/// Maximum recursion depth for [`CalcSheet::evaluate`] to prevent stack overflow.
pub const MAX_EVAL_DEPTH: usize = 64;
const MAX_EXCEL_COL: usize = 16_384; // XFD
const MAX_EXCEL_ROW: usize = 1_048_576;
const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(60);
const SUBPROCESS_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn is_invisible_formula_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
    )
}

fn is_leading_ignorable_formula_char(c: char) -> bool {
    c.is_whitespace() || c.is_control() || is_invisible_formula_char(c)
}

/// Neutralizes CSV/spreadsheet formula injection on untrusted cell strings.
///
/// Strips leading whitespace, ASCII/C1 control characters (`\x00-\x1f`, `\x7f`, `\u{0080}-\u{009f}`),
/// BOM (`\u{feff}`), and ZWSP/invisible format characters before checking `=`, `+`, `-`, `@`,
/// `\t`, `\r`, or `\n`, prefixing dangerous payloads with a single quote `'` so Excel and
/// LibreOffice Calc treat them as literal text. Only pure finite signed numeric literals without
/// control characters, invisible format characters, or trailing newlines are preserved unquoted.
#[must_use]
pub fn neutralize_formula_cell(cell: &str) -> String {
    if cell.is_empty() {
        return String::new();
    }
    if cell.starts_with('\t') || cell.starts_with('\r') || cell.starts_with('\n') {
        return format!("'{cell}");
    }
    let trimmed = cell.trim_start_matches(is_leading_ignorable_formula_char);
    let stripped_prefix = &cell[..cell.len() - trimmed.len()];
    if stripped_prefix.contains(['\t', '\r', '\n']) {
        return format!("'{cell}");
    }
    if trimmed.starts_with('=') || trimmed.starts_with('@') {
        return format!("'{cell}");
    }
    // Preserve ONLY pure finite signed numeric literals (`-3.14`, `+42`) free of control chars,
    // invisible/BOM format chars, and trailing newlines while neutralizing formula payloads.
    if trimmed.starts_with('+') || trimmed.starts_with('-') {
        let has_unsafe_chars = cell.chars().any(|c| {
            c == '\n' || c == '\r' || c == '\t' || c.is_control() || is_invisible_formula_char(c)
        });
        let candidate = trimmed.trim_end_matches(' ');
        let is_plain_num = !has_unsafe_chars
            && candidate.parse::<f64>().is_ok_and(f64::is_finite)
            && candidate
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E'));
        if !is_plain_num {
            return format!("'{cell}");
        }
    }
    cell.to_string()
}

// ---------------------------------------------------------------------------
// 1. Calc Formula Evaluator
// ---------------------------------------------------------------------------

/// Evaluated spreadsheet cell value (including dynamic spilled arrays).
#[derive(Clone, Debug, PartialEq)]
pub enum CalcValue {
    Empty,
    Number(f64),
    Text(String),
    Bool(bool),
    Error(String),
    Array(Vec<Vec<CalcValue>>),
}

impl CalcValue {
    #[must_use]
    pub fn as_number(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(s) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Empty => String::new(),
            Self::Number(n) => {
                if (n - n.round()).abs() < 1e-9 && n.abs() < 1e15 {
                    format!("{}", n.round() as i64)
                } else {
                    format!("{n:.6}")
                        .trim_end_matches('0')
                        .trim_end_matches('.')
                        .to_string()
                }
            }
            Self::Text(s) => s.clone(),
            Self::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
            Self::Error(e) => e.clone(),
            Self::Array(rows) => rows
                .iter()
                .map(|r| {
                    r.iter()
                        .map(Self::to_display_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .collect::<Vec<_>>()
                .join(" | "),
        }
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Empty => JsonValue::Null,
            Self::Number(n) => JsonValue::Number(*n),
            Self::Text(s) => JsonValue::String(s.clone()),
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Error(e) => JsonValue::String(e.clone()),
            Self::Array(rows) => JsonValue::Array(
                rows.iter()
                    .map(|r| JsonValue::Array(r.iter().map(Self::to_json).collect()))
                    .collect(),
            ),
        }
    }
}

/// 2D spreadsheet grid supporting modern Calc/Excel formulas.
#[derive(Clone, Debug, Default)]
pub struct CalcSheet {
    pub rows: Vec<Vec<CalcValue>>,
}

impl CalcSheet {
    /// Builds a [`CalcSheet`] from CSV text.
    #[must_use]
    pub fn from_csv(csv: &str) -> Self {
        Self::from_csv_table(&CsvTable::parse(csv, ','))
    }

    /// Builds a [`CalcSheet`] from a [`CsvTable`].
    #[must_use]
    pub fn from_csv_table(tbl: &CsvTable) -> Self {
        let mut rows = Vec::new();
        if !tbl.headers.is_empty() {
            rows.push(tbl.headers.iter().map(|s| parse_literal(s)).collect());
        }
        for r in &tbl.rows {
            rows.push(r.iter().map(|s| parse_literal(s)).collect());
        }
        Self { rows }
    }

    /// Reads one cell by 0-based `(col, row)`.
    #[must_use]
    pub fn get_cell(&self, col: usize, row: usize) -> CalcValue {
        self.rows
            .get(row)
            .and_then(|r| r.get(col))
            .cloned()
            .unwrap_or(CalcValue::Empty)
    }

    /// Reads a rectangular range `A1:C5` as a 2D matrix of [`CalcValue`].
    ///
    /// Returns `None` if the reference is malformed or exceeds [`MAX_RANGE_CELLS`] cells.
    #[must_use]
    pub fn get_range(&self, range_ref: &str) -> Option<Vec<Vec<CalcValue>>> {
        if let Some((a, b)) = range_ref.trim().split_once(':') {
            let (c1, r1) = parse_a1(a)?;
            let (c2, r2) = parse_a1(b)?;
            let r_lo = r1.min(r2);
            let r_hi = r1.max(r2);
            let c_lo = c1.min(c2);
            let c_hi = c1.max(c2);
            let row_span = r_hi.checked_sub(r_lo)?.checked_add(1)?;
            let col_span = c_hi.checked_sub(c_lo)?.checked_add(1)?;
            let total_cells = row_span.checked_mul(col_span)?;
            if total_cells > MAX_RANGE_CELLS {
                return None;
            }
            let mut out = Vec::with_capacity(row_span);
            for r in r_lo..=r_hi {
                let mut row = Vec::with_capacity(col_span);
                for c in c_lo..=c_hi {
                    row.push(self.get_cell(c, r));
                }
                out.push(row);
            }
            Some(out)
        } else {
            let (c, r) = parse_a1(range_ref)?;
            Some(vec![vec![self.get_cell(c, r)]])
        }
    }

    /// Evaluates a single cell by 0-based `(col, row)`, resolving formula cells (`=...`)
    /// with cycle detection (`#CIRC!`) and recursion depth guard (`#DEPTH!`).
    #[must_use]
    pub fn evaluate_cell(&self, col: usize, row: usize) -> CalcValue {
        let mut visiting = BTreeSet::new();
        self.eval_cell_inner(col, row, 0, &mut visiting)
    }

    /// Evaluates a formula string (with or without leading `=`).
    ///
    /// Supports: `SUM`, `AVERAGE`, `MIN`, `MAX`, `COUNT`, `XLOOKUP`, `INDEX`, `MATCH`,
    /// `SUMIFS`, `COUNTIFS`, `AVERAGEIFS`, `IFERROR`, `UNIQUE`, `SORT`, `FILTER`,
    /// cell references, ranges, unary/binary arithmetic, and comparison operators.
    /// Guards against deep recursion (`#DEPTH!`), circular cell references (`#CIRC!`),
    /// oversized ranges (`#RANGE!`), and arbitrary UTF-8 input.
    #[must_use]
    pub fn evaluate(&self, expr: &str) -> CalcValue {
        let trimmed = expr.trim().trim_start_matches('=').trim();
        if trimmed.is_empty() {
            return CalcValue::Empty;
        }
        let mut visiting = BTreeSet::new();
        self.eval_expr_inner(trimmed, 0, &mut visiting)
    }

    fn eval_cell_inner(
        &self,
        col: usize,
        row: usize,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> CalcValue {
        if depth > MAX_EVAL_DEPTH {
            return CalcValue::Error("#DEPTH!".into());
        }
        let raw = self.get_cell(col, row);
        if let CalcValue::Text(ref s) = raw {
            let trimmed = s.trim_start();
            // Track active `(col, row)` call stack in `visiting` to detect direct/indirect
            // circular cell dependencies (`#CIRC!`) alongside the `MAX_EVAL_DEPTH = 64` guard.
            if let Some(formula) = trimmed.strip_prefix('=') {
                if !visiting.insert((col, row)) {
                    return CalcValue::Error("#CIRC!".into());
                }
                let res = self.eval_expr_inner(formula.trim(), depth + 1, visiting);
                visiting.remove(&(col, row));
                return res;
            }
        }
        raw
    }

    fn eval_range_checked(
        &self,
        range_ref: &str,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> std::result::Result<Option<Vec<Vec<CalcValue>>>, CalcValue> {
        if depth > MAX_EVAL_DEPTH {
            return Err(CalcValue::Error("#DEPTH!".into()));
        }
        let trimmed = range_ref.trim();
        let Some((a, b)) = trimmed.split_once(':') else {
            return Ok(None);
        };
        let (Some((c1, r1)), Some((c2, r2))) = (parse_a1(a), parse_a1(b)) else {
            if looks_like_range_ref(a, b) {
                return Err(CalcValue::Error("#RANGE!".into()));
            }
            return Ok(None);
        };
        let r_lo = r1.min(r2);
        let r_hi = r1.max(r2);
        let c_lo = c1.min(c2);
        let c_hi = c1.max(c2);
        let total = r_hi
            .checked_sub(r_lo)
            .and_then(|d| d.checked_add(1))
            .and_then(|rs| {
                c_hi.checked_sub(c_lo)
                    .and_then(|d| d.checked_add(1))
                    .and_then(|cs| rs.checked_mul(cs))
            });
        // Checked multiplication + `MAX_RANGE_CELLS` (50,000) cap prevents hostile formulas
        // like `SUM(A1:XFD1048576)` from exhausting host memory.
        let Some(total_cells) = total else {
            return Err(CalcValue::Error("#RANGE!".into()));
        };
        if total_cells > MAX_RANGE_CELLS {
            return Err(CalcValue::Error("#RANGE!".into()));
        }
        let mut out = Vec::with_capacity(r_hi - r_lo + 1);
        for r in r_lo..=r_hi {
            let mut row = Vec::with_capacity(c_hi - c_lo + 1);
            for c in c_lo..=c_hi {
                row.push(self.eval_cell_inner(c, r, depth + 1, visiting));
            }
            out.push(row);
        }
        Ok(Some(out))
    }

    fn eval_expr_inner(
        &self,
        expr: &str,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> CalcValue {
        if depth > MAX_EVAL_DEPTH {
            return CalcValue::Error("#DEPTH!".into());
        }
        let (s, paren_layers) =
            strip_outer_parens_counted(expr.trim(), MAX_EVAL_DEPTH.saturating_sub(depth) + 1);
        let depth = depth.saturating_add(paren_layers);
        if depth > MAX_EVAL_DEPTH {
            return CalcValue::Error("#DEPTH!".into());
        }
        if s.is_empty() {
            return CalcValue::Empty;
        }

        // String literal
        if is_single_string_literal(s) && !has_top_level_op(s) {
            return CalcValue::Text(s[1..s.len() - 1].replace("\"\"", "\""));
        }

        // Comparisons (=, <>, >=, <=, >, <) at top level
        for op in ["<>", ">=", "<=", "=", ">", "<"] {
            if let Some(pos) = find_top_level_op(s, op) {
                let lhs = self.eval_expr_inner(&s[..pos], depth + 1, visiting);
                if matches!(lhs, CalcValue::Error(_)) {
                    return lhs;
                }
                let rhs = self.eval_expr_inner(&s[pos + op.len()..], depth + 1, visiting);
                if matches!(rhs, CalcValue::Error(_)) {
                    return rhs;
                }
                return eval_comparison(&lhs, op, &rhs);
            }
        }

        // Addition / Subtraction at top level (right-to-left scan)
        if let Some((pos, ch)) = find_top_level_add_sub(s) {
            let lhs = self.eval_expr_inner(&s[..pos], depth + 1, visiting);
            if matches!(lhs, CalcValue::Error(_)) {
                return lhs;
            }
            let rhs = self.eval_expr_inner(&s[pos + 1..], depth + 1, visiting);
            if matches!(rhs, CalcValue::Error(_)) {
                return rhs;
            }
            return match (lhs.as_number(), rhs.as_number()) {
                (Some(a), Some(b)) => {
                    let res = if ch == '+' { a + b } else { a - b };
                    if res.is_finite() {
                        CalcValue::Number(res)
                    } else {
                        CalcValue::Error("#NUM!".into())
                    }
                }
                _ => CalcValue::Error("#VALUE!".into()),
            };
        }

        // Multiplication / Division at top level
        if let Some((pos, ch)) = find_top_level_mul_div(s) {
            let lhs = self.eval_expr_inner(&s[..pos], depth + 1, visiting);
            if matches!(lhs, CalcValue::Error(_)) {
                return lhs;
            }
            let rhs = self.eval_expr_inner(&s[pos + 1..], depth + 1, visiting);
            if matches!(rhs, CalcValue::Error(_)) {
                return rhs;
            }
            return match (lhs.as_number(), rhs.as_number()) {
                (Some(a), Some(b)) => {
                    if ch == '/' {
                        if b.abs() < 1e-15 {
                            CalcValue::Error("#DIV/0!".into())
                        } else {
                            let res = a / b;
                            if res.is_finite() {
                                CalcValue::Number(res)
                            } else {
                                CalcValue::Error("#NUM!".into())
                            }
                        }
                    } else {
                        let res = a * b;
                        if res.is_finite() {
                            CalcValue::Number(res)
                        } else {
                            CalcValue::Error("#NUM!".into())
                        }
                    }
                }
                _ => CalcValue::Error("#VALUE!".into()),
            };
        }

        // Unary negation / unary plus (e.g. =-A1, =-(1+2), =-5)
        if let Some(rest) = s.strip_prefix('-') {
            let rest = rest.trim();
            if !rest.is_empty() {
                let val = self.eval_expr_inner(rest, depth + 1, visiting);
                if matches!(val, CalcValue::Error(_)) {
                    return val;
                }
                return match val.as_number() {
                    Some(n) => CalcValue::Number(-n),
                    None => CalcValue::Error("#VALUE!".into()),
                };
            }
        } else if let Some(rest) = s.strip_prefix('+') {
            let rest = rest.trim();
            if !rest.is_empty() {
                let val = self.eval_expr_inner(rest, depth + 1, visiting);
                if matches!(val, CalcValue::Error(_)) {
                    return val;
                }
                return match val.as_number() {
                    Some(n) => CalcValue::Number(n),
                    None => CalcValue::Error("#VALUE!".into()),
                };
            }
        }

        // Function call FUNC(arg1, arg2, ...)
        if let Some((func_name, args_raw)) = split_func_call(s) {
            let args = split_top_level_args(args_raw);
            return self.eval_function_inner(
                &func_name.to_ascii_uppercase(),
                &args,
                depth + 1,
                visiting,
            );
        }

        // Range reference A1:B5
        if s.contains(':') {
            match self.eval_range_checked(s, depth + 1, visiting) {
                Ok(Some(mat)) => return CalcValue::Array(mat),
                Err(err_val) => return err_val,
                Ok(None) => {}
            }
        }

        // Single cell reference A1
        if let Some((c, r)) = parse_a1(s) {
            return self.eval_cell_inner(c, r, depth + 1, visiting);
        }

        parse_literal(s)
    }

    fn eval_function_inner(
        &self,
        name: &str,
        args: &[&str],
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> CalcValue {
        if depth > MAX_EVAL_DEPTH {
            return CalcValue::Error("#DEPTH!".into());
        }
        match name {
            "SUM" => match self.collect_numbers_inner(args, depth, visiting) {
                Ok(nums) => CalcValue::Number(nums.iter().sum()),
                Err(err) => err,
            },
            "AVERAGE" => match self.collect_numbers_inner(args, depth, visiting) {
                Ok(nums) if nums.is_empty() => CalcValue::Error("#DIV/0!".into()),
                Ok(nums) => CalcValue::Number(nums.iter().sum::<f64>() / nums.len() as f64),
                Err(err) => err,
            },
            "MIN" => match self.collect_numbers_inner(args, depth, visiting) {
                Ok(nums) => nums
                    .into_iter()
                    .reduce(f64::min)
                    .map(CalcValue::Number)
                    .unwrap_or(CalcValue::Number(0.0)),
                Err(err) => err,
            },
            "MAX" => match self.collect_numbers_inner(args, depth, visiting) {
                Ok(nums) => nums
                    .into_iter()
                    .reduce(f64::max)
                    .map(CalcValue::Number)
                    .unwrap_or(CalcValue::Number(0.0)),
                Err(err) => err,
            },
            "COUNT" => match self.collect_numbers_inner(args, depth, visiting) {
                Ok(nums) => CalcValue::Number(nums.len() as f64),
                Err(err) => err,
            },
            "IFERROR" => {
                if args.len() < 2 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let primary = self.eval_expr_inner(args[0], depth + 1, visiting);
                if matches!(primary, CalcValue::Error(_)) {
                    self.eval_expr_inner(args[1], depth + 1, visiting)
                } else {
                    primary
                }
            }
            "MATCH" => {
                if args.len() < 2 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let needle = self.eval_expr_inner(args[0], depth + 1, visiting);
                if matches!(needle, CalcValue::Error(_)) {
                    return needle;
                }
                let arr = match self.eval_range_flat_inner(args[1], depth + 1, visiting) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let match_type = args
                    .get(2)
                    .and_then(|a| self.eval_expr_inner(a, depth + 1, visiting).as_number())
                    .map(|n| n as i32)
                    .unwrap_or(0);
                if match_type == 0 {
                    for (idx, item) in arr.iter().enumerate() {
                        if values_equal(&needle, item) {
                            return CalcValue::Number((idx + 1) as f64);
                        }
                    }
                    CalcValue::Error("#N/A".into())
                } else {
                    let Some(nv) = needle.as_number() else {
                        return CalcValue::Error("#N/A".into());
                    };
                    let mut best: Option<usize> = None;
                    for (idx, item) in arr.iter().enumerate() {
                        if let Some(iv) = item.as_number() {
                            if (match_type > 0 && iv <= nv) || (match_type < 0 && iv >= nv) {
                                best = Some(idx + 1);
                            }
                        }
                    }
                    best.map(|i| CalcValue::Number(i as f64))
                        .unwrap_or_else(|| CalcValue::Error("#N/A".into()))
                }
            }
            "INDEX" => {
                if args.len() < 2 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let mat = match self.eval_matrix_inner(args[0], depth + 1, visiting) {
                    Ok(m) => m,
                    Err(e) => return e,
                };
                let r_idx = self
                    .eval_expr_inner(args[1], depth + 1, visiting)
                    .as_number()
                    .map(|n| n as usize)
                    .unwrap_or(0);
                let c_idx = args
                    .get(2)
                    .and_then(|a| self.eval_expr_inner(a, depth + 1, visiting).as_number())
                    .map(|n| n as usize)
                    .unwrap_or(1);
                if r_idx == 0 || c_idx == 0 {
                    return CalcValue::Error("#REF!".into());
                }
                mat.get(r_idx - 1)
                    .and_then(|row| row.get(c_idx - 1))
                    .cloned()
                    .unwrap_or_else(|| CalcValue::Error("#REF!".into()))
            }
            "XLOOKUP" => {
                if args.len() < 3 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let needle = self.eval_expr_inner(args[0], depth + 1, visiting);
                if matches!(needle, CalcValue::Error(_)) {
                    return needle;
                }
                let lookup_vals = match self.eval_range_flat_inner(args[1], depth + 1, visiting) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let return_vals = match self.eval_range_flat_inner(args[2], depth + 1, visiting) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                for (i, lv) in lookup_vals.iter().enumerate() {
                    if values_equal(&needle, lv) {
                        return return_vals
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| CalcValue::Error("#REF!".into()));
                    }
                }
                if let Some(fallback) = args.get(3) {
                    self.eval_expr_inner(fallback, depth + 1, visiting)
                } else {
                    CalcValue::Error("#N/A".into())
                }
            }
            "COUNTIFS" => {
                if args.len() < 2 || args.len() % 2 != 0 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let mut pairs = Vec::new();
                for ch in args.chunks(2) {
                    let vals = match self.eval_range_flat_inner(ch[0], depth + 1, visiting) {
                        Ok(v) => v,
                        Err(e) => return e,
                    };
                    let crit = self
                        .eval_expr_inner(ch[1], depth + 1, visiting)
                        .to_display_string();
                    pairs.push((vals, crit));
                }
                let n = pairs.first().map(|p| p.0.len()).unwrap_or(0);
                let mut count = 0usize;
                for i in 0..n {
                    if pairs.iter().all(|(vals, crit)| {
                        vals.get(i)
                            .map(|v| matches_criteria(v, crit))
                            .unwrap_or(false)
                    }) {
                        count += 1;
                    }
                }
                CalcValue::Number(count as f64)
            }
            "SUMIFS" | "AVERAGEIFS" => {
                if args.len() < 3 || (args.len() - 1) % 2 != 0 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let target_vals = match self.eval_range_flat_inner(args[0], depth + 1, visiting) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mut pairs = Vec::new();
                for ch in args[1..].chunks(2) {
                    let vals = match self.eval_range_flat_inner(ch[0], depth + 1, visiting) {
                        Ok(v) => v,
                        Err(e) => return e,
                    };
                    let crit = self
                        .eval_expr_inner(ch[1], depth + 1, visiting)
                        .to_display_string();
                    pairs.push((vals, crit));
                }
                let mut matched = Vec::new();
                for (i, tv) in target_vals.iter().enumerate() {
                    let ok = pairs.iter().all(|(vals, crit)| {
                        vals.get(i)
                            .map(|v| matches_criteria(v, crit))
                            .unwrap_or(false)
                    });
                    if ok {
                        if let Some(num) = tv.as_number() {
                            matched.push(num);
                        }
                    }
                }
                if name == "SUMIFS" {
                    CalcValue::Number(matched.iter().sum())
                } else if matched.is_empty() {
                    CalcValue::Error("#DIV/0!".into())
                } else {
                    CalcValue::Number(matched.iter().sum::<f64>() / matched.len() as f64)
                }
            }
            "UNIQUE" => {
                if args.is_empty() {
                    return CalcValue::Error("#VALUE!".into());
                }
                let mat = match self.eval_matrix_inner(args[0], depth + 1, visiting) {
                    Ok(m) => m,
                    Err(e) => return e,
                };
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for row in mat {
                    let sig: Vec<String> = row.iter().map(CalcValue::to_display_string).collect();
                    if seen.insert(sig) {
                        out.push(row);
                    }
                }
                CalcValue::Array(out)
            }
            "SORT" => {
                if args.is_empty() {
                    return CalcValue::Error("#VALUE!".into());
                }
                let mut mat = match self.eval_matrix_inner(args[0], depth + 1, visiting) {
                    Ok(m) => m,
                    Err(e) => return e,
                };
                let sort_col = args
                    .get(1)
                    .and_then(|a| self.eval_expr_inner(a, depth + 1, visiting).as_number())
                    .map(|n| (n as usize).saturating_sub(1))
                    .unwrap_or(0);
                let ascending = args
                    .get(2)
                    .and_then(|a| self.eval_expr_inner(a, depth + 1, visiting).as_number())
                    .map(|n| n >= 0.0)
                    .unwrap_or(true);
                mat.sort_by(|ra, rb| {
                    let va = ra.get(sort_col).unwrap_or(&CalcValue::Empty);
                    let vb = rb.get(sort_col).unwrap_or(&CalcValue::Empty);
                    let ord = compare_calc_values(va, vb);
                    if ascending {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
                CalcValue::Array(mat)
            }
            "FILTER" => {
                if args.len() < 2 {
                    return CalcValue::Error("#VALUE!".into());
                }
                let mat = match self.eval_matrix_inner(args[0], depth + 1, visiting) {
                    Ok(m) => m,
                    Err(e) => return e,
                };
                let mask =
                    match self.eval_filter_mask_inner(args[1], mat.len(), depth + 1, visiting) {
                        Ok(m) => m,
                        Err(e) => return e,
                    };
                let mut out = Vec::new();
                for (row, keep) in mat.into_iter().zip(mask) {
                    if keep {
                        out.push(row);
                    }
                }
                if out.is_empty() {
                    if let Some(empty_fb) = args.get(2) {
                        self.eval_expr_inner(empty_fb, depth + 1, visiting)
                    } else {
                        CalcValue::Error("#CALC!".into())
                    }
                } else {
                    CalcValue::Array(out)
                }
            }
            _ => CalcValue::Error(format!("#NAME?({name})")),
        }
    }

    fn eval_filter_mask_inner(
        &self,
        cond_expr: &str,
        expected_len: usize,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> std::result::Result<Vec<bool>, CalcValue> {
        if depth > MAX_EVAL_DEPTH {
            return Err(CalcValue::Error("#DEPTH!".into()));
        }
        let (s, stripped) =
            strip_outer_parens_counted(cond_expr.trim(), MAX_EVAL_DEPTH.saturating_sub(depth) + 1);
        let depth = depth.saturating_add(stripped);
        if depth > MAX_EVAL_DEPTH {
            return Err(CalcValue::Error("#DEPTH!".into()));
        }
        for op in ["<>", ">=", "<=", "=", ">", "<"] {
            if let Some(pos) = find_top_level_op(s, op) {
                let lhs_str = s[..pos].trim();
                let rhs = self.eval_expr_inner(s[pos + op.len()..].trim(), depth + 1, visiting);
                if matches!(rhs, CalcValue::Error(_)) {
                    return Err(rhs);
                }
                let lhs_vals = self.eval_range_flat_inner(lhs_str, depth + 1, visiting)?;
                return Ok(lhs_vals
                    .iter()
                    .map(|lv| matches!(eval_comparison(lv, op, &rhs), CalcValue::Bool(true)))
                    .collect());
            }
        }
        let vals = self.eval_range_flat_inner(s, depth + 1, visiting)?;
        let mut mask: Vec<bool> = vals
            .iter()
            .map(|v| match v {
                CalcValue::Bool(b) => *b,
                CalcValue::Number(n) => *n != 0.0,
                _ => false,
            })
            .collect();
        mask.resize(expected_len, false);
        Ok(mask)
    }

    fn eval_matrix_inner(
        &self,
        arg: &str,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> std::result::Result<Vec<Vec<CalcValue>>, CalcValue> {
        if let Some(mat) = self.eval_range_checked(arg, depth, visiting)? {
            return Ok(mat);
        }
        match self.eval_expr_inner(arg, depth + 1, visiting) {
            CalcValue::Array(m) => Ok(m),
            CalcValue::Error(e) => Err(CalcValue::Error(e)),
            other => Ok(vec![vec![other]]),
        }
    }

    fn eval_range_flat_inner(
        &self,
        arg: &str,
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> std::result::Result<Vec<CalcValue>, CalcValue> {
        Ok(self
            .eval_matrix_inner(arg, depth, visiting)?
            .into_iter()
            .flatten()
            .collect())
    }

    fn collect_numbers_inner(
        &self,
        args: &[&str],
        depth: usize,
        visiting: &mut BTreeSet<(usize, usize)>,
    ) -> std::result::Result<Vec<f64>, CalcValue> {
        let mut nums = Vec::new();
        for arg in args {
            for v in self.eval_range_flat_inner(arg, depth + 1, visiting)? {
                if matches!(v, CalcValue::Error(_)) {
                    return Err(v);
                }
                if let Some(n) = v.as_number() {
                    nums.push(n);
                }
            }
        }
        Ok(nums)
    }
}

// ---------------------------------------------------------------------------
// 2. Pivot Table Builder
// ---------------------------------------------------------------------------

/// Pivot aggregation function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PivotAgg {
    Sum,
    Count,
    Average,
    Min,
    Max,
}

impl PivotAgg {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "count" => Self::Count,
            "avg" | "average" | "mean" => Self::Average,
            "min" => Self::Min,
            "max" => Self::Max,
            _ => Self::Sum,
        }
    }
}

/// Builds a grouped 1D or 2D cross-tab Pivot Table from a [`CsvTable`].
pub fn build_pivot_table(
    table: &CsvTable,
    row_col: &str,
    col_col: Option<&str>,
    val_col: &str,
    agg: PivotAgg,
) -> Result<CsvTable> {
    let find_col = |name: &str| {
        table
            .headers
            .iter()
            .position(|h| h.eq_ignore_ascii_case(name.trim()))
            .ok_or_else(|| HeyHoError::NotFound(format!("pivot column '{name}' not found")))
    };
    let r_idx = find_col(row_col)?;
    let v_idx = find_col(val_col)?;
    let c_idx = match col_col.filter(|c| !c.trim().is_empty()) {
        Some(cn) => Some(find_col(cn)?),
        None => None,
    };

    let mut row_keys = BTreeSet::new();
    let mut col_keys = BTreeSet::new();
    let mut buckets: BTreeMap<(String, String), Vec<f64>> = BTreeMap::new();

    for row in &table.rows {
        let rk = row.get(r_idx).cloned().unwrap_or_default();
        let ck = match c_idx {
            Some(ci) => row.get(ci).cloned().unwrap_or_default(),
            None => val_col.to_string(),
        };
        row_keys.insert(rk.clone());
        col_keys.insert(ck.clone());
        let val = row
            .get(v_idx)
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|n| n.is_finite());
        let entry = buckets.entry((rk, ck)).or_default();
        if let Some(n) = val {
            entry.push(n);
        } else if agg == PivotAgg::Count {
            entry.push(1.0);
        }
    }

    let mut headers = vec![row_col.to_string()];
    let ordered_cols: Vec<String> = col_keys.into_iter().collect();
    headers.extend(ordered_cols.iter().cloned());

    let mut out_rows = Vec::new();
    for rk in row_keys {
        let mut r = vec![rk.clone()];
        for ck in &ordered_cols {
            let vals = buckets.get(&(rk.clone(), ck.clone()));
            let cell = match vals {
                None => match agg {
                    PivotAgg::Sum | PivotAgg::Count => "0".to_string(),
                    PivotAgg::Average | PivotAgg::Min | PivotAgg::Max => String::new(),
                },
                Some(v) if v.is_empty() => match agg {
                    PivotAgg::Sum | PivotAgg::Count => "0".to_string(),
                    PivotAgg::Average | PivotAgg::Min | PivotAgg::Max => String::new(),
                },
                Some(v) => {
                    let res = match agg {
                        PivotAgg::Sum => v.iter().sum(),
                        PivotAgg::Count => v.len() as f64,
                        PivotAgg::Average => v.iter().sum::<f64>() / v.len() as f64,
                        PivotAgg::Min => v.iter().copied().fold(f64::INFINITY, f64::min),
                        PivotAgg::Max => v.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    };
                    CalcValue::Number(res).to_display_string()
                }
            };
            r.push(cell);
        }
        out_rows.push(r);
    }

    Ok(CsvTable {
        headers,
        rows: out_rows,
    })
}

// ---------------------------------------------------------------------------
// 3. Jupyter `.ipynb` v4.5 Read/Write
// ---------------------------------------------------------------------------

/// Captured text output inside a `.ipynb` code cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotebookOutput {
    pub output_type: String,
    pub name: String,
    pub text: String,
}

/// One cell in a Jupyter `.ipynb` v4.5 notebook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotebookCell {
    pub id: String,
    pub cell_type: String,
    pub source: String,
    pub execution_count: Option<u64>,
    pub outputs: Vec<NotebookOutput>,
}

/// Jupyter Notebook v4.5 document model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notebook {
    pub nbformat: u32,
    pub nbformat_minor: u32,
    pub kernel_name: String,
    pub language: String,
    pub cells: Vec<NotebookCell>,
}

impl Default for Notebook {
    fn default() -> Self {
        Self {
            nbformat: 4,
            nbformat_minor: 5,
            kernel_name: "python3".to_string(),
            language: "python".to_string(),
            cells: Vec::new(),
        }
    }
}

impl Notebook {
    /// Parses a `.ipynb` JSON string into a [`Notebook`].
    pub fn from_ipynb_json(raw: &str) -> Result<Self> {
        let val = parse_json(raw)?;
        let nbformat = val.get("nbformat").and_then(JsonValue::as_u64).unwrap_or(4) as u32;
        let nbformat_minor = val
            .get("nbformat_minor")
            .and_then(JsonValue::as_u64)
            .unwrap_or(5) as u32;
        let kernel_name = val
            .get("metadata")
            .and_then(|m| m.get("kernelspec"))
            .and_then(|k| k.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("python3")
            .to_string();
        let language = val
            .get("metadata")
            .and_then(|m| m.get("language_info"))
            .and_then(|l| l.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("python")
            .to_string();

        let mut cells = Vec::new();
        if let Some(arr) = val.get("cells").and_then(JsonValue::as_array) {
            for (idx, c) in arr.iter().enumerate() {
                let cell_type = c
                    .get("cell_type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("code")
                    .to_string();
                let id = c
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("cell-{:04}", idx + 1));
                let source = json_source_to_string(c.get("source"));
                let execution_count = c.get("execution_count").and_then(JsonValue::as_u64);
                let mut outputs = Vec::new();
                if let Some(o_arr) = c.get("outputs").and_then(JsonValue::as_array) {
                    for o in o_arr {
                        let output_type = o
                            .get("output_type")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("stream")
                            .to_string();
                        let name = o
                            .get("name")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("stdout")
                            .to_string();
                        let text = if let Some(t) = o.get("text") {
                            json_source_to_string(Some(t))
                        } else if let Some(d) = o.get("data").and_then(|d| d.get("text/plain")) {
                            json_source_to_string(Some(d))
                        } else {
                            String::new()
                        };
                        outputs.push(NotebookOutput {
                            output_type,
                            name,
                            text,
                        });
                    }
                }
                cells.push(NotebookCell {
                    id,
                    cell_type,
                    source,
                    execution_count,
                    outputs,
                });
            }
        }
        Ok(Self {
            nbformat,
            nbformat_minor,
            kernel_name,
            language,
            cells,
        })
    }

    /// Serializes to standards-compliant Jupyter `.ipynb` v4.5 JSON.
    #[must_use]
    pub fn to_ipynb_json(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert(
            "nbformat".into(),
            JsonValue::Number(f64::from(self.nbformat)),
        );
        root.insert(
            "nbformat_minor".into(),
            JsonValue::Number(f64::from(self.nbformat_minor)),
        );

        let mut ks = BTreeMap::new();
        ks.insert(
            "display_name".into(),
            JsonValue::String(self.kernel_name.clone()),
        );
        ks.insert("language".into(), JsonValue::String(self.language.clone()));
        ks.insert("name".into(), JsonValue::String(self.kernel_name.clone()));

        let mut li = BTreeMap::new();
        li.insert("name".into(), JsonValue::String(self.language.clone()));

        let mut meta = BTreeMap::new();
        meta.insert("kernelspec".into(), JsonValue::Object(ks));
        meta.insert("language_info".into(), JsonValue::Object(li));
        root.insert("metadata".into(), JsonValue::Object(meta));

        let cells_json: Vec<JsonValue> = self
            .cells
            .iter()
            .map(|c| {
                let mut cm = BTreeMap::new();
                cm.insert("id".into(), JsonValue::String(c.id.clone()));
                cm.insert("cell_type".into(), JsonValue::String(c.cell_type.clone()));
                cm.insert("metadata".into(), JsonValue::object());
                cm.insert("source".into(), string_to_ipynb_lines(&c.source));
                if c.cell_type == "code" {
                    cm.insert(
                        "execution_count".into(),
                        c.execution_count
                            .map(|n| JsonValue::Number(n as f64))
                            .unwrap_or(JsonValue::Null),
                    );
                    let outs: Vec<JsonValue> = c
                        .outputs
                        .iter()
                        .map(|o| {
                            let mut om = BTreeMap::new();
                            om.insert(
                                "output_type".into(),
                                JsonValue::String(o.output_type.clone()),
                            );
                            om.insert("name".into(), JsonValue::String(o.name.clone()));
                            om.insert("text".into(), string_to_ipynb_lines(&o.text));
                            JsonValue::Object(om)
                        })
                        .collect();
                    cm.insert("outputs".into(), JsonValue::Array(outs));
                }
                JsonValue::Object(cm)
            })
            .collect();
        root.insert("cells".into(), JsonValue::Array(cells_json));
        JsonValue::Object(root).to_pretty_string()
    }

    /// Atomically writes `.ipynb` v4.5 JSON to disk.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        atomic_write(path, &self.to_ipynb_json())
    }

    /// Reads a `.ipynb` file from disk.
    pub fn read_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Self::from_ipynb_json(&raw)
    }

    /// Converts all Markdown and code cells (with captured outputs) into clean Markdown.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = Vec::new();
        for c in &self.cells {
            if c.cell_type == "markdown" {
                out.push(c.source.trim().to_string());
            } else {
                out.push(format!(
                    "```{}\n{}\n```",
                    self.language,
                    c.source.trim_end()
                ));
                for o in &c.outputs {
                    if !o.text.trim().is_empty() {
                        out.push(format!("```plain\n{}\n```", o.text.trim_end()));
                    }
                }
            }
        }
        out.join("\n\n") + "\n"
    }
}

// ---------------------------------------------------------------------------
// 4. Optional Local Python (Matplotlib/Seaborn) & R Subprocess Bridge
// ---------------------------------------------------------------------------

/// Outcome of an optional local external tool execution (graceful when absent).
#[derive(Clone, Debug)]
pub struct SubprocessOutcome {
    pub available: bool,
    pub binary: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub output_path: Option<PathBuf>,
    pub message: String,
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<(ExitStatus, String, String)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HeyHoError::Other(format!("failed spawning subprocess: {e}")))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing subprocess stdout".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing subprocess stderr".into()))?;

    // Drain stdout and stderr concurrently on bounded reader threads so verbose scripts
    // cannot deadlock on full OS pipe buffers before the timeout watchdog fires.
    let out_h = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .take(max_output_bytes as u64)
            .read_to_end(&mut buf);
        buf
    });
    let err_h = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stderr_pipe
            .take(max_output_bytes.min(1024 * 1024) as u64)
            .read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err(HeyHoError::Other(format!(
                    "subprocess timed out after {}s",
                    timeout.as_secs()
                )));
            }
            None => thread::sleep(Duration::from_millis(15)),
        }
    };
    let stdout = String::from_utf8_lossy(&out_h.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_h.join().unwrap_or_default()).into_owned();
    Ok((status, stdout, stderr))
}

/// Detects local Python 3 interpreter (rejecting empty Windows Store alias stubs).
#[must_use]
pub fn detect_python() -> Option<String> {
    for bin in ["python3", "python"] {
        if let Ok(out) = Command::new(bin).arg("--version").output() {
            if out.status.success() {
                let combined = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if combined.contains("Python 3") {
                    return Some(bin.to_string());
                }
            }
        }
    }
    None
}

/// Detects local `Rscript` interpreter.
#[must_use]
pub fn detect_rscript() -> Option<String> {
    if Command::new("Rscript")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        Some("Rscript".to_string())
    } else {
        None
    }
}

/// Executes a local Python plotting script (Matplotlib/Seaborn with `MPLBACKEND=Agg`)
/// passing `HEYHO_PLOT_OUT=<out_path>`. Falls back gracefully if Python is absent.
pub fn run_python_plot(code: &str, out_path: &Path) -> Result<SubprocessOutcome> {
    let Some(py) = detect_python() else {
        return Ok(SubprocessOutcome {
            available: false,
            binary: None,
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "Local Python not found; use built-in pure-Rust SVG chart engine instead."
                .into(),
        });
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_script =
        std::env::temp_dir().join(format!("heyho_py_plot_{}_{nanos}.py", std::process::id()));
    atomic_write(&tmp_script, code)?;
    let mut cmd = Command::new(&py);
    cmd.arg(&tmp_script)
        .env("MPLBACKEND", "Agg")
        .env("HEYHO_PLOT_OUT", out_path);
    let res = run_command_with_timeout(&mut cmd, SUBPROCESS_TIMEOUT, SUBPROCESS_MAX_OUTPUT_BYTES);
    let _ = fs::remove_file(&tmp_script);

    let (status, stdout, stderr) = res?;
    if !status.success() {
        return Err(HeyHoError::Other(format!(
            "Python plot script failed: {stderr}"
        )));
    }
    Ok(SubprocessOutcome {
        available: true,
        binary: Some(py),
        stdout,
        stderr,
        output_path: Some(out_path.to_path_buf()),
        message: format!("Python plot executed -> {}", out_path.display()),
    })
}

/// Executes a local R plotting script (`Rscript`) passing `HEYHO_PLOT_OUT=<out_path>`.
/// Falls back gracefully when R is not installed locally.
pub fn run_r_plot(code: &str, out_path: &Path) -> Result<SubprocessOutcome> {
    let Some(rbin) = detect_rscript() else {
        return Ok(SubprocessOutcome {
            available: false,
            binary: None,
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "Local Rscript not found; skipped R plotting gracefully.".into(),
        });
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_script =
        std::env::temp_dir().join(format!("heyho_r_plot_{}_{nanos}.R", std::process::id()));
    atomic_write(&tmp_script, code)?;
    let mut cmd = Command::new(&rbin);
    cmd.arg("--vanilla")
        .arg(&tmp_script)
        .env("HEYHO_PLOT_OUT", out_path);
    let res = run_command_with_timeout(&mut cmd, SUBPROCESS_TIMEOUT, SUBPROCESS_MAX_OUTPUT_BYTES);
    let _ = fs::remove_file(&tmp_script);

    let (status, stdout, stderr) = res?;
    if !status.success() {
        return Err(HeyHoError::Other(format!("R plot script failed: {stderr}")));
    }
    Ok(SubprocessOutcome {
        available: true,
        binary: Some(rbin),
        stdout,
        stderr,
        output_path: Some(out_path.to_path_buf()),
        message: format!("R plot executed -> {}", out_path.display()),
    })
}

/// Executes Python code cells in a [`Notebook`] in a single persistent Python kernel session
/// (preserving cross-cell imports and variables) and captures stdout/stderr per cell.
pub fn execute_notebook_python(nb: &mut Notebook) -> Result<SubprocessOutcome> {
    let Some(py) = detect_python() else {
        return Ok(SubprocessOutcome {
            available: false,
            binary: None,
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "Local Python not found; notebook execution skipped gracefully.".into(),
        });
    };

    let mut code_indices = Vec::new();
    let mut cell_sources_json = Vec::new();
    for (idx, cell) in nb.cells.iter().enumerate() {
        if cell.cell_type == "code" && !cell.source.trim().is_empty() {
            code_indices.push(idx);
            cell_sources_json.push(JsonValue::String(cell.source.clone()));
        }
    }
    if code_indices.is_empty() {
        return Ok(SubprocessOutcome {
            available: true,
            binary: Some(py),
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "Executed 0 Python code cell(s).".into(),
        });
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let payload_path = std::env::temp_dir().join(format!("heyho_nb_cells_{pid}_{nanos}.json"));
    let runner_path = std::env::temp_dir().join(format!("heyho_nb_runner_{pid}_{nanos}.py"));
    let payload_str = JsonValue::Array(cell_sources_json).to_compact_string();
    atomic_write(&payload_path, &payload_str)?;

    let runner_py = r#"import contextlib, io, json, sys, traceback
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cells = json.load(fh)
ns = {"__name__": "__main__"}
results = []
for src in cells:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            exec(compile(src, "<heyho-cell>", "exec"), ns, ns)
        except Exception:
            traceback.print_exc(file=err_buf)
    results.append({"stdout": out_buf.getvalue(), "stderr": err_buf.getvalue()})
sys.stdout.write(json.dumps(results))
"#;
    atomic_write(&runner_path, runner_py)?;

    // Pass code cells out-of-band via a temporary JSON file (zero shell interpolation) and
    // force headless `MPLBACKEND=Agg` while sharing one Python namespace across cells.
    let mut cmd = Command::new(&py);
    cmd.arg(&runner_path)
        .arg(&payload_path)
        .env("MPLBACKEND", "Agg");
    let res = run_command_with_timeout(&mut cmd, SUBPROCESS_TIMEOUT, SUBPROCESS_MAX_OUTPUT_BYTES);
    let _ = fs::remove_file(&payload_path);
    let _ = fs::remove_file(&runner_path);

    let (status, raw_stdout, raw_stderr) = res?;
    if !status.success() {
        return Err(HeyHoError::Other(format!(
            "Python notebook kernel failed: {raw_stderr}"
        )));
    }
    let parsed = parse_json(&raw_stdout)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| HeyHoError::InvalidFormat("unexpected notebook runner output".into()))?;

    let mut combined_stdout = String::new();
    let mut combined_stderr = String::new();
    let mut exec_counter = 0u64;
    for (pos, &cell_idx) in code_indices.iter().enumerate() {
        exec_counter += 1;
        let cell = &mut nb.cells[cell_idx];
        cell.execution_count = Some(exec_counter);
        cell.outputs.clear();
        if let Some(obj) = arr.get(pos) {
            let so = obj
                .get("stdout")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let se = obj
                .get("stderr")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            if !so.is_empty() {
                combined_stdout.push_str(&so);
                cell.outputs.push(NotebookOutput {
                    output_type: "stream".into(),
                    name: "stdout".into(),
                    text: so,
                });
            }
            if !se.is_empty() {
                combined_stderr.push_str(&se);
                cell.outputs.push(NotebookOutput {
                    output_type: "stream".into(),
                    name: "stderr".into(),
                    text: se,
                });
            }
        }
    }
    Ok(SubprocessOutcome {
        available: true,
        binary: Some(py),
        stdout: combined_stdout,
        stderr: combined_stderr,
        output_path: None,
        message: format!("Executed {exec_counter} Python code cell(s)."),
    })
}

// ---------------------------------------------------------------------------
// 5. Optional Local `whisper.cpp` Dictation & OS TTS Command Adapters
// ---------------------------------------------------------------------------

/// Detects a local offline `whisper.cpp` CLI binary (`HEYHO_WHISPER_BIN`, `whisper-cli`, `whisper-cpp`).
#[must_use]
pub fn detect_whisper_cli() -> Option<String> {
    if let Ok(env_bin) = std::env::var("HEYHO_WHISPER_BIN") {
        if !env_bin.trim().is_empty() && Path::new(env_bin.trim()).exists() {
            return Some(env_bin.trim().to_string());
        }
    }
    for bin in ["whisper-cli", "whisper-cpp"] {
        if Command::new(bin)
            .arg("--help")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Some(bin.to_string());
        }
    }
    None
}

/// Builds deterministic offline `whisper.cpp` CLI arguments (`-m <model> -f <wav> -l <lang> --no-timestamps`).
#[must_use]
pub fn build_whisper_args(model_path: &Path, audio_wav: &Path, lang: &str) -> Vec<String> {
    vec![
        "-m".into(),
        model_path.display().to_string(),
        "-f".into(),
        audio_wav.display().to_string(),
        "-l".into(),
        if lang.trim().is_empty() {
            "en"
        } else {
            lang.trim()
        }
        .into(),
        "--no-timestamps".into(),
    ]
}

/// Runs local offline `whisper.cpp` transcription if installed, falling back gracefully when absent.
pub fn transcribe_audio_offline(
    model_path: &Path,
    audio_wav: &Path,
    lang: &str,
) -> Result<SubprocessOutcome> {
    let Some(bin) = detect_whisper_cli() else {
        return Ok(SubprocessOutcome {
            available: false,
            binary: None,
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "Local whisper.cpp CLI not installed; offline dictation unavailable.".into(),
        });
    };
    let args = build_whisper_args(model_path, audio_wav, lang);
    let mut cmd = Command::new(&bin);
    cmd.args(&args);
    let (_status, stdout, stderr) = run_command_with_timeout(
        &mut cmd,
        Duration::from_secs(300),
        SUBPROCESS_MAX_OUTPUT_BYTES,
    )?;
    Ok(SubprocessOutcome {
        available: true,
        binary: Some(bin),
        stdout: stdout.trim().to_string(),
        stderr: stderr.trim().to_string(),
        output_path: None,
        message: "Offline whisper.cpp transcription completed.".into(),
    })
}

/// Detects an offline OS text-to-speech command (`espeak-ng`, `espeak`, `spd-say`, macOS `say`).
#[must_use]
pub fn detect_os_tts() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/say").is_file()
            || Command::new("which")
                .arg("say")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        {
            return Some("say".to_string());
        }
    }

    for bin in ["espeak-ng", "espeak", "spd-say"] {
        if Command::new(bin)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Some(bin.to_string());
        }
    }
    None
}

/// Builds safe (zero-shell, `--`-terminated) OS TTS command arguments.
#[must_use]
pub fn build_tts_args(binary: &str, text: &str, wpm: u16) -> Vec<String> {
    let speed = wpm.clamp(80, 360).to_string();
    match binary {
        "say" => vec!["-r".into(), speed, "--".into(), text.into()],
        "espeak-ng" | "espeak" => vec!["-s".into(), speed, "--".into(), text.into()],
        _ => vec!["--".into(), text.into()],
    }
}

/// Speaks `text` using a local offline OS TTS engine when installed (graceful fallback when absent).
pub fn speak_text_offline(text: &str, wpm: u16) -> Result<SubprocessOutcome> {
    let Some(bin) = detect_os_tts() else {
        return Ok(SubprocessOutcome {
            available: false,
            binary: None,
            stdout: String::new(),
            stderr: String::new(),
            output_path: None,
            message: "No local OS TTS engine (espeak-ng/espeak/say) found; skipped gracefully."
                .into(),
        });
    };
    let args = build_tts_args(&bin, text, wpm);
    let mut cmd = Command::new(&bin);
    cmd.args(&args);
    let (_status, stdout, stderr) =
        run_command_with_timeout(&mut cmd, SUBPROCESS_TIMEOUT, SUBPROCESS_MAX_OUTPUT_BYTES)?;
    Ok(SubprocessOutcome {
        available: true,
        binary: Some(bin),
        stdout,
        stderr,
        output_path: None,
        message: "Spoke text via local offline OS TTS.".into(),
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn parse_literal(raw: &str) -> CalcValue {
    let t = raw.trim();
    if t.is_empty() {
        return CalcValue::Empty;
    }
    if t.eq_ignore_ascii_case("true") {
        return CalcValue::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return CalcValue::Bool(false);
    }
    if let Ok(n) = t.parse::<f64>() {
        if n.is_finite() {
            return CalcValue::Number(n);
        }
    }
    CalcValue::Text(t.to_string())
}

fn parse_a1(cell_ref: &str) -> Option<(usize, usize)> {
    let s = cell_ref.trim().replace('$', "");
    let letters: String = s.chars().take_while(char::is_ascii_alphabetic).collect();
    let digits: String = s.chars().skip(letters.len()).collect();
    if letters.is_empty() || digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut col = 0usize;
    for ch in letters.to_ascii_uppercase().bytes() {
        col = col
            .checked_mul(26)?
            .checked_add(usize::from(ch - b'A' + 1))?;
        if col > MAX_EXCEL_COL {
            return None;
        }
    }
    let row = digits.parse::<usize>().ok()?;
    if row == 0 || row > MAX_EXCEL_ROW || col == 0 {
        return None;
    }
    Some((col - 1, row - 1))
}

fn looks_like_range_ref(a: &str, b: &str) -> bool {
    let is_ref_shape = |part: &str| {
        let s = part.trim().replace('$', "");
        let alpha_n = s.chars().take_while(char::is_ascii_alphabetic).count();
        let rest = &s[alpha_n..];
        alpha_n > 0 && !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
    };
    is_ref_shape(a) && is_ref_shape(b)
}

fn strip_outer_parens_counted(mut s: &str, max_layers: usize) -> (&str, usize) {
    let mut layers = 0usize;
    while layers < max_layers {
        if !(s.starts_with('(') && s.ends_with(')')) {
            return (s, layers);
        }
        let mut depth = 0usize;
        let mut in_q = false;
        let mut closes_at_end = true;
        for (idx, ch) in s.char_indices() {
            match ch {
                '"' => in_q = !in_q,
                '(' if !in_q => depth += 1,
                ')' if !in_q => {
                    if depth == 0 {
                        closes_at_end = false;
                        break;
                    }
                    depth -= 1;
                    if depth == 0 && idx + 1 < s.len() {
                        closes_at_end = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if closes_at_end && depth == 0 && !in_q {
            s = s[1..s.len() - 1].trim();
            layers += 1;
        } else {
            return (s, layers);
        }
    }
    (s, layers)
}

fn is_single_string_literal(s: &str) -> bool {
    if !(s.starts_with('"') && s.ends_with('"') && s.len() >= 2) {
        return false;
    }
    let inner = &s[1..s.len() - 1];
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if chars.peek() == Some(&'"') {
                chars.next();
            } else {
                return false;
            }
        }
    }
    true
}

fn has_top_level_op(s: &str) -> bool {
    let mut depth = 0usize;
    let mut in_q = false;
    for ch in s.chars() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => depth = depth.saturating_sub(1),
            '+' | '-' | '*' | '/' | '=' | '<' | '>' if !in_q && depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn find_top_level_op(s: &str, op: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_q = false;
    let bytes = s.as_bytes();
    for (i, ch) in s.char_indices() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => depth = depth.saturating_sub(1),
            _ if !in_q && depth == 0 && s[i..].starts_with(op) => {
                // Avoid matching '=' inside '<=' or '>='
                if op == "=" && i > 0 && matches!(bytes[i - 1], b'<' | b'>') {
                    continue;
                }
                if (op == "<" || op == ">")
                    && bytes
                        .get(i + 1)
                        .copied()
                        .is_some_and(|n| n == b'=' || n == b'>')
                {
                    continue;
                }
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_add_sub(s: &str) -> Option<(usize, char)> {
    let mut depth = 0usize;
    let mut in_q = false;
    let mut prev_non_space: Option<char> = None;
    let mut last: Option<(usize, char)> = None;
    for (i, ch) in s.char_indices() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => depth = depth.saturating_sub(1),
            '+' | '-'
                if !in_q
                    && depth == 0
                    && i > 0
                    && !matches!(
                        prev_non_space,
                        None | Some('+' | '-' | '*' | '/' | '(' | ',' | 'e' | 'E')
                    ) =>
            {
                last = Some((i, ch));
            }
            _ => {}
        }
        if !ch.is_whitespace() {
            prev_non_space = Some(ch);
        }
    }
    last
}

fn find_top_level_mul_div(s: &str) -> Option<(usize, char)> {
    let mut depth = 0usize;
    let mut in_q = false;
    let mut last: Option<(usize, char)> = None;
    for (i, ch) in s.char_indices() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => depth = depth.saturating_sub(1),
            '*' | '/' if !in_q && depth == 0 => last = Some((i, ch)),
            _ => {}
        }
    }
    last
}

fn split_func_call(s: &str) -> Option<(&str, &str)> {
    if !s.ends_with(')') {
        return None;
    }
    let open = s.find('(')?;
    let name = s[..open].trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return None;
    }
    // Verify the opening '(' closes at the final ')'.
    let mut depth = 0usize;
    let mut in_q = false;
    for (idx, ch) in s[open..].char_indices() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => {
                depth = depth.saturating_sub(1);
                if depth == 0 && open + idx + 1 < s.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 || in_q {
        return None;
    }
    Some((name, &s[open + 1..s.len() - 1]))
}

fn split_top_level_args(s: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_q = false;
    for (i, ch) in s.char_indices() {
        match ch {
            '"' => in_q = !in_q,
            '(' if !in_q => depth += 1,
            ')' if !in_q => depth = depth.saturating_sub(1),
            ',' if !in_q && depth == 0 => {
                args.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() || !args.is_empty() {
        args.push(tail);
    }
    args
}

fn values_equal(a: &CalcValue, b: &CalcValue) -> bool {
    match (a.as_number(), b.as_number()) {
        (Some(x), Some(y)) => (x - y).abs() < 1e-9,
        _ => a
            .to_display_string()
            .eq_ignore_ascii_case(&b.to_display_string()),
    }
}

fn compare_calc_values(a: &CalcValue, b: &CalcValue) -> std::cmp::Ordering {
    match (a.as_number(), b.as_number()) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        _ => a
            .to_display_string()
            .to_ascii_lowercase()
            .cmp(&b.to_display_string().to_ascii_lowercase()),
    }
}

fn eval_comparison(lhs: &CalcValue, op: &str, rhs: &CalcValue) -> CalcValue {
    let res = match op {
        "=" => values_equal(lhs, rhs),
        "<>" => !values_equal(lhs, rhs),
        ">" => compare_calc_values(lhs, rhs) == std::cmp::Ordering::Greater,
        ">=" => compare_calc_values(lhs, rhs) != std::cmp::Ordering::Less,
        "<" => compare_calc_values(lhs, rhs) == std::cmp::Ordering::Less,
        "<=" => compare_calc_values(lhs, rhs) != std::cmp::Ordering::Greater,
        _ => false,
    };
    CalcValue::Bool(res)
}

fn matches_criteria(val: &CalcValue, crit: &str) -> bool {
    let c = crit.trim();
    for op in ["<>", ">=", "<=", "=", ">", "<"] {
        if let Some(rest) = c.strip_prefix(op) {
            let rhs = parse_literal(rest.trim());
            return matches!(eval_comparison(val, op, &rhs), CalcValue::Bool(true));
        }
    }
    values_equal(val, &parse_literal(c))
}

fn json_source_to_string(v: Option<&JsonValue>) -> String {
    match v {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(JsonValue::as_str)
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn string_to_ipynb_lines(s: &str) -> JsonValue {
    if s.is_empty() {
        return JsonValue::Array(Vec::new());
    }
    let lines: Vec<&str> = s.split('\n').collect();
    let arr: Vec<JsonValue> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            if idx + 1 < lines.len() {
                JsonValue::String(format!("{line}\n"))
            } else {
                JsonValue::String((*line).to_string())
            }
        })
        .collect();
    JsonValue::Array(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calc_evaluates_all_modern_functions_and_pivot_table() {
        let csv = "\
Caller,Cohort,F1,Pass
CANOES,UK,0.81,YES
ExomeDepth,UK,0.89,YES
GATK,AFR,0.93,YES
Consensus,AFR,0.96,YES
Consensus,UK,0.97,YES
";
        let sheet = CalcSheet::from_csv(csv);
        assert_eq!(
            sheet.evaluate("=SUM(C2:C6)"),
            CalcValue::Number(0.81 + 0.89 + 0.93 + 0.96 + 0.97)
        );
        let avg = sheet.evaluate("=AVERAGE(C2:C6)").as_number().unwrap();
        assert!((avg - 0.912).abs() < 1e-6);

        assert_eq!(
            sheet.evaluate(r#"=XLOOKUP("GATK", A2:A6, C2:C6, 0)"#),
            CalcValue::Number(0.93)
        );
        assert_eq!(
            sheet.evaluate(r#"=XLOOKUP("Missing", A2:A6, C2:C6, "NONE")"#),
            CalcValue::Text("NONE".into())
        );
        assert_eq!(
            sheet.evaluate(r#"=INDEX(C2:C6, MATCH("ExomeDepth", A2:A6, 0))"#),
            CalcValue::Number(0.89)
        );
        assert_eq!(
            sheet.evaluate(r#"=COUNTIFS(B2:B6, "AFR", C2:C6, ">=0.95")"#),
            CalcValue::Number(1.0)
        );
        let sumifs = sheet
            .evaluate(r#"=SUMIFS(C2:C6, B2:B6, "AFR")"#)
            .as_number()
            .unwrap();
        assert!((sumifs - 1.89).abs() < 1e-6);
        let avgifs = sheet
            .evaluate(r#"=AVERAGEIFS(C2:C6, B2:B6, "AFR")"#)
            .as_number()
            .unwrap();
        assert!((avgifs - 0.945).abs() < 1e-6);
        assert_eq!(
            sheet.evaluate(r#"=IFERROR(1/0, "SAFE")"#),
            CalcValue::Text("SAFE".into())
        );

        // UNIQUE, SORT, FILTER
        let uniq = sheet.evaluate("=UNIQUE(B2:B6)");
        if let CalcValue::Array(rows) = uniq {
            assert_eq!(rows.len(), 2);
        } else {
            panic!("UNIQUE did not return array");
        }
        let sorted = sheet.evaluate("=SORT(A2:C6, 3, -1)");
        if let CalcValue::Array(rows) = sorted {
            assert_eq!(rows[0][2], CalcValue::Number(0.97));
        } else {
            panic!("SORT did not return array");
        }
        let filtered = sheet.evaluate("=FILTER(A2:C6, C2:C6>=0.95)");
        if let CalcValue::Array(rows) = filtered {
            assert_eq!(rows.len(), 2);
        } else {
            panic!("FILTER did not return array");
        }

        // Pivot Table
        let tbl = CsvTable::parse(csv, ',');
        let pivot =
            build_pivot_table(&tbl, "Cohort", Some("Pass"), "F1", PivotAgg::Average).unwrap();
        assert_eq!(pivot.headers, vec!["Cohort", "YES"]);
        assert_eq!(pivot.rows.len(), 2);
    }

    #[test]
    fn ipynb_v45_roundtrip_and_whisper_tts_adapters() {
        let mut nb = Notebook::default();
        nb.cells.push(NotebookCell {
            id: "c1".into(),
            cell_type: "markdown".into(),
            source: "# Analysis Notebook".into(),
            execution_count: None,
            outputs: vec![],
        });
        nb.cells.push(NotebookCell {
            id: "c2".into(),
            cell_type: "code".into(),
            source: "print(2 + 2)".into(),
            execution_count: Some(1),
            outputs: vec![NotebookOutput {
                output_type: "stream".into(),
                name: "stdout".into(),
                text: "4\n".into(),
            }],
        });
        let json = nb.to_ipynb_json();
        assert!(json.contains(r#""nbformat": 4"#));
        assert!(json.contains(r#""nbformat_minor": 5"#));
        let parsed = Notebook::from_ipynb_json(&json).unwrap();
        assert_eq!(parsed.cells.len(), 2);
        assert!(parsed.to_markdown().contains("```python"));

        let w_args = build_whisper_args(Path::new("ggml-base.bin"), Path::new("note.wav"), "en");
        assert!(w_args.contains(&"--no-timestamps".to_string()));
        let t_args = build_tts_args("espeak-ng", "Hello", 170);
        assert_eq!(t_args, vec!["-s", "170", "--", "Hello"]);
        let flag_args = build_tts_args("say", "-v evil", 170);
        assert_eq!(flag_args, vec!["-r", "170", "--", "-v evil"]);
    }

    #[test]
    fn calc_hardening_utf8_bounds_depth_cycles_unary_and_formula_neutralizer() {
        let mut sheet = CalcSheet::from_csv("A,B\n10,=A2*2\n");
        // UTF-8 emoji/non-ASCII expression must never panic
        assert_eq!(sheet.evaluate("=😀+1"), CalcValue::Error("#VALUE!".into()));
        assert_eq!(sheet.evaluate("=α+1"), CalcValue::Error("#VALUE!".into()));

        // Oversized range must return None / #RANGE! without OOM
        assert!(sheet.get_range("A1:ZZ999999").is_none());
        assert_eq!(
            sheet.evaluate("=SUM(A1:ZZ999999)"),
            CalcValue::Error("#RANGE!".into())
        );
        assert!(parse_a1("AAAAAAAAAAAAAAAAAAAA1").is_none());

        // Deep parens & deep recursion must terminate cleanly with #DEPTH!
        let deep_parens = format!("={}1{}", "(".repeat(200), ")".repeat(200));
        assert_eq!(
            sheet.evaluate(&deep_parens),
            CalcValue::Error("#DEPTH!".into())
        );
        let deep_sum = format!("=1{}", "+1".repeat(200));
        assert_eq!(
            sheet.evaluate(&deep_sum),
            CalcValue::Error("#DEPTH!".into())
        );

        // Unary negation & formula-cell chaining
        assert_eq!(sheet.evaluate("=-A2"), CalcValue::Number(-10.0));
        assert_eq!(sheet.evaluate("=B2"), CalcValue::Number(20.0));

        // Cycle detection (#CIRC!)
        sheet.rows.push(vec![
            CalcValue::Text("=B3".into()),
            CalcValue::Text("=A3".into()),
        ]);
        assert_eq!(sheet.evaluate("=A3"), CalcValue::Error("#CIRC!".into()));
        assert_eq!(sheet.evaluate_cell(0, 2), CalcValue::Error("#CIRC!".into()));

        // CSV / formula-injection neutralization
        assert_eq!(
            neutralize_formula_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(neutralize_formula_cell("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(neutralize_formula_cell("+1+1"), "'+1+1");
        assert_eq!(neutralize_formula_cell("-1+1"), "'-1+1");
        assert_eq!(neutralize_formula_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(neutralize_formula_cell("-3.14"), "-3.14");
        assert_eq!(neutralize_formula_cell("NormalText"), "NormalText");

        // Persistent Python kernel preserves cross-cell variables when python3 is installed
        if detect_python().is_some() {
            let mut nb = Notebook::default();
            nb.cells.push(NotebookCell {
                id: "c1".into(),
                cell_type: "code".into(),
                source: "shared_val = 40".into(),
                execution_count: None,
                outputs: vec![],
            });
            nb.cells.push(NotebookCell {
                id: "c2".into(),
                cell_type: "code".into(),
                source: "print(shared_val + 2)".into(),
                execution_count: None,
                outputs: vec![],
            });
            let res = execute_notebook_python(&mut nb).unwrap();
            assert!(res.available);
            assert_eq!(res.stdout.trim(), "42");
        }
    }

    #[test]
    fn rt2_neutralize_formula_cell_blocks_bom_zwsp_controls_and_trailing_newlines() {
        for bypass in [
            "\u{feff}=CMD|' /C calc'!A0",
            "\u{200b}=1+1",
            "\u{200f}@SUM(A1:A2)",
            "\u{202e}+CMD|' /C id'!A0",
            "\u{2060}-2+3",
            "\u{00ad}=HYPERLINK(\"http://evil\")",
            "\u{180e}=1+1",
            "\x00=1+1",
            "\x01+1+1",
            "\x1f@SUM(1,2)",
            "\x7f=1+1",
            "\u{0085}=1+1",
            "\u{009b}=1+1",
            "\u{feff}+42",
            "\u{200b}-3.14",
            "-3.14\n",
            "+42\r\n=1+1",
            "\n=1+1",
            "\u{feff}\t=1+1",
        ] {
            let out = neutralize_formula_cell(bypass);
            assert!(
                out.starts_with('\''),
                "expected formula bypass {bypass:?} to be prefixed with single quote, got {out:?}"
            );
        }

        // Pure finite signed numbers and benign text remain preserved.
        assert_eq!(neutralize_formula_cell("-3.14"), "-3.14");
        assert_eq!(neutralize_formula_cell("+42"), "+42");
        assert_eq!(neutralize_formula_cell("-1.5e-4"), "-1.5e-4");
        assert_eq!(neutralize_formula_cell("Benign Label"), "Benign Label");
    }
}
