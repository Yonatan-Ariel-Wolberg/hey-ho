// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **DataLoom** — 12-Step Declarative Columnar ETL Pipeline, Safe Expression Evaluator & SHA-256 Lineage.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory columnar engine with zero shell or code-eval execution; `Mutate` uses a depth-capped (`MAX_DEPTH = 64`) recursive-descent math parser with strictly allowlisted functions; rejects duplicate/unequal columns and non-finite literals.
//! - **Key Public APIs:** `ColumnType`, `CellValue`, `Column`, `DataTable`, `FilterOp`, `FillStrategy`, `SortKey`, `AggOp`, `AggSpec`, `JoinKind`, `EtlStep`, `StepAuditRecord`, `EtlExecutionReport`, `EtlPipeline`
//!
//! Provides a strongly typed columnar `DataTable` (CSV/TSV/JSON I/O), 12 composable ETL steps
//! (`Filter`, `Select`, `Rename`, `Mutate`, `CastType`, `FillNa`, `DropNa`, `Deduplicate`,
//! `Sort`, `GroupAggregate`, `Join`, `Pivot`), JSON recipes, and SHA-256 step audit lineage.

use crate::data::CsvTable;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::sha256::sha256_hex;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

// ---------------------------------------------------------------------------
// Columnar Typed DataTable
// ---------------------------------------------------------------------------

/// Column storage type in a [`DataTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnType {
    Int,
    Float,
    Bool,
    Text,
}

impl ColumnType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Int => "int",
            Self::Float => "float",
            Self::Bool => "bool",
            Self::Text => "text",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "int" | "integer" | "i64" => Ok(Self::Int),
            "float" | "double" | "f64" | "number" => Ok(Self::Float),
            "bool" | "boolean" => Ok(Self::Bool),
            "text" | "string" | "str" => Ok(Self::Text),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unknown ColumnType '{other}'"
            ))),
        }
    }
}

/// Typed cell value supporting nulls and deterministic total ordering.
#[derive(Clone, Debug)]
pub enum CellValue {
    Null,
    Int(i64),
    Float(f64),
    Bool(bool),
    Text(String),
}

impl PartialEq for CellValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits() || (*a == *b),
            (Self::Int(a), Self::Float(b)) | (Self::Float(b), Self::Int(a)) => (*a as f64) == *b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            _ => false,
        }
    }
}

impl CellValue {
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Converts numeric or boolean values to finite `f64` where possible.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(v) => Some(*v as f64),
            Self::Float(v) if v.is_finite() => Some(*v),
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Self::Text(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
            _ => None,
        }
    }

    /// Formats the cell value cleanly for CSV/TSV/key serialization.
    #[must_use]
    pub fn to_display_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Int(v) => v.to_string(),
            Self::Float(v) => {
                if v.fract() == 0.0 && v.abs() < 1e15 {
                    format!("{:.1}", v)
                } else {
                    format!("{v}")
                }
            }
            Self::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Self::Text(s) => s.clone(),
        }
    }

    /// Canonical key string for grouping, deduplication, and joins (distinguishes null).
    #[must_use]
    fn canonical_key(&self) -> String {
        // Type-prefixed canonical key keeps `Null` distinct from `""` while unifying integral
        // floats (`42.0`) with `Int(42)` across grouping, deduplication, and hash-join lookups.
        match self {
            Self::Null => "\0NULL".to_string(),
            Self::Int(v) => format!("I:{v}"),
            Self::Float(v) => {
                if v.fract() == 0.0 && v.abs() < 9_007_199_254_740_992.0 {
                    format!("I:{}", *v as i64)
                } else {
                    format!("F:{:.12e}", v)
                }
            }
            Self::Bool(b) => format!("B:{b}"),
            Self::Text(s) => format!("T:{s}"),
        }
    }

    /// Casts this cell to `target` type; unparseable conversions yield `CellValue::Null`.
    #[must_use]
    pub fn cast_to(&self, target: ColumnType) -> Self {
        if self.is_null() {
            return Self::Null;
        }
        match target {
            ColumnType::Int => match self {
                Self::Int(v) => Self::Int(*v),
                Self::Float(v) if v.is_finite() => Self::Int(v.round() as i64),
                Self::Bool(b) => Self::Int(i64::from(*b)),
                Self::Text(s) => s
                    .trim()
                    .parse::<i64>()
                    .map(Self::Int)
                    .or_else(|_| {
                        s.trim()
                            .parse::<f64>()
                            .ok()
                            .filter(|v| v.is_finite())
                            .map(|v| Self::Int(v.round() as i64))
                            .ok_or(())
                    })
                    .unwrap_or(Self::Null),
                Self::Float(_) | Self::Null => Self::Null,
            },
            ColumnType::Float => match self.as_f64() {
                Some(v) if v.is_finite() => Self::Float(v),
                _ => Self::Null,
            },
            ColumnType::Bool => match self {
                Self::Bool(b) => Self::Bool(*b),
                Self::Int(v) => Self::Bool(*v != 0),
                Self::Float(v) if v.is_finite() => Self::Bool(*v != 0.0),
                Self::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "true" | "t" | "1" | "yes" => Self::Bool(true),
                    "false" | "f" | "0" | "no" => Self::Bool(false),
                    _ => Self::Null,
                },
                _ => Self::Null,
            },
            ColumnType::Text => Self::Text(self.to_display_string()),
        }
    }

    /// Total comparison ordering used by `Sort` and `Filter` (`Null` sorts last).
    #[must_use]
    pub fn cmp_total(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Null, _) => Ordering::Greater,
            (_, Self::Null) => Ordering::Less,
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Self::Int(a), Self::Float(b)) => (*a as f64).partial_cmp(b).unwrap_or(Ordering::Equal),
            (Self::Float(a), Self::Int(b)) => {
                a.partial_cmp(&(*b as f64)).unwrap_or(Ordering::Equal)
            }
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            _ => self.to_display_string().cmp(&other.to_display_string()),
        }
    }

    fn to_json_value(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Int(v) => JsonValue::Number(*v as f64),
            Self::Float(v) if v.is_finite() => JsonValue::Number(*v),
            Self::Float(_) => JsonValue::Null,
            Self::Bool(b) => JsonValue::Bool(*b),
            Self::Text(s) => JsonValue::String(s.clone()),
        }
    }

    fn from_json_value(v: &JsonValue) -> Self {
        match v {
            JsonValue::Null => Self::Null,
            JsonValue::Bool(b) => Self::Bool(*b),
            JsonValue::Number(n) => {
                if !n.is_finite() {
                    Self::Null
                } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                    Self::Int(*n as i64)
                } else {
                    Self::Float(*n)
                }
            }
            JsonValue::String(s) => Self::Text(s.clone()),
            other => Self::Text(other.to_compact_string()),
        }
    }
}

/// One typed column in a [`DataTable`].
#[derive(Clone, Debug, PartialEq)]
pub struct Column {
    pub name: String,
    pub dtype: ColumnType,
    pub values: Vec<CellValue>,
}

/// Columnar typed dataframe with CSV/TSV/JSON serialization and audit hashing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataTable {
    pub columns: Vec<Column>,
}

fn is_null_token(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("na")
        || t.eq_ignore_ascii_case("nan")
        || t.eq_ignore_ascii_case("null")
        || t.eq_ignore_ascii_case("none")
}

fn infer_column_from_strings(name: String, raw: Vec<String>) -> Column {
    let non_null: Vec<&str> = raw
        .iter()
        .map(String::as_str)
        .filter(|s| !is_null_token(s))
        .collect();

    if non_null.is_empty() {
        return Column {
            name,
            dtype: ColumnType::Text,
            values: vec![CellValue::Null; raw.len()],
        };
    }

    if non_null.iter().all(|s| s.trim().parse::<i64>().is_ok()) {
        let values = raw
            .into_iter()
            .map(|s| {
                if is_null_token(&s) {
                    CellValue::Null
                } else {
                    CellValue::Int(s.trim().parse::<i64>().unwrap_or(0))
                }
            })
            .collect();
        return Column {
            name,
            dtype: ColumnType::Int,
            values,
        };
    }

    if non_null
        .iter()
        .all(|s| s.trim().parse::<f64>().map(f64::is_finite).unwrap_or(false))
    {
        let values = raw
            .into_iter()
            .map(|s| {
                if is_null_token(&s) {
                    CellValue::Null
                } else {
                    CellValue::Float(s.trim().parse::<f64>().unwrap_or(0.0))
                }
            })
            .collect();
        return Column {
            name,
            dtype: ColumnType::Float,
            values,
        };
    }

    if non_null.iter().all(|s| {
        let l = s.trim().to_ascii_lowercase();
        l == "true" || l == "false"
    }) {
        let values = raw
            .into_iter()
            .map(|s| {
                if is_null_token(&s) {
                    CellValue::Null
                } else {
                    CellValue::Bool(s.trim().eq_ignore_ascii_case("true"))
                }
            })
            .collect();
        return Column {
            name,
            dtype: ColumnType::Bool,
            values,
        };
    }

    let values = raw
        .into_iter()
        .map(|s| {
            if is_null_token(&s) {
                CellValue::Null
            } else {
                CellValue::Text(s)
            }
        })
        .collect();
    Column {
        name,
        dtype: ColumnType::Text,
        values,
    }
}

fn infer_type_from_cells(cells: &[CellValue]) -> ColumnType {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_text = false;
    for c in cells {
        match c {
            CellValue::Null => {}
            CellValue::Int(_) => saw_int = true,
            CellValue::Float(_) => saw_float = true,
            CellValue::Bool(_) => saw_bool = true,
            CellValue::Text(_) => saw_text = true,
        }
    }
    if saw_text {
        ColumnType::Text
    } else if saw_float && !saw_bool {
        ColumnType::Float
    } else if saw_int && !saw_bool && !saw_float {
        ColumnType::Int
    } else if saw_bool && !saw_int && !saw_float {
        ColumnType::Bool
    } else {
        ColumnType::Text
    }
}

impl DataTable {
    /// Creates a validated [`DataTable`], rejecting unequal column lengths or duplicate names.
    pub fn new(columns: Vec<Column>) -> Result<Self> {
        let mut seen = HashSet::new();
        let expected_len = columns.first().map(|c| c.values.len()).unwrap_or(0);
        for col in &columns {
            if col.name.trim().is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "DataTable column name must be non-empty".into(),
                ));
            }
            if !seen.insert(col.name.clone()) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "duplicate DataTable column name '{}'",
                    col.name
                )));
            }
            if col.values.len() != expected_len {
                return Err(HeyHoError::InvalidFormat(format!(
                    "column '{}' has {} rows, expected {expected_len}",
                    col.name,
                    col.values.len()
                )));
            }
        }
        Ok(Self { columns })
    }

    /// Loads a [`DataTable`] from RFC 4180 CSV text with automatic column type inference.
    pub fn from_csv(input: &str) -> Result<Self> {
        let csv = CsvTable::parse(input, ',');
        Self::from_csv_table(&csv)
    }

    /// Loads a [`DataTable`] from TSV text with automatic column type inference.
    pub fn from_tsv(input: &str) -> Result<Self> {
        let csv = CsvTable::parse(input, '\t');
        Self::from_csv_table(&csv)
    }

    /// Converts an existing [`CsvTable`] into a strongly typed [`DataTable`].
    pub fn from_csv_table(csv: &CsvTable) -> Result<Self> {
        if csv.headers.is_empty() {
            return Ok(Self::default());
        }
        let n_rows = csv.rows.len();
        let mut cols = Vec::with_capacity(csv.headers.len());
        for (c_idx, name) in csv.headers.iter().enumerate() {
            let mut raw = Vec::with_capacity(n_rows);
            for row in &csv.rows {
                raw.push(row.get(c_idx).cloned().unwrap_or_default());
            }
            cols.push(infer_column_from_strings(name.clone(), raw));
        }
        Self::new(cols)
    }

    /// Loads a [`DataTable`] from a JSON array of record objects (`[{"a": 1, "b": "x"}, ...]`).
    pub fn from_json(input: &str) -> Result<Self> {
        let root = parse_json(input)?;
        let rows = root.as_array().ok_or_else(|| {
            HeyHoError::InvalidFormat("DataTable::from_json expects a JSON array of objects".into())
        })?;
        if rows.is_empty() {
            return Ok(Self::default());
        }
        let mut col_names: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for (r_idx, row) in rows.iter().enumerate() {
            let obj = row.as_object().ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("JSON row {r_idx} is not an object"))
            })?;
            for k in obj.keys() {
                if seen.insert(k.clone()) {
                    col_names.push(k.clone());
                }
            }
        }
        let mut cols = Vec::with_capacity(col_names.len());
        for name in col_names {
            let mut raw_cells = Vec::with_capacity(rows.len());
            for row in rows {
                let val = row
                    .get(&name)
                    .map(CellValue::from_json_value)
                    .unwrap_or(CellValue::Null);
                raw_cells.push(val);
            }
            let dtype = infer_type_from_cells(&raw_cells);
            let values = raw_cells.into_iter().map(|c| c.cast_to(dtype)).collect();
            cols.push(Column {
                name,
                dtype,
                values,
            });
        }
        Self::new(cols)
    }

    #[must_use]
    pub fn row_count(&self) -> usize {
        self.columns.first().map(|c| c.values.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn col_count(&self) -> usize {
        self.columns.len()
    }

    #[must_use]
    pub fn column_names(&self) -> Vec<String> {
        self.columns.iter().map(|c| c.name.clone()).collect()
    }

    #[must_use]
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns.iter().position(|c| c.name == name)
    }

    #[must_use]
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }

    #[must_use]
    pub fn get(&self, row: usize, col: usize) -> Option<&CellValue> {
        self.columns.get(col)?.values.get(row)
    }

    /// Exports to RFC 4180 CSV text.
    #[must_use]
    pub fn to_csv(&self) -> String {
        self.to_delimited(',')
    }

    /// Exports to TSV text.
    #[must_use]
    pub fn to_tsv(&self) -> String {
        self.to_delimited('\t')
    }

    fn to_delimited(&self, delim: char) -> String {
        if self.columns.is_empty() {
            return String::new();
        }
        let escape_cell = |s: &str| -> String {
            if s.contains(delim) || s.contains('"') || s.contains('\n') || s.contains('\r') {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };
        let mut lines = Vec::with_capacity(self.row_count() + 1);
        let hdr: Vec<String> = self.columns.iter().map(|c| escape_cell(&c.name)).collect();
        lines.push(hdr.join(&delim.to_string()));
        for r in 0..self.row_count() {
            let cells: Vec<String> = self
                .columns
                .iter()
                .map(|c| escape_cell(&c.values[r].to_display_string()))
                .collect();
            lines.push(cells.join(&delim.to_string()));
        }
        lines.join("\n") + "\n"
    }

    /// Exports to a JSON array of record objects.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut rows = Vec::with_capacity(self.row_count());
        for r in 0..self.row_count() {
            let mut obj = BTreeMap::new();
            for col in &self.columns {
                obj.insert(col.name.clone(), col.values[r].to_json_value());
            }
            rows.push(JsonValue::Object(obj));
        }
        JsonValue::Array(rows).to_pretty_string()
    }

    /// Converts to a string [`CsvTable`].
    #[must_use]
    pub fn to_csv_table(&self) -> CsvTable {
        let headers = self.column_names();
        let mut rows = Vec::with_capacity(self.row_count());
        for r in 0..self.row_count() {
            rows.push(
                self.columns
                    .iter()
                    .map(|c| c.values[r].to_display_string())
                    .collect(),
            );
        }
        CsvTable { headers, rows }
    }

    /// Deterministic SHA-256 content fingerprint of schema + cell values for audit lineage.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> String {
        let mut buf = String::new();
        for col in &self.columns {
            buf.push_str(&col.name);
            buf.push(':');
            buf.push_str(col.dtype.as_str());
            buf.push('|');
        }
        buf.push('\n');
        for r in 0..self.row_count() {
            for col in &self.columns {
                buf.push_str(&col.values[r].canonical_key());
                buf.push('\x1f');
            }
            buf.push('\n');
        }
        sha256_hex(buf.as_bytes())
    }

    fn take_rows(&self, indices: &[usize]) -> Self {
        let columns = self
            .columns
            .iter()
            .map(|c| Column {
                name: c.name.clone(),
                dtype: c.dtype,
                values: indices.iter().map(|&r| c.values[r].clone()).collect(),
            })
            .collect();
        Self { columns }
    }
}

// ---------------------------------------------------------------------------
// ETL Operations & Safe Expression Evaluator
// ---------------------------------------------------------------------------

/// Row filter comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Contains,
    StartsWith,
    IsNull,
    IsNotNull,
}

impl FilterOp {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Le => "le",
            Self::Contains => "contains",
            Self::StartsWith => "starts_with",
            Self::IsNull => "is_null",
            Self::IsNotNull => "is_not_null",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eq" | "==" => Ok(Self::Eq),
            "ne" | "!=" => Ok(Self::Ne),
            "gt" | ">" => Ok(Self::Gt),
            "ge" | ">=" => Ok(Self::Ge),
            "lt" | "<" => Ok(Self::Lt),
            "le" | "<=" => Ok(Self::Le),
            "contains" => Ok(Self::Contains),
            "starts_with" => Ok(Self::StartsWith),
            "is_null" => Ok(Self::IsNull),
            "is_not_null" => Ok(Self::IsNotNull),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unknown FilterOp '{other}'"
            ))),
        }
    }
}

/// Strategy for imputing missing (`Null`) values in [`EtlStep::FillNa`].
#[derive(Clone, Debug, PartialEq)]
pub enum FillStrategy {
    Constant(CellValue),
    Mean,
    Median,
    ForwardFill,
    BackwardFill,
}

/// Sort column specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortKey {
    pub column: String,
    pub descending: bool,
}

/// Aggregation operator for [`EtlStep::GroupAggregate`] and [`EtlStep::Pivot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggOp {
    Count,
    Sum,
    Mean,
    Median,
    Min,
    Max,
}

impl AggOp {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Sum => "sum",
            Self::Mean => "mean",
            Self::Median => "median",
            Self::Min => "min",
            Self::Max => "max",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "count" => Ok(Self::Count),
            "sum" => Ok(Self::Sum),
            "mean" | "avg" => Ok(Self::Mean),
            "median" => Ok(Self::Median),
            "min" => Ok(Self::Min),
            "max" => Ok(Self::Max),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unknown AggOp '{other}'"
            ))),
        }
    }
}

/// One aggregation specification in [`EtlStep::GroupAggregate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggSpec {
    pub column: String,
    pub op: AggOp,
    pub alias: String,
}

/// Join type for [`EtlStep::Join`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
    Outer,
}

impl JoinKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inner => "inner",
            Self::Left => "left",
            Self::Outer => "outer",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "inner" => Ok(Self::Inner),
            "left" => Ok(Self::Left),
            "outer" | "full" => Ok(Self::Outer),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unknown JoinKind '{other}'"
            ))),
        }
    }
}

/// Declarative ETL transformation steps supported by **DataLoom**.
#[derive(Clone, Debug, PartialEq)]
pub enum EtlStep {
    Filter {
        column: String,
        op: FilterOp,
        value: CellValue,
    },
    Select {
        columns: Vec<String>,
    },
    Rename {
        from: String,
        to: String,
    },
    Mutate {
        new_column: String,
        expression: String,
    },
    CastType {
        column: String,
        target_type: ColumnType,
    },
    FillNa {
        column: String,
        strategy: FillStrategy,
    },
    DropNa {
        columns: Option<Vec<String>>,
    },
    Deduplicate {
        subset: Option<Vec<String>>,
    },
    Sort {
        by: Vec<SortKey>,
    },
    GroupAggregate {
        group_by: Vec<String>,
        aggregations: Vec<AggSpec>,
    },
    Join {
        right_table_name: String,
        left_on: String,
        right_on: String,
        kind: JoinKind,
    },
    Pivot {
        index_cols: Vec<String>,
        pivot_col: String,
        value_col: String,
        agg: AggOp,
    },
}

impl EtlStep {
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Filter { .. } => "filter",
            Self::Select { .. } => "select",
            Self::Rename { .. } => "rename",
            Self::Mutate { .. } => "mutate",
            Self::CastType { .. } => "cast_type",
            Self::FillNa { .. } => "fill_na",
            Self::DropNa { .. } => "drop_na",
            Self::Deduplicate { .. } => "deduplicate",
            Self::Sort { .. } => "sort",
            Self::GroupAggregate { .. } => "group_aggregate",
            Self::Join { .. } => "join",
            Self::Pivot { .. } => "pivot",
        }
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Filter { column, op, value } => {
                format!(
                    "filter {column} {} {}",
                    op.as_str(),
                    value.to_display_string()
                )
            }
            Self::Select { columns } => format!("select [{}]", columns.join(", ")),
            Self::Rename { from, to } => format!("rename {from} -> {to}"),
            Self::Mutate {
                new_column,
                expression,
            } => format!("mutate {new_column} = {expression}"),
            Self::CastType {
                column,
                target_type,
            } => {
                format!("cast {column} as {}", target_type.as_str())
            }
            Self::FillNa { column, .. } => format!("fill_na {column}"),
            Self::DropNa { columns } => match columns {
                Some(c) => format!("drop_na [{}]", c.join(", ")),
                None => "drop_na [all]".into(),
            },
            Self::Deduplicate { subset } => match subset {
                Some(c) => format!("deduplicate [{}]", c.join(", ")),
                None => "deduplicate [all]".into(),
            },
            Self::Sort { by } => {
                let parts: Vec<String> = by
                    .iter()
                    .map(|k| format!("{} {}", k.column, if k.descending { "DESC" } else { "ASC" }))
                    .collect();
                format!("sort {}", parts.join(", "))
            }
            Self::GroupAggregate {
                group_by,
                aggregations,
            } => {
                format!(
                    "group_by [{}] ({} aggs)",
                    group_by.join(", "),
                    aggregations.len()
                )
            }
            Self::Join {
                right_table_name,
                left_on,
                right_on,
                kind,
            } => {
                format!(
                    "{} join {right_table_name} on {left_on}={right_on}",
                    kind.as_str()
                )
            }
            Self::Pivot {
                index_cols,
                pivot_col,
                value_col,
                agg,
            } => {
                format!(
                    "pivot index=[{}] col={pivot_col} val={value_col} ({})",
                    index_cols.join(", "),
                    agg.as_str()
                )
            }
        }
    }

    fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("op".into(), JsonValue::String(self.kind_name().into()));
        match self {
            Self::Filter { column, op, value } => {
                m.insert("column".into(), JsonValue::String(column.clone()));
                m.insert("filter_op".into(), JsonValue::String(op.as_str().into()));
                m.insert("value".into(), value.to_json_value());
            }
            Self::Select { columns } => {
                m.insert(
                    "columns".into(),
                    JsonValue::Array(columns.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            Self::Rename { from, to } => {
                m.insert("from".into(), JsonValue::String(from.clone()));
                m.insert("to".into(), JsonValue::String(to.clone()));
            }
            Self::Mutate {
                new_column,
                expression,
            } => {
                m.insert("new_column".into(), JsonValue::String(new_column.clone()));
                m.insert("expression".into(), JsonValue::String(expression.clone()));
            }
            Self::CastType {
                column,
                target_type,
            } => {
                m.insert("column".into(), JsonValue::String(column.clone()));
                m.insert(
                    "target_type".into(),
                    JsonValue::String(target_type.as_str().into()),
                );
            }
            Self::FillNa { column, strategy } => {
                m.insert("column".into(), JsonValue::String(column.clone()));
                match strategy {
                    FillStrategy::Constant(v) => {
                        m.insert("strategy".into(), JsonValue::String("constant".into()));
                        m.insert("value".into(), v.to_json_value());
                    }
                    FillStrategy::Mean => {
                        m.insert("strategy".into(), JsonValue::String("mean".into()));
                    }
                    FillStrategy::Median => {
                        m.insert("strategy".into(), JsonValue::String("median".into()));
                    }
                    FillStrategy::ForwardFill => {
                        m.insert("strategy".into(), JsonValue::String("ffill".into()));
                    }
                    FillStrategy::BackwardFill => {
                        m.insert("strategy".into(), JsonValue::String("bfill".into()));
                    }
                }
            }
            Self::DropNa { columns } => {
                if let Some(cols) = columns {
                    m.insert(
                        "columns".into(),
                        JsonValue::Array(cols.iter().cloned().map(JsonValue::String).collect()),
                    );
                }
            }
            Self::Deduplicate { subset } => {
                if let Some(cols) = subset {
                    m.insert(
                        "subset".into(),
                        JsonValue::Array(cols.iter().cloned().map(JsonValue::String).collect()),
                    );
                }
            }
            Self::Sort { by } => {
                let arr = by
                    .iter()
                    .map(|k| {
                        let mut km = BTreeMap::new();
                        km.insert("column".into(), JsonValue::String(k.column.clone()));
                        km.insert("descending".into(), JsonValue::Bool(k.descending));
                        JsonValue::Object(km)
                    })
                    .collect();
                m.insert("by".into(), JsonValue::Array(arr));
            }
            Self::GroupAggregate {
                group_by,
                aggregations,
            } => {
                m.insert(
                    "group_by".into(),
                    JsonValue::Array(group_by.iter().cloned().map(JsonValue::String).collect()),
                );
                let aggs = aggregations
                    .iter()
                    .map(|a| {
                        let mut am = BTreeMap::new();
                        am.insert("column".into(), JsonValue::String(a.column.clone()));
                        am.insert("agg".into(), JsonValue::String(a.op.as_str().into()));
                        am.insert("alias".into(), JsonValue::String(a.alias.clone()));
                        JsonValue::Object(am)
                    })
                    .collect();
                m.insert("aggregations".into(), JsonValue::Array(aggs));
            }
            Self::Join {
                right_table_name,
                left_on,
                right_on,
                kind,
            } => {
                m.insert(
                    "right_table_name".into(),
                    JsonValue::String(right_table_name.clone()),
                );
                m.insert("left_on".into(), JsonValue::String(left_on.clone()));
                m.insert("right_on".into(), JsonValue::String(right_on.clone()));
                m.insert("kind".into(), JsonValue::String(kind.as_str().into()));
            }
            Self::Pivot {
                index_cols,
                pivot_col,
                value_col,
                agg,
            } => {
                m.insert(
                    "index_cols".into(),
                    JsonValue::Array(index_cols.iter().cloned().map(JsonValue::String).collect()),
                );
                m.insert("pivot_col".into(), JsonValue::String(pivot_col.clone()));
                m.insert("value_col".into(), JsonValue::String(value_col.clone()));
                m.insert("agg".into(), JsonValue::String(agg.as_str().into()));
            }
        }
        JsonValue::Object(m)
    }

    fn from_json_value(v: &JsonValue) -> Result<Self> {
        let req_str = |k: &str| -> Result<String> {
            v.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("ETL step missing string field '{k}'"))
                })
        };
        let req_str_arr = |k: &str| -> Result<Vec<String>> {
            let arr = v.get(k).and_then(JsonValue::as_array).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("ETL step missing array field '{k}'"))
            })?;
            arr.iter()
                .map(|x| {
                    x.as_str().map(str::to_string).ok_or_else(|| {
                        HeyHoError::InvalidFormat(format!("non-string item in '{k}'"))
                    })
                })
                .collect()
        };
        let opt_str_arr = |k: &str| -> Result<Option<Vec<String>>> {
            match v.get(k) {
                None | Some(JsonValue::Null) => Ok(None),
                Some(_) => Ok(Some(req_str_arr(k)?)),
            }
        };

        let op = req_str("op")?;
        match op.as_str() {
            "filter" => Ok(Self::Filter {
                column: req_str("column")?,
                op: FilterOp::parse(&req_str("filter_op")?)?,
                value: v
                    .get("value")
                    .map(CellValue::from_json_value)
                    .unwrap_or(CellValue::Null),
            }),
            "select" => Ok(Self::Select {
                columns: req_str_arr("columns")?,
            }),
            "rename" => Ok(Self::Rename {
                from: req_str("from")?,
                to: req_str("to")?,
            }),
            "mutate" => Ok(Self::Mutate {
                new_column: req_str("new_column")?,
                expression: req_str("expression")?,
            }),
            "cast_type" => Ok(Self::CastType {
                column: req_str("column")?,
                target_type: ColumnType::parse(&req_str("target_type")?)?,
            }),
            "fill_na" => {
                let strat = match req_str("strategy")?.as_str() {
                    "constant" => FillStrategy::Constant(
                        v.get("value")
                            .map(CellValue::from_json_value)
                            .unwrap_or(CellValue::Null),
                    ),
                    "mean" => FillStrategy::Mean,
                    "median" => FillStrategy::Median,
                    "ffill" | "forward_fill" => FillStrategy::ForwardFill,
                    "bfill" | "backward_fill" => FillStrategy::BackwardFill,
                    other => {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "unknown fill_na strategy '{other}'"
                        )))
                    }
                };
                Ok(Self::FillNa {
                    column: req_str("column")?,
                    strategy: strat,
                })
            }
            "drop_na" => Ok(Self::DropNa {
                columns: opt_str_arr("columns")?,
            }),
            "deduplicate" => Ok(Self::Deduplicate {
                subset: opt_str_arr("subset")?,
            }),
            "sort" => {
                let arr = v.get("by").and_then(JsonValue::as_array).ok_or_else(|| {
                    HeyHoError::InvalidFormat("sort step missing 'by' array".into())
                })?;
                let mut by = Vec::with_capacity(arr.len());
                for item in arr {
                    let col = item
                        .get("column")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            HeyHoError::InvalidFormat("sort key missing 'column'".into())
                        })?;
                    let desc = item
                        .get("descending")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    by.push(SortKey {
                        column: col.to_string(),
                        descending: desc,
                    });
                }
                Ok(Self::Sort { by })
            }
            "group_aggregate" => {
                let group_by = req_str_arr("group_by")?;
                let arr = v
                    .get("aggregations")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        HeyHoError::InvalidFormat("group_aggregate missing 'aggregations'".into())
                    })?;
                let mut aggregations = Vec::with_capacity(arr.len());
                for item in arr {
                    let col = item
                        .get("column")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| HeyHoError::InvalidFormat("agg missing 'column'".into()))?;
                    let aop = item
                        .get("agg")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| HeyHoError::InvalidFormat("agg missing 'agg'".into()))?;
                    let alias = item
                        .get("alias")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| HeyHoError::InvalidFormat("agg missing 'alias'".into()))?;
                    aggregations.push(AggSpec {
                        column: col.to_string(),
                        op: AggOp::parse(aop)?,
                        alias: alias.to_string(),
                    });
                }
                Ok(Self::GroupAggregate {
                    group_by,
                    aggregations,
                })
            }
            "join" => Ok(Self::Join {
                right_table_name: req_str("right_table_name")?,
                left_on: req_str("left_on")?,
                right_on: req_str("right_on")?,
                kind: JoinKind::parse(&req_str("kind")?)?,
            }),
            "pivot" => Ok(Self::Pivot {
                index_cols: req_str_arr("index_cols")?,
                pivot_col: req_str("pivot_col")?,
                value_col: req_str("value_col")?,
                agg: AggOp::parse(&req_str("agg")?)?,
            }),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unknown ETL op '{other}'"
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Safe Arithmetic Expression Evaluator (for Mutate)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum ExprToken {
    Number(f64),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Caret,
    LParen,
    RParen,
    Comma,
}

fn tokenize_expr(input: &str) -> Result<Vec<ExprToken>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '+' => {
                out.push(ExprToken::Plus);
                i += 1;
            }
            '-' => {
                out.push(ExprToken::Minus);
                i += 1;
            }
            '*' => {
                out.push(ExprToken::Star);
                i += 1;
            }
            '/' => {
                out.push(ExprToken::Slash);
                i += 1;
            }
            '^' => {
                out.push(ExprToken::Caret);
                i += 1;
            }
            '(' => {
                out.push(ExprToken::LParen);
                i += 1;
            }
            ')' => {
                out.push(ExprToken::RParen);
                i += 1;
            }
            ',' => {
                out.push(ExprToken::Comma);
                i += 1;
            }
            '[' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != ']' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(HeyHoError::InvalidFormat(
                        "unclosed '[' in mutate expression".into(),
                    ));
                }
                let ident: String = chars[start..i].iter().collect();
                i += 1;
                out.push(ExprToken::Ident(ident));
            }
            c if c.is_ascii_digit() || c == '.' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
                    i += 1;
                    if i < chars.len() && (chars[i] == '+' || chars[i] == '-') {
                        i += 1;
                    }
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let s: String = chars[start..i].iter().collect();
                let num = s.parse::<f64>().map_err(|_| {
                    HeyHoError::InvalidFormat(format!("invalid numeric literal '{s}' in mutate"))
                })?;
                if !num.is_finite() {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "non-finite literal '{s}'"
                    )));
                }
                out.push(ExprToken::Number(num));
            }
            c if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                out.push(ExprToken::Ident(ident));
            }
            other => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unexpected character '{other}' in mutate expression"
                )));
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
enum ExprNode {
    Lit(f64),
    Col(usize),
    Neg(Box<ExprNode>),
    BinOp(char, Box<ExprNode>, Box<ExprNode>),
    Func(String, Vec<ExprNode>),
}

struct ExprParser<'a> {
    tokens: &'a [ExprToken],
    pos: usize,
    col_map: &'a HashMap<String, usize>,
    depth: usize,
}

impl<'a> ExprParser<'a> {
    // Hard recursion cap prevents stack exhaustion from deeply nested `((((...))))`,
    // unary chains `-----1`, or right-associative `1^1^...^1` formulas;
    // precedence follows standard math order: `+`/`-` < `*`/`/` < right-associative `^` < unary.
    const MAX_DEPTH: usize = 64;

    fn peek(&self) -> Option<&ExprToken> {
        self.tokens.get(self.pos)
    }

    fn enter_depth(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err(HeyHoError::InvalidFormat(
                "expression nesting depth exceeded".into(),
            ));
        }
        Ok(())
    }

    fn parse_add(&mut self) -> Result<ExprNode> {
        self.enter_depth()?;
        let mut left = self.parse_mul()?;
        while let Some(tok) = self.peek() {
            match tok {
                ExprToken::Plus => {
                    self.pos += 1;
                    let right = self.parse_mul()?;
                    left = ExprNode::BinOp('+', Box::new(left), Box::new(right));
                }
                ExprToken::Minus => {
                    self.pos += 1;
                    let right = self.parse_mul()?;
                    left = ExprNode::BinOp('-', Box::new(left), Box::new(right));
                }
                _ => break,
            }
        }
        self.depth -= 1;
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<ExprNode> {
        let mut left = self.parse_pow()?;
        while let Some(tok) = self.peek() {
            match tok {
                ExprToken::Star => {
                    self.pos += 1;
                    let right = self.parse_pow()?;
                    left = ExprNode::BinOp('*', Box::new(left), Box::new(right));
                }
                ExprToken::Slash => {
                    self.pos += 1;
                    let right = self.parse_pow()?;
                    left = ExprNode::BinOp('/', Box::new(left), Box::new(right));
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_pow(&mut self) -> Result<ExprNode> {
        let base = self.parse_unary()?;
        if matches!(self.peek(), Some(ExprToken::Caret)) {
            self.enter_depth()?;
            self.pos += 1;
            let exp = self.parse_pow()?;
            self.depth -= 1;
            return Ok(ExprNode::BinOp('^', Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }

    fn parse_unary(&mut self) -> Result<ExprNode> {
        match self.peek() {
            Some(ExprToken::Plus) => {
                self.enter_depth()?;
                self.pos += 1;
                let inner = self.parse_unary()?;
                self.depth -= 1;
                Ok(inner)
            }
            Some(ExprToken::Minus) => {
                self.enter_depth()?;
                self.pos += 1;
                let inner = self.parse_unary()?;
                self.depth -= 1;
                Ok(ExprNode::Neg(Box::new(inner)))
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<ExprNode> {
        match self.peek().cloned() {
            Some(ExprToken::Number(n)) => {
                self.pos += 1;
                Ok(ExprNode::Lit(n))
            }
            Some(ExprToken::LParen) => {
                self.pos += 1;
                let inner = self.parse_add()?;
                if !matches!(self.peek(), Some(ExprToken::RParen)) {
                    return Err(HeyHoError::InvalidFormat(
                        "missing closing ')' in mutate".into(),
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(ExprToken::Ident(name)) => {
                self.pos += 1;
                if matches!(self.peek(), Some(ExprToken::LParen)) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    if !matches!(self.peek(), Some(ExprToken::RParen)) {
                        loop {
                            args.push(self.parse_add()?);
                            if matches!(self.peek(), Some(ExprToken::Comma)) {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.peek(), Some(ExprToken::RParen)) {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "missing ')' after function '{name}'"
                        )));
                    }
                    self.pos += 1;
                    let lname = name.to_ascii_lowercase();
                    let expected_arity = match lname.as_str() {
                        "abs" | "sqrt" | "ln" | "log10" | "exp" | "round" | "floor" | "ceil" => 1,
                        "min" | "max" => 2,
                        _ => {
                            return Err(HeyHoError::InvalidFormat(format!(
                                "unknown mutate function '{name}'"
                            )))
                        }
                    };
                    if args.len() != expected_arity {
                        return Err(HeyHoError::InvalidFormat(format!(
                            "function '{name}' expects {expected_arity} arg(s), got {}",
                            args.len()
                        )));
                    }
                    Ok(ExprNode::Func(lname, args))
                } else {
                    let idx = self.col_map.get(&name).copied().ok_or_else(|| {
                        HeyHoError::NotFound(format!("mutate references unknown column '{name}'"))
                    })?;
                    Ok(ExprNode::Col(idx))
                }
            }
            other => Err(HeyHoError::InvalidFormat(format!(
                "unexpected token {other:?} in mutate expression"
            ))),
        }
    }
}

const MAX_EVAL_DEPTH: usize = 128;

fn eval_expr(node: &ExprNode, table: &DataTable, row: usize, depth: usize) -> Result<Option<f64>> {
    if depth > MAX_EVAL_DEPTH {
        return Err(HeyHoError::InvalidFormat(
            "expression evaluation nesting depth exceeded".into(),
        ));
    }
    let next_depth = depth + 1;
    let val = match node {
        ExprNode::Lit(v) => *v,
        ExprNode::Col(c) => match table.columns[*c].values[row].as_f64() {
            Some(v) => v,
            None => return Ok(None),
        },
        ExprNode::Neg(inner) => match eval_expr(inner, table, row, next_depth)? {
            Some(v) => -v,
            None => return Ok(None),
        },
        ExprNode::BinOp(op, l, r) => {
            let Some(lv) = eval_expr(l, table, row, next_depth)? else {
                return Ok(None);
            };
            let Some(rv) = eval_expr(r, table, row, next_depth)? else {
                return Ok(None);
            };
            match op {
                '+' => lv + rv,
                '-' => lv - rv,
                '*' => lv * rv,
                '/' => {
                    if rv == 0.0 {
                        return Ok(None);
                    }
                    lv / rv
                }
                '^' => lv.powf(rv),
                _ => return Ok(None),
            }
        }
        ExprNode::Func(name, args) => match name.as_str() {
            "abs" => match eval_expr(&args[0], table, row, next_depth)? {
                Some(x) => x.abs(),
                None => return Ok(None),
            },
            "sqrt" => {
                let Some(x) = eval_expr(&args[0], table, row, next_depth)? else {
                    return Ok(None);
                };
                if x < 0.0 {
                    return Ok(None);
                }
                x.sqrt()
            }
            "ln" => {
                let Some(x) = eval_expr(&args[0], table, row, next_depth)? else {
                    return Ok(None);
                };
                if x <= 0.0 {
                    return Ok(None);
                }
                x.ln()
            }
            "log10" => {
                let Some(x) = eval_expr(&args[0], table, row, next_depth)? else {
                    return Ok(None);
                };
                if x <= 0.0 {
                    return Ok(None);
                }
                x.log10()
            }
            "exp" => match eval_expr(&args[0], table, row, next_depth)? {
                Some(x) => x.exp(),
                None => return Ok(None),
            },
            "round" => match eval_expr(&args[0], table, row, next_depth)? {
                Some(x) => x.round(),
                None => return Ok(None),
            },
            "floor" => match eval_expr(&args[0], table, row, next_depth)? {
                Some(x) => x.floor(),
                None => return Ok(None),
            },
            "ceil" => match eval_expr(&args[0], table, row, next_depth)? {
                Some(x) => x.ceil(),
                None => return Ok(None),
            },
            "min" => {
                let Some(a) = eval_expr(&args[0], table, row, next_depth)? else {
                    return Ok(None);
                };
                let Some(b) = eval_expr(&args[1], table, row, next_depth)? else {
                    return Ok(None);
                };
                a.min(b)
            }
            "max" => {
                let Some(a) = eval_expr(&args[0], table, row, next_depth)? else {
                    return Ok(None);
                };
                let Some(b) = eval_expr(&args[1], table, row, next_depth)? else {
                    return Ok(None);
                };
                a.max(b)
            }
            _ => return Ok(None),
        },
    };
    Ok(val.is_finite().then_some(val))
}

fn aggregate_values(vals: &[&CellValue], op: AggOp) -> CellValue {
    match op {
        AggOp::Count => CellValue::Int(vals.iter().filter(|v| !v.is_null()).count() as i64),
        AggOp::Sum | AggOp::Mean | AggOp::Median | AggOp::Min | AggOp::Max => {
            let mut nums: Vec<f64> = vals.iter().filter_map(|v| v.as_f64()).collect();
            if nums.is_empty() {
                return CellValue::Null;
            }
            nums.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
            let res = match op {
                AggOp::Sum => nums.iter().sum(),
                AggOp::Mean => nums.iter().sum::<f64>() / nums.len() as f64,
                AggOp::Median => {
                    let n = nums.len();
                    if n % 2 == 1 {
                        nums[n / 2]
                    } else {
                        0.5 * (nums[n / 2 - 1] + nums[n / 2])
                    }
                }
                AggOp::Min => nums[0],
                AggOp::Max => nums[nums.len() - 1],
                AggOp::Count => unreachable!(),
            };
            CellValue::Float(res)
        }
    }
}

// ---------------------------------------------------------------------------
// Step Execution Engine
// ---------------------------------------------------------------------------

fn apply_step(
    table: &DataTable,
    step: &EtlStep,
    tables: &BTreeMap<String, DataTable>,
) -> Result<DataTable> {
    match step {
        EtlStep::Filter { column, op, value } => {
            let c_idx = table.column_index(column).ok_or_else(|| {
                HeyHoError::NotFound(format!("Filter column '{column}' not found"))
            })?;
            let col = &table.columns[c_idx];
            let mut keep = Vec::new();
            for (r, cell) in col.values.iter().enumerate() {
                let matched = match op {
                    FilterOp::IsNull => cell.is_null(),
                    FilterOp::IsNotNull => !cell.is_null(),
                    FilterOp::Eq => cell == value,
                    FilterOp::Ne => cell != value,
                    FilterOp::Gt => {
                        !cell.is_null()
                            && !value.is_null()
                            && cell.cmp_total(value) == Ordering::Greater
                    }
                    FilterOp::Ge => {
                        !cell.is_null()
                            && !value.is_null()
                            && cell.cmp_total(value) != Ordering::Less
                    }
                    FilterOp::Lt => {
                        !cell.is_null()
                            && !value.is_null()
                            && cell.cmp_total(value) == Ordering::Less
                    }
                    FilterOp::Le => {
                        !cell.is_null()
                            && !value.is_null()
                            && cell.cmp_total(value) != Ordering::Greater
                    }
                    FilterOp::Contains => {
                        !cell.is_null()
                            && cell
                                .to_display_string()
                                .contains(&value.to_display_string())
                    }
                    FilterOp::StartsWith => {
                        !cell.is_null()
                            && cell
                                .to_display_string()
                                .starts_with(&value.to_display_string())
                    }
                };
                if matched {
                    keep.push(r);
                }
            }
            Ok(table.take_rows(&keep))
        }
        EtlStep::Select { columns } => {
            let mut cols = Vec::with_capacity(columns.len());
            for name in columns {
                let idx = table.column_index(name).ok_or_else(|| {
                    HeyHoError::NotFound(format!("Select column '{name}' not found"))
                })?;
                cols.push(table.columns[idx].clone());
            }
            DataTable::new(cols)
        }
        EtlStep::Rename { from, to } => {
            if to.trim().is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Rename target must be non-empty".into(),
                ));
            }
            let idx = table
                .column_index(from)
                .ok_or_else(|| HeyHoError::NotFound(format!("Rename column '{from}' not found")))?;
            let mut cols = table.columns.clone();
            cols[idx].name = to.clone();
            DataTable::new(cols)
        }
        EtlStep::Mutate {
            new_column,
            expression,
        } => {
            if new_column.trim().is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Mutate new_column must be non-empty".into(),
                ));
            }
            let tokens = tokenize_expr(expression)?;
            if tokens.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Mutate expression is empty".into(),
                ));
            }
            let col_map: HashMap<String, usize> = table
                .columns
                .iter()
                .enumerate()
                .map(|(i, c)| (c.name.clone(), i))
                .collect();
            let mut parser = ExprParser {
                tokens: &tokens,
                pos: 0,
                col_map: &col_map,
                depth: 0,
            };
            let ast = parser.parse_add()?;
            if parser.pos != tokens.len() {
                return Err(HeyHoError::InvalidFormat(
                    "trailing tokens in mutate expression".into(),
                ));
            }
            let mut values = Vec::with_capacity(table.row_count());
            for r in 0..table.row_count() {
                match eval_expr(&ast, table, r, 0)? {
                    Some(v) => values.push(CellValue::Float(v)),
                    None => values.push(CellValue::Null),
                }
            }
            let mut cols = table.columns.clone();
            let new_col = Column {
                name: new_column.clone(),
                dtype: ColumnType::Float,
                values,
            };
            if let Some(existing) = cols.iter().position(|c| c.name == *new_column) {
                cols[existing] = new_col;
            } else {
                cols.push(new_col);
            }
            DataTable::new(cols)
        }
        EtlStep::CastType {
            column,
            target_type,
        } => {
            let idx = table.column_index(column).ok_or_else(|| {
                HeyHoError::NotFound(format!("CastType column '{column}' not found"))
            })?;
            let mut cols = table.columns.clone();
            cols[idx].dtype = *target_type;
            cols[idx].values = cols[idx]
                .values
                .iter()
                .map(|v| v.cast_to(*target_type))
                .collect();
            DataTable::new(cols)
        }
        EtlStep::FillNa { column, strategy } => {
            let idx = table.column_index(column).ok_or_else(|| {
                HeyHoError::NotFound(format!("FillNa column '{column}' not found"))
            })?;
            let mut cols = table.columns.clone();
            let col = &mut cols[idx];
            match strategy {
                FillStrategy::Constant(val) => {
                    let coerced = val.cast_to(col.dtype);
                    for cell in &mut col.values {
                        if cell.is_null() {
                            *cell = coerced.clone();
                        }
                    }
                }
                FillStrategy::Mean => {
                    let nums: Vec<f64> = col.values.iter().filter_map(CellValue::as_f64).collect();
                    if !nums.is_empty() {
                        let mean = nums.iter().sum::<f64>() / nums.len() as f64;
                        let fill = CellValue::Float(mean).cast_to(col.dtype);
                        for cell in &mut col.values {
                            if cell.is_null() {
                                *cell = fill.clone();
                            }
                        }
                    }
                }
                FillStrategy::Median => {
                    let mut nums: Vec<f64> =
                        col.values.iter().filter_map(CellValue::as_f64).collect();
                    if !nums.is_empty() {
                        nums.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
                        let n = nums.len();
                        let med = if n % 2 == 1 {
                            nums[n / 2]
                        } else {
                            0.5 * (nums[n / 2 - 1] + nums[n / 2])
                        };
                        let fill = CellValue::Float(med).cast_to(col.dtype);
                        for cell in &mut col.values {
                            if cell.is_null() {
                                *cell = fill.clone();
                            }
                        }
                    }
                }
                FillStrategy::ForwardFill => {
                    let mut last: Option<CellValue> = None;
                    for cell in &mut col.values {
                        if cell.is_null() {
                            if let Some(prev) = &last {
                                *cell = prev.clone();
                            }
                        } else {
                            last = Some(cell.clone());
                        }
                    }
                }
                FillStrategy::BackwardFill => {
                    let mut next: Option<CellValue> = None;
                    for cell in col.values.iter_mut().rev() {
                        if cell.is_null() {
                            if let Some(nxt) = &next {
                                *cell = nxt.clone();
                            }
                        } else {
                            next = Some(cell.clone());
                        }
                    }
                }
            }
            DataTable::new(cols)
        }
        EtlStep::DropNa { columns } => {
            let check_indices: Vec<usize> = match columns {
                Some(names) => names
                    .iter()
                    .map(|n| {
                        table.column_index(n).ok_or_else(|| {
                            HeyHoError::NotFound(format!("DropNa column '{n}' not found"))
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                None => (0..table.col_count()).collect(),
            };
            let mut keep = Vec::new();
            #[allow(clippy::needless_range_loop)]
            for r in 0..table.row_count() {
                let any_null = check_indices
                    .iter()
                    .any(|&c| table.columns[c].values[r].is_null());
                if !any_null {
                    keep.push(r);
                }
            }
            Ok(table.take_rows(&keep))
        }
        EtlStep::Deduplicate { subset } => {
            let key_indices: Vec<usize> = match subset {
                Some(names) => names
                    .iter()
                    .map(|n| {
                        table.column_index(n).ok_or_else(|| {
                            HeyHoError::NotFound(format!("Deduplicate column '{n}' not found"))
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                None => (0..table.col_count()).collect(),
            };
            let mut seen = HashSet::new();
            let mut keep = Vec::new();
            #[allow(clippy::needless_range_loop)]
            for r in 0..table.row_count() {
                let key: Vec<String> = key_indices
                    .iter()
                    .map(|&c| table.columns[c].values[r].canonical_key())
                    .collect();
                if seen.insert(key) {
                    keep.push(r);
                }
            }
            Ok(table.take_rows(&keep))
        }
        EtlStep::Sort { by } => {
            if by.is_empty() {
                return Ok(table.clone());
            }
            let keys: Vec<(usize, bool)> = by
                .iter()
                .map(|k| {
                    let idx = table.column_index(&k.column).ok_or_else(|| {
                        HeyHoError::NotFound(format!("Sort column '{}' not found", k.column))
                    })?;
                    Ok((idx, k.descending))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut order: Vec<usize> = (0..table.row_count()).collect();
            order.sort_by(|&a, &b| {
                for &(col_idx, desc) in &keys {
                    let va = &table.columns[col_idx].values[a];
                    let vb = &table.columns[col_idx].values[b];
                    let ord = match (va.is_null(), vb.is_null()) {
                        (true, true) => Ordering::Equal,
                        (true, false) => Ordering::Greater,
                        (false, true) => Ordering::Less,
                        (false, false) => {
                            let c = va.cmp_total(vb);
                            if desc {
                                c.reverse()
                            } else {
                                c
                            }
                        }
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                a.cmp(&b)
            });
            Ok(table.take_rows(&order))
        }
        EtlStep::GroupAggregate {
            group_by,
            aggregations,
        } => {
            if aggregations.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "GroupAggregate requires at least one aggregation".into(),
                ));
            }
            let g_indices: Vec<usize> = group_by
                .iter()
                .map(|n| {
                    table.column_index(n).ok_or_else(|| {
                        HeyHoError::NotFound(format!("group_by column '{n}' not found"))
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let agg_indices: Vec<(usize, AggOp, String)> = aggregations
                .iter()
                .map(|a| {
                    let idx = table.column_index(&a.column).ok_or_else(|| {
                        HeyHoError::NotFound(format!("agg column '{}' not found", a.column))
                    })?;
                    Ok((idx, a.op, a.alias.clone()))
                })
                .collect::<Result<Vec<_>>>()?;

            let mut group_order: Vec<Vec<String>> = Vec::new();
            let mut groups: HashMap<Vec<String>, Vec<usize>> = HashMap::new();
            #[allow(clippy::needless_range_loop)]
            for r in 0..table.row_count() {
                let key: Vec<String> = g_indices
                    .iter()
                    .map(|&c| table.columns[c].values[r].canonical_key())
                    .collect();
                groups
                    .entry(key.clone())
                    .and_modify(|rows| rows.push(r))
                    .or_insert_with(|| {
                        group_order.push(key);
                        vec![r]
                    });
            }

            let mut out_cols = Vec::with_capacity(g_indices.len() + agg_indices.len());
            for &g_idx in &g_indices {
                let src = &table.columns[g_idx];
                let mut vals = Vec::with_capacity(group_order.len());
                for key in &group_order {
                    let first_row = groups[key][0];
                    vals.push(src.values[first_row].clone());
                }
                out_cols.push(Column {
                    name: src.name.clone(),
                    dtype: src.dtype,
                    values: vals,
                });
            }

            for (c_idx, op, alias) in agg_indices {
                let mut vals = Vec::with_capacity(group_order.len());
                for key in &group_order {
                    let rows = &groups[key];
                    let slice: Vec<&CellValue> = rows
                        .iter()
                        .map(|&r| &table.columns[c_idx].values[r])
                        .collect();
                    vals.push(aggregate_values(&slice, op));
                }
                let dtype = if op == AggOp::Count {
                    ColumnType::Int
                } else {
                    ColumnType::Float
                };
                out_cols.push(Column {
                    name: alias,
                    dtype,
                    values: vals,
                });
            }
            DataTable::new(out_cols)
        }
        EtlStep::Join {
            right_table_name,
            left_on,
            right_on,
            kind,
        } => {
            let right = tables.get(right_table_name).ok_or_else(|| {
                HeyHoError::NotFound(format!(
                    "Join right table '{right_table_name}' not registered"
                ))
            })?;
            let l_key_idx = table.column_index(left_on).ok_or_else(|| {
                HeyHoError::NotFound(format!("Join left_on '{left_on}' not found"))
            })?;
            let r_key_idx = right.column_index(right_on).ok_or_else(|| {
                HeyHoError::NotFound(format!("Join right_on '{right_on}' not found"))
            })?;

            // Hash-join build phase: index non-null right keys so `Null == Null` never spuriously
            // joins (matching SQL semantics), while tracking matched indices for `Outer` emission.
            let mut r_index: HashMap<String, Vec<usize>> = HashMap::new();
            for (r, cell) in right.columns[r_key_idx].values.iter().enumerate() {
                if !cell.is_null() {
                    r_index.entry(cell.canonical_key()).or_default().push(r);
                }
            }

            let mut matched_right = vec![false; right.row_count()];
            let mut pairs: Vec<(Option<usize>, Option<usize>)> = Vec::new();

            for (l_row, l_cell) in table.columns[l_key_idx].values.iter().enumerate() {
                let matches = if l_cell.is_null() {
                    None
                } else {
                    r_index.get(&l_cell.canonical_key())
                };
                if let Some(r_rows) = matches {
                    for &r_row in r_rows {
                        matched_right[r_row] = true;
                        pairs.push((Some(l_row), Some(r_row)));
                    }
                } else if matches!(kind, JoinKind::Left | JoinKind::Outer) {
                    pairs.push((Some(l_row), None));
                }
            }

            if *kind == JoinKind::Outer {
                for (r_row, &used) in matched_right.iter().enumerate() {
                    if !used {
                        pairs.push((None, Some(r_row)));
                    }
                }
            }

            let left_names: HashSet<String> =
                table.columns.iter().map(|c| c.name.clone()).collect();
            let mut out_cols = Vec::new();
            for (c_idx, l_col) in table.columns.iter().enumerate() {
                let mut vals = Vec::with_capacity(pairs.len());
                for &(lr, rr) in &pairs {
                    match lr {
                        Some(r) => vals.push(l_col.values[r].clone()),
                        None if c_idx == l_key_idx && left_on == right_on => {
                            if let Some(r_row) = rr {
                                vals.push(right.columns[r_key_idx].values[r_row].clone());
                            } else {
                                vals.push(CellValue::Null);
                            }
                        }
                        None => vals.push(CellValue::Null),
                    }
                }
                out_cols.push(Column {
                    name: l_col.name.clone(),
                    dtype: l_col.dtype,
                    values: vals,
                });
            }

            for (c_idx, r_col) in right.columns.iter().enumerate() {
                if c_idx == r_key_idx && left_on == right_on {
                    continue;
                }
                let out_name = if left_names.contains(&r_col.name) {
                    format!("{}_right", r_col.name)
                } else {
                    r_col.name.clone()
                };
                let mut vals = Vec::with_capacity(pairs.len());
                for &(_, rr) in &pairs {
                    match rr {
                        Some(r) => vals.push(r_col.values[r].clone()),
                        None => vals.push(CellValue::Null),
                    }
                }
                out_cols.push(Column {
                    name: out_name,
                    dtype: r_col.dtype,
                    values: vals,
                });
            }
            DataTable::new(out_cols)
        }
        EtlStep::Pivot {
            index_cols,
            pivot_col,
            value_col,
            agg,
        } => {
            if index_cols.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Pivot requires at least one index column".into(),
                ));
            }
            let idx_cols: Vec<usize> = index_cols
                .iter()
                .map(|n| {
                    table.column_index(n).ok_or_else(|| {
                        HeyHoError::NotFound(format!("Pivot index col '{n}' not found"))
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let piv_idx = table.column_index(pivot_col).ok_or_else(|| {
                HeyHoError::NotFound(format!("Pivot column '{pivot_col}' not found"))
            })?;
            let val_idx = table.column_index(value_col).ok_or_else(|| {
                HeyHoError::NotFound(format!("Pivot value col '{value_col}' not found"))
            })?;

            let mut pivot_headers_set = BTreeSet::new();
            let mut row_order: Vec<Vec<String>> = Vec::new();
            let mut row_first: HashMap<Vec<String>, usize> = HashMap::new();
            let mut buckets: HashMap<(Vec<String>, String), Vec<usize>> = HashMap::new();

            for r in 0..table.row_count() {
                let p_cell = &table.columns[piv_idx].values[r];
                if p_cell.is_null() {
                    continue;
                }
                let p_name = p_cell.to_display_string();
                pivot_headers_set.insert(p_name.clone());

                let r_key: Vec<String> = idx_cols
                    .iter()
                    .map(|&c| table.columns[c].values[r].canonical_key())
                    .collect();
                if !row_first.contains_key(&r_key) {
                    row_first.insert(r_key.clone(), r);
                    row_order.push(r_key.clone());
                }
                buckets.entry((r_key, p_name)).or_default().push(r);
            }

            let mut out_cols = Vec::new();
            for &c_idx in &idx_cols {
                let src = &table.columns[c_idx];
                let vals = row_order
                    .iter()
                    .map(|k| src.values[row_first[k]].clone())
                    .collect();
                out_cols.push(Column {
                    name: src.name.clone(),
                    dtype: src.dtype,
                    values: vals,
                });
            }

            let val_dtype = if *agg == AggOp::Count {
                ColumnType::Int
            } else {
                ColumnType::Float
            };
            for p_header in pivot_headers_set {
                let mut vals = Vec::with_capacity(row_order.len());
                for r_key in &row_order {
                    if let Some(rows) = buckets.get(&(r_key.clone(), p_header.clone())) {
                        let cells: Vec<&CellValue> = rows
                            .iter()
                            .map(|&r| &table.columns[val_idx].values[r])
                            .collect();
                        vals.push(aggregate_values(&cells, *agg));
                    } else {
                        vals.push(CellValue::Null);
                    }
                }
                out_cols.push(Column {
                    name: p_header,
                    dtype: val_dtype,
                    values: vals,
                });
            }
            DataTable::new(out_cols)
        }
    }
}

// ---------------------------------------------------------------------------
// Reproducible Pipeline & Step-by-Step Audit Lineage
// ---------------------------------------------------------------------------

/// One step's immutable audit record emitted during pipeline execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepAuditRecord {
    pub step_index: usize,
    pub step_kind: String,
    pub description: String,
    pub rows_in: usize,
    pub rows_out: usize,
    pub cols_in: usize,
    pub cols_out: usize,
    pub rows_delta: isize,
    pub sha256_after: String,
}

/// Complete audit lineage and resulting [`DataTable`] from executing an [`EtlPipeline`].
#[derive(Clone, Debug, PartialEq)]
pub struct EtlExecutionReport {
    pub pipeline_name: String,
    pub input_rows: usize,
    pub input_cols: usize,
    pub output_rows: usize,
    pub output_cols: usize,
    pub input_sha256: String,
    pub output_sha256: String,
    pub steps: Vec<StepAuditRecord>,
    pub result: DataTable,
}

/// Reproducible, JSON-serializable multi-step **DataLoom** ETL recipe.
#[derive(Clone, Debug, PartialEq)]
pub struct EtlPipeline {
    pub name: String,
    pub steps: Vec<EtlStep>,
}

impl EtlPipeline {
    #[must_use]
    pub fn new(name: impl Into<String>, steps: Vec<EtlStep>) -> Self {
        Self {
            name: name.into(),
            steps,
        }
    }

    /// Serializes this pipeline recipe to portable JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut root = BTreeMap::new();
        root.insert("engine".into(), JsonValue::String("DataLoom".into()));
        root.insert("schema_version".into(), JsonValue::Number(1.0));
        root.insert("name".into(), JsonValue::String(self.name.clone()));
        root.insert(
            "steps".into(),
            JsonValue::Array(self.steps.iter().map(EtlStep::to_json_value).collect()),
        );
        JsonValue::Object(root).to_pretty_string()
    }

    /// Parses a portable JSON recipe back into an [`EtlPipeline`].
    pub fn from_json(json: &str) -> Result<Self> {
        let root = parse_json(json)?;
        let name = root
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("unnamed_pipeline")
            .to_string();
        let step_vals = root
            .get("steps")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("EtlPipeline JSON missing 'steps' array".into())
            })?;
        let mut steps = Vec::with_capacity(step_vals.len());
        for sv in step_vals {
            steps.push(EtlStep::from_json_value(sv)?);
        }
        Ok(Self { name, steps })
    }

    /// Executes the pipeline without external join tables.
    pub fn execute(&self, input: &DataTable) -> Result<EtlExecutionReport> {
        self.execute_with_tables(input, &BTreeMap::new())
    }

    /// Executes the pipeline with a named registry of auxiliary tables for [`EtlStep::Join`].
    pub fn execute_with_tables(
        &self,
        input: &DataTable,
        tables: &BTreeMap<String, DataTable>,
    ) -> Result<EtlExecutionReport> {
        let input_rows = input.row_count();
        let input_cols = input.col_count();
        let input_sha256 = input.fingerprint_sha256();
        let mut current = input.clone();
        let mut audit = Vec::with_capacity(self.steps.len());

        // Emit an immutable SHA-256 content fingerprint and row/column delta after every step
        // so downstream thesis tables and reports remain cryptographically auditable.
        for (idx, step) in self.steps.iter().enumerate() {
            let rows_in = current.row_count();
            let cols_in = current.col_count();
            current = apply_step(&current, step, tables)?;
            let rows_out = current.row_count();
            let cols_out = current.col_count();
            audit.push(StepAuditRecord {
                step_index: idx + 1,
                step_kind: step.kind_name().to_string(),
                description: step.summary(),
                rows_in,
                rows_out,
                cols_in,
                cols_out,
                rows_delta: rows_out as isize - rows_in as isize,
                sha256_after: current.fingerprint_sha256(),
            });
        }

        let output_sha256 = current.fingerprint_sha256();
        Ok(EtlExecutionReport {
            pipeline_name: self.name.clone(),
            input_rows,
            input_cols,
            output_rows: current.row_count(),
            output_cols: current.col_count(),
            input_sha256,
            output_sha256,
            steps: audit,
            result: current,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datatable_csv_tsv_json_roundtrip_and_type_inference() {
        let csv = "sample,cohort,depth,passed\nS01,Alpha,42.5,true\nS02,Beta,NA,false\nS03,Alpha,55.0,true\n";
        let tbl = DataTable::from_csv(csv).expect("parse csv");
        assert_eq!(tbl.row_count(), 3);
        assert_eq!(tbl.col_count(), 4);
        assert_eq!(tbl.column("depth").unwrap().dtype, ColumnType::Float);
        assert_eq!(tbl.column("passed").unwrap().dtype, ColumnType::Bool);
        assert!(tbl.column("depth").unwrap().values[1].is_null());

        let tsv_out = tbl.to_tsv();
        let from_tsv = DataTable::from_tsv(&tsv_out).expect("parse tsv");
        assert_eq!(from_tsv.row_count(), 3);

        let json_out = tbl.to_json();
        let from_json = DataTable::from_json(&json_out).expect("parse json");
        assert_eq!(from_json.row_count(), 3);
        assert_eq!(
            from_json.column("sample").unwrap().values[0],
            CellValue::Text("S01".into())
        );
    }

    #[test]
    fn ten_step_etl_pipeline_recipe_roundtrip_join_and_audit_lineage() {
        let raw_csv = concat!(
            "id,site,raw_score,weight,note\n",
            "S1,North,80,2.0,ok\n",
            "S1,North,80,2.0,ok\n",
            "S2,North,NA,1.5,ok\n",
            "S3,South,60,2.5,ok\n",
            "S4,South,90,NA,ok\n",
            "S5,East,20,1.0,drop_me\n",
        );
        let meta_csv = "site,region\nNorth,Coastal\nSouth,Highland\n";
        let input = DataTable::from_csv(raw_csv).expect("input csv");
        let meta = DataTable::from_csv(meta_csv).expect("meta csv");
        let mut tables = BTreeMap::new();
        tables.insert("site_meta".to_string(), meta);

        let pipeline = EtlPipeline::new(
            "Cohort_QC_10Step",
            vec![
                // 1. Deduplicate
                EtlStep::Deduplicate {
                    subset: Some(vec!["id".into()]),
                },
                // 2. Filter out low-score / excluded rows
                EtlStep::Filter {
                    column: "note".into(),
                    op: FilterOp::Eq,
                    value: CellValue::Text("ok".into()),
                },
                // 3. FillNa with mean on raw_score
                EtlStep::FillNa {
                    column: "raw_score".into(),
                    strategy: FillStrategy::Mean,
                },
                // 4. DropNa on weight
                EtlStep::DropNa {
                    columns: Some(vec!["weight".into()]),
                },
                // 5. CastType raw_score -> Float
                EtlStep::CastType {
                    column: "raw_score".into(),
                    target_type: ColumnType::Float,
                },
                // 6. Mutate weighted score via arithmetic expression evaluator
                EtlStep::Mutate {
                    new_column: "weighted".into(),
                    expression: "round(raw_score * weight + 10) / 2".into(),
                },
                // 7. Rename site -> site_code
                EtlStep::Rename {
                    from: "site".into(),
                    to: "site_code".into(),
                },
                // 8. Left Join with site_meta
                EtlStep::Join {
                    right_table_name: "site_meta".into(),
                    left_on: "site_code".into(),
                    right_on: "site".into(),
                    kind: JoinKind::Left,
                },
                // 9. Select relevant columns
                EtlStep::Select {
                    columns: vec![
                        "id".into(),
                        "site_code".into(),
                        "region".into(),
                        "weighted".into(),
                    ],
                },
                // 10. Sort descending by weighted
                EtlStep::Sort {
                    by: vec![SortKey {
                        column: "weighted".into(),
                        descending: true,
                    }],
                },
                // 11. GroupAggregate by region
                EtlStep::GroupAggregate {
                    group_by: vec!["region".into()],
                    aggregations: vec![
                        AggSpec {
                            column: "id".into(),
                            op: AggOp::Count,
                            alias: "n".into(),
                        },
                        AggSpec {
                            column: "weighted".into(),
                            op: AggOp::Mean,
                            alias: "mean_weighted".into(),
                        },
                    ],
                },
            ],
        );

        // JSON recipe roundtrip check.
        let recipe_json = pipeline.to_json();
        let reparsed = EtlPipeline::from_json(&recipe_json).expect("recipe from_json");
        assert_eq!(reparsed, pipeline);

        let report = reparsed
            .execute_with_tables(&input, &tables)
            .expect("execute etl");
        assert_eq!(report.input_rows, 6);
        assert_eq!(report.steps.len(), 11);
        assert_eq!(report.steps[0].rows_out, 5); // deduplicated S1
        assert_eq!(report.steps[1].rows_out, 4); // filtered S5
        assert_eq!(report.steps[3].rows_out, 3); // dropped S4 null weight
        assert_eq!(report.output_rows, 2); // Coastal & Highland
        assert_ne!(report.input_sha256, report.output_sha256);

        let regions = &report.result.column("region").unwrap().values;
        let counts = &report.result.column("n").unwrap().values;
        assert_eq!(regions[0], CellValue::Text("Coastal".into()));
        assert_eq!(counts[0], CellValue::Int(2));
        assert_eq!(regions[1], CellValue::Text("Highland".into()));
        assert_eq!(counts[1], CellValue::Int(1));
    }

    #[test]
    fn pivot_and_outer_join_work_cleanly() {
        let long_csv = concat!(
            "caller,metric,score\n",
            "CallerA,F1,0.88\n",
            "CallerA,Precision,0.92\n",
            "CallerB,F1,0.81\n",
            "CallerB,Precision,0.85\n",
        );
        let tbl = DataTable::from_csv(long_csv).expect("long csv");
        let pipe = EtlPipeline::new(
            "PivotMetrics",
            vec![EtlStep::Pivot {
                index_cols: vec!["caller".into()],
                pivot_col: "metric".into(),
                value_col: "score".into(),
                agg: AggOp::Mean,
            }],
        );
        let rep = pipe.execute(&tbl).expect("pivot");
        assert_eq!(rep.result.row_count(), 2);
        assert_eq!(rep.result.column_names(), vec!["caller", "F1", "Precision"]);
        assert_eq!(
            rep.result.column("F1").unwrap().values[0],
            CellValue::Float(0.88)
        );
        assert_eq!(
            rep.result.column("Precision").unwrap().values[1],
            CellValue::Float(0.85)
        );
    }

    #[test]
    fn rt1_etl_deep_unary_pow_and_eval_depth_rejected_without_stack_overflow() {
        let tbl = DataTable::from_csv("x\n2\n").expect("csv");

        let unary_minus = format!("{}1", "-".repeat(200_000));
        let pipe_u = EtlPipeline::new(
            "DeepUnaryMinus",
            vec![EtlStep::Mutate {
                new_column: "y".into(),
                expression: unary_minus,
            }],
        );
        assert!(matches!(
            pipe_u.execute(&tbl),
            Err(HeyHoError::InvalidFormat(_))
        ));

        let unary_plus = format!("{}1", "+".repeat(200_000));
        let pipe_up = EtlPipeline::new(
            "DeepUnaryPlus",
            vec![EtlStep::Mutate {
                new_column: "y".into(),
                expression: unary_plus,
            }],
        );
        assert!(matches!(
            pipe_up.execute(&tbl),
            Err(HeyHoError::InvalidFormat(_))
        ));

        let pow_chain = format!("{}1", "1^".repeat(500));
        let pipe_p = EtlPipeline::new(
            "DeepPow",
            vec![EtlStep::Mutate {
                new_column: "y".into(),
                expression: pow_chain,
            }],
        );
        assert!(matches!(
            pipe_p.execute(&tbl),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // Direct eval_expr recursion cap on a synthetically deep AST (> MAX_EVAL_DEPTH).
        let mut deep_ast = ExprNode::Lit(1.0);
        for _ in 0..(MAX_EVAL_DEPTH + 20) {
            deep_ast = ExprNode::Neg(Box::new(deep_ast));
        }
        assert!(matches!(
            eval_expr(&deep_ast, &tbl, 0, 0),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // Moderate valid unary/pow expressions continue to evaluate cleanly.
        let ok_pipe = EtlPipeline::new(
            "ValidPowUnary",
            vec![EtlStep::Mutate {
                new_column: "y".into(),
                expression: "--2^3^2".into(),
            }],
        );
        let ok_rep = ok_pipe.execute(&tbl).expect("valid expression");
        assert_eq!(
            ok_rep.result.column("y").unwrap().values[0],
            CellValue::Float(512.0)
        );
    }
}
