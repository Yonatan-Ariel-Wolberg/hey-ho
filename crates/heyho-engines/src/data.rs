// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **QueryForge** — RFC 4180 CSV/TSV Table Engine & Strict Read-Only (`?mode=ro`) Local SQLite Adapter.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; enforces single-statement `SELECT`/`WITH`/`EXPLAIN` allowlist blocking DDL/DML and SQLite file-I/O extensions; verifies 16-byte SQLite magic header; percent-encodes `file:...?mode=ro&immutable=1` URI + `-readonly` CLI; bounded 30 s timeout and 32 MiB stdout cap.
//! - **Key Public APIs:** `CsvTable`, `ColumnStats`, `validate_readonly_sql`, `encode_sqlite_ro_uri`, `verify_sqlite_header`, `query_sqlite_readonly`
//!
//! Parses RFC 4180 CSV/TSV tables (UTF-8 BOM & multiline quoted fields), computes summary column
//! statistics, exports GFM Markdown, and runs hardened read-only local SQLite queries.

use heyho_core::error::{HeyHoError, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

const SQLITE_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const SQLITE_MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Tabular dataset parsed from CSV, TSV, or read-only SQLite query output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsvTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Descriptive summary statistics for one numeric column.
#[derive(Clone, Debug, PartialEq)]
pub struct ColumnStats {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub median: f64,
}

impl CsvTable {
    /// Parses RFC 4180 CSV or TSV text (including quoted multiline fields and UTF-8 BOM)
    /// into a [`CsvTable`].
    #[must_use]
    pub fn parse(input: &str, delimiter: char) -> Self {
        let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
        let records = parse_delimited_records(clean, delimiter);
        let mut iter = records
            .into_iter()
            .filter(|r| !(r.is_empty() || (r.len() == 1 && r[0].trim().is_empty())));
        let Some(headers) = iter.next() else {
            return Self::default();
        };
        let mut rows = Vec::new();
        for mut cells in iter {
            cells.resize(headers.len(), String::new());
            rows.push(cells);
        }
        Self { headers, rows }
    }

    /// Computes numeric summary statistics for column `col_idx`.
    #[must_use]
    pub fn column_stats(&self, col_idx: usize) -> Option<ColumnStats> {
        let mut vals: Vec<f64> = self
            .rows
            .iter()
            .filter_map(|r| r.get(col_idx)?.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .collect();
        if vals.is_empty() {
            return None;
        }
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let count = vals.len();
        let min = vals[0];
        let max = vals[count - 1];
        let mean = vals.iter().sum::<f64>() / count as f64;
        let median = if count % 2 == 1 {
            vals[count / 2]
        } else {
            (vals[count / 2 - 1] + vals[count / 2]) / 2.0
        };
        Some(ColumnStats {
            count,
            min,
            max,
            mean,
            median,
        })
    }

    /// Converts the table into a GFM Markdown table string.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        if self.headers.is_empty() {
            return String::new();
        }
        let esc = |cell: &str| {
            cell.replace('\r', "")
                .replace('\n', " ")
                .replace('|', "\\|")
        };
        let mut out = Vec::new();
        let hdrs: Vec<String> = self.headers.iter().map(|h| esc(h)).collect();
        out.push(format!("| {} |", hdrs.join(" | ")));
        let sep: Vec<&str> = self.headers.iter().map(|_| "---").collect();
        out.push(format!("| {} |", sep.join(" | ")));
        for row in &self.rows {
            let cells: Vec<String> = row.iter().map(|c| esc(c)).collect();
            out.push(format!("| {} |", cells.join(" | ")));
        }
        out.join("\n") + "\n"
    }
}

const MUTATING_SQL_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REPLACE",
    "REINDEX",
    "PRAGMA",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "TRIGGER",
    "RECURSIVE",
    "LOAD_EXTENSION",
    "WRITEFILE",
    "READFILE",
    "EDIT",
    "FTS3_TOKENIZER",
];

/// Strips SQL line/block comments and single-quoted string literals so keyword & statement
/// validation inspects executable SQL structure without false positives on quoted values.
/// Double-quoted, backtick-quoted, and bracket-quoted identifiers are kept intact for keyword
/// checks unless `mask_quoted_identifiers` is `true` (used to avoid false positives on host-param scans).
fn strip_sql_comments_and_strings_mode(sql: &str, mask_quoted_identifiers: bool) -> Result<String> {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '-' if chars.peek() == Some(&'-') => {
                chars.next();
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                out.push(' ');
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(HeyHoError::InvalidFormat(
                        "unterminated SQL block comment".into(),
                    ));
                }
                out.push(' ');
            }
            '\'' => {
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                        } else {
                            closed = true;
                            break;
                        }
                    }
                }
                if !closed {
                    return Err(HeyHoError::InvalidFormat(
                        "unterminated SQL string literal".into(),
                    ));
                }
                out.push(' ');
            }
            '"' if mask_quoted_identifiers => {
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                        } else {
                            closed = true;
                            break;
                        }
                    }
                }
                if !closed {
                    return Err(HeyHoError::InvalidFormat(
                        "unterminated SQL double-quoted identifier".into(),
                    ));
                }
                out.push(' ');
            }
            '`' if mask_quoted_identifiers => {
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '`' {
                        if chars.peek() == Some(&'`') {
                            chars.next();
                        } else {
                            closed = true;
                            break;
                        }
                    }
                }
                if !closed {
                    return Err(HeyHoError::InvalidFormat(
                        "unterminated SQL backtick identifier".into(),
                    ));
                }
                out.push(' ');
            }
            '[' if mask_quoted_identifiers => {
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == ']' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(HeyHoError::InvalidFormat(
                        "unterminated SQL bracket identifier".into(),
                    ));
                }
                out.push(' ');
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

fn strip_sql_comments_and_strings(sql: &str) -> Result<String> {
    strip_sql_comments_and_strings_mode(sql, false)
}

/// Detects unbound SQLite host parameter tokens (`:1`, `@1`, `$1`, `:name`, `@name`, `$name`, `?`, `?1`)
/// outside string literals, comments, and quoted identifiers.
fn reject_sqlite_host_parameters(masked_sql: &str) -> Result<()> {
    let bytes = masked_sql.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'?' {
            return Err(HeyHoError::SecurityViolation(
                "SQLite host parameter placeholder ('?') is forbidden in read-only SQL mode".into(),
            ));
        }
        if matches!(b, b':' | b'@' | b'$') {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_is_param = bytes
                .get(i + 1)
                .is_some_and(|nb| nb.is_ascii_alphanumeric() || *nb == b'_');
            if prev_ok && next_is_param {
                let prefix = b as char;
                return Err(HeyHoError::SecurityViolation(format!(
                    "SQLite host parameter placeholder ('{prefix}...') is forbidden in read-only SQL mode"
                )));
            }
        }
        i += 1;
    }
    Ok(())
}

/// Detects keyword-less recursive `UNION` CTEs (`WITH c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) ...`),
/// which SQLite executes recursively even when the `RECURSIVE` keyword is omitted.
fn reject_recursive_union_cte(upper_sql: &str) -> Result<()> {
    // Only inspect queries containing both `WITH` and `UNION`
    let has_with = upper_sql
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|t| t == "WITH");
    let has_union = upper_sql
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|t| t == "UNION");
    if !has_with || !has_union {
        return Ok(());
    }

    let bytes = upper_sql.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    // Advance to the leading `WITH` token
    while pos < len {
        if bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_' {
            let start = pos;
            while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                pos += 1;
            }
            if &upper_sql[start..pos] == "WITH" {
                break;
            }
        } else {
            pos += 1;
        }
    }

    let skip_ws = |p: &mut usize| {
        while *p < len && bytes[*p].is_ascii_whitespace() {
            *p += 1;
        }
    };
    let read_ident = |p: &mut usize| -> Option<String> {
        skip_ws(p);
        if *p >= len {
            return None;
        }
        match bytes[*p] {
            b'"' | b'`' => {
                let q = bytes[*p];
                *p += 1;
                let s = *p;
                while *p < len && bytes[*p] != q {
                    *p += 1;
                }
                let ident = upper_sql[s..*p].to_string();
                if *p < len {
                    *p += 1;
                }
                Some(ident)
            }
            b'[' => {
                *p += 1;
                let s = *p;
                while *p < len && bytes[*p] != b']' {
                    *p += 1;
                }
                let ident = upper_sql[s..*p].to_string();
                if *p < len {
                    *p += 1;
                }
                Some(ident)
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let s = *p;
                while *p < len && (bytes[*p].is_ascii_alphanumeric() || bytes[*p] == b'_') {
                    *p += 1;
                }
                Some(upper_sql[s..*p].to_string())
            }
            _ => None,
        }
    };
    let skip_balanced_parens = |p: &mut usize| -> Option<(usize, usize)> {
        skip_ws(p);
        if *p >= len || bytes[*p] != b'(' {
            return None;
        }
        let inner_start = *p + 1;
        let mut depth = 0usize;
        while *p < len {
            if bytes[*p] == b'(' {
                depth += 1;
            } else if bytes[*p] == b')' {
                depth -= 1;
                if depth == 0 {
                    let inner_end = *p;
                    *p += 1;
                    return Some((inner_start, inner_end));
                }
            }
            *p += 1;
        }
        None
    };

    // Walk comma-separated CTE definitions: `<cte_name> [(cols)] AS [NOT MATERIALIZED|MATERIALIZED] (<body...>)`
    let mut defined_ctes: Vec<String> = Vec::new();
    while let Some(cte_name) = read_ident(&mut pos) {
        if matches!(cte_name.as_str(), "SELECT" | "EXPLAIN" | "VALUES") {
            break;
        }
        skip_ws(&mut pos);
        // Optional column list `(col1, col2)`
        if pos < len && bytes[pos] == b'(' && skip_balanced_parens(&mut pos).is_none() {
            break;
        }
        // Expect `AS`
        let Some(as_tok) = read_ident(&mut pos) else {
            break;
        };
        if as_tok != "AS" {
            break;
        }
        // Optional `NOT MATERIALIZED` / `MATERIALIZED`
        let saved = pos;
        if let Some(opt) = read_ident(&mut pos) {
            if opt == "NOT" {
                let _ = read_ident(&mut pos); // MATERIALIZED
            } else if opt != "MATERIALIZED" {
                pos = saved;
            }
        }
        let Some((body_start, body_end)) = skip_balanced_parens(&mut pos) else {
            break;
        };
        let body = &upper_sql[body_start..body_end];
        defined_ctes.push(cte_name.clone());

        let body_has_union = body
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|t| t == "UNION");
        if body_has_union {
            let self_ref = body
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|t| t == cte_name);
            if self_ref {
                return Err(HeyHoError::SecurityViolation(format!(
                    "recursive UNION CTE '{cte_name}' is forbidden in read-only SQL mode (DoS defense)"
                )));
            }
        }

        skip_ws(&mut pos);
        if pos < len && bytes[pos] == b',' {
            pos += 1;
            continue;
        }
        break;
    }
    Ok(())
}

/// Validates that a SQL query is strictly read-only (`SELECT` / `WITH` / `EXPLAIN`)
/// and contains zero NUL/control characters, SQLite CLI dot-commands (`.shell`, `.system`,
/// `.output`, `.once`, `.load`, `.read`), mutating/file-I/O keywords, or stacked statements.
pub fn validate_readonly_sql(sql: &str) -> Result<()> {
    if sql.contains('\0') {
        return Err(HeyHoError::SecurityViolation(
            "NUL byte is forbidden in read-only SQL query".into(),
        ));
    }
    if sql
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(HeyHoError::SecurityViolation(
            "control characters are forbidden in read-only SQL query".into(),
        ));
    }
    // Block SQLite CLI dot-commands (`.shell`, `.system`, `.output`, `.once`, `.load`, `.read`)
    // on EVERY raw line BEFORE comment/string stripping because the sqlite3 CLI processes
    // leading `.` commands at line boundaries prior to SQL lexing.
    for line in sql.split(['\n', '\r']) {
        if line.trim_start().starts_with('.') {
            return Err(HeyHoError::SecurityViolation(
                "SQLite CLI dot-commands are forbidden in read-only mode".into(),
            ));
        }
    }

    // Strip comments and string literals before tokenizing so mutations cannot hide inside
    // comments while quoted filter values (e.g. `WHERE action = 'DELETE'`) stay permitted.
    let sanitized = strip_sql_comments_and_strings(sql)?;
    let trimmed = sanitized.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err(HeyHoError::InvalidFormat("empty SQL query".into()));
    }
    if trimmed.contains(';') {
        return Err(HeyHoError::SecurityViolation(
            "stacked SQL statements are forbidden in read-only mode".into(),
        ));
    }
    // Reject unbound SQLite host parameter placeholders (`:1`, `@1`, `$1`, `:name`, `?`)
    // outside quoted strings, comments, and quoted identifiers.
    let masked_idents = strip_sql_comments_and_strings_mode(sql, true)?;
    reject_sqlite_host_parameters(&masked_idents)?;

    let upper = trimmed.to_ascii_uppercase();
    let first_tok = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if !matches!(first_tok, "SELECT" | "WITH" | "EXPLAIN") {
        return Err(HeyHoError::SecurityViolation(
            "only SELECT / WITH / EXPLAIN queries are permitted in read-only SQLite mode".into(),
        ));
    }
    for tok in upper.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if MUTATING_SQL_KEYWORDS.contains(&tok) {
            return Err(HeyHoError::SecurityViolation(format!(
                "blocked SQL keyword/function '{tok}' in read-only guard"
            )));
        }
    }
    reject_recursive_union_cte(&upper)?;
    Ok(())
}

/// Encodes a canonical filesystem path into a safe RFC 3986 percent-encoded SQLite read-only URI
/// (`file:<path>?mode=ro&immutable=1`), preventing `?`, `#`, `%`, or space URI parameter injection.
#[must_use]
pub fn encode_sqlite_ro_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.replace('\\', "/")
    } else if cfg!(windows) {
        raw.replace('\\', "/")
    } else {
        raw.into_owned()
    };
    let mut encoded = String::with_capacity(normalized.len() + 32);
    // Percent-encode `%`, `?`, `#`, spaces, and control characters so crafted filenames
    // cannot inject `&mode=rwc` or strip `?mode=ro&immutable=1` from the SQLite URI.
    for ch in normalized.chars() {
        match ch {
            '%' => encoded.push_str("%25"),
            '?' => encoded.push_str("%3F"),
            '#' => encoded.push_str("%23"),
            ' ' => encoded.push_str("%20"),
            c if (c as u32) <= 0x1f || (c as u32) == 0x7f => {
                encoded.push_str(&format!("%{:02X}", c as u32));
            }
            c => encoded.push(c),
        }
    }
    format!("file:{encoded}?mode=ro&immutable=1")
}

/// Verifies the standard 16-byte SQLite 3 file magic header (`"SQLite format 3\0"`).
pub fn verify_sqlite_header(db_path: &Path) -> Result<()> {
    let mut f = File::open(db_path)?;
    let mut magic = [0u8; 16];
    f.read_exact(&mut magic)?;
    if &magic != b"SQLite format 3\0" {
        return Err(HeyHoError::InvalidFormat(format!(
            "'{}' is not a valid SQLite 3 database",
            db_path.display()
        )));
    }
    Ok(())
}

/// Probes once whether the local `sqlite3` CLI supports `-safe` (SQLite >= 3.40.0).
fn sqlite3_supports_safe_flag() -> bool {
    static SUPPORTS_SAFE: OnceLock<bool> = OnceLock::new();
    *SUPPORTS_SAFE.get_or_init(|| {
        Command::new("sqlite3")
            .arg("-safe")
            .arg(":memory:")
            .arg("SELECT 1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Probes once whether the local `sqlite3` CLI supports `-nofollow`.
fn sqlite3_supports_nofollow_flag() -> bool {
    static SUPPORTS_NOFOLLOW: OnceLock<bool> = OnceLock::new();
    *SUPPORTS_NOFOLLOW.get_or_init(|| {
        Command::new("sqlite3")
            .arg("-nofollow")
            .arg(":memory:")
            .arg("SELECT 1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Executes a strictly read-only SQL query against a local SQLite database using
/// `sqlite3` CLI with percent-encoded URI `file:<path>?mode=ro&immutable=1`, `-readonly`,
/// `-nofollow` (when supported), and `-safe` whenever supported by the local `sqlite3` binary.
pub fn query_sqlite_readonly(db_path: &Path, sql: &str) -> Result<CsvTable> {
    // Defense-in-depth read-only boundary: SQL guard + 16-byte SQLite magic verification +
    // canonicalized percent-encoded `?mode=ro&immutable=1` URI + `-safe`/`-nofollow` (when supported)
    // + `-readonly` CLI argument array.
    validate_readonly_sql(sql)?;
    verify_sqlite_header(db_path)?;
    let canon = std::fs::canonicalize(db_path)?;
    let uri = encode_sqlite_ro_uri(&canon);

    let mut cmd = Command::new("sqlite3");
    if sqlite3_supports_safe_flag() {
        cmd.arg("-safe");
    }
    if sqlite3_supports_nofollow_flag() {
        cmd.arg("-nofollow");
    }
    let mut child = cmd
        .arg("-readonly")
        .arg("-csv")
        .arg("-header")
        .arg(&uri)
        .arg(sql)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HeyHoError::Other(format!("failed executing local sqlite3 CLI: {e}")))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing sqlite3 stdout".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| HeyHoError::Other("failed capturing sqlite3 stderr".into()))?;

    let out_handle = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let _ = stdout_pipe
            .by_ref()
            .take((SQLITE_MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut buf);
        let truncated = buf.len() > SQLITE_MAX_OUTPUT_BYTES;
        if truncated {
            buf.truncate(SQLITE_MAX_OUTPUT_BYTES);
        }
        (buf, truncated)
    });
    let err_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = stderr_pipe.take(64 * 1024).read_to_end(&mut buf);
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if start.elapsed() >= SQLITE_QUERY_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(HeyHoError::Other(
                    "sqlite3 read-only query exceeded 30s timeout".into(),
                ));
            }
            None => thread::sleep(Duration::from_millis(15)),
        }
    };

    let (stdout_bytes, truncated) = out_handle
        .join()
        .map_err(|_| HeyHoError::Other("sqlite3 stdout reader panicked".into()))?;
    let stderr_bytes = err_handle
        .join()
        .map_err(|_| HeyHoError::Other("sqlite3 stderr reader panicked".into()))?;

    if truncated {
        return Err(HeyHoError::Other(
            "sqlite3 query output exceeded 32 MiB safety cap".into(),
        ));
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(HeyHoError::Other(format!("sqlite3 query failed: {stderr}")));
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    Ok(CsvTable::parse(&stdout, ','))
}

fn parse_delimited_records(input: &str, delimiter: char) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            c if c == delimiter && !in_quotes => {
                row.push(std::mem::take(&mut cur).trim().to_string());
            }
            '\r' if !in_quotes => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut cur).trim().to_string());
                records.push(std::mem::take(&mut row));
            }
            '\n' if !in_quotes => {
                row.push(std::mem::take(&mut cur).trim().to_string());
                records.push(std::mem::take(&mut row));
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() || !row.is_empty() {
        row.push(cur.trim().to_string());
        records.push(row);
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_stats_and_readonly_sql_guard() {
        let tbl = CsvTable::parse("Sample,F1\nS1,0.80\nS2,0.90\nS3,1.00\n", ',');
        let stats = tbl.column_stats(1).unwrap();
        assert_eq!(stats.count, 3);
        assert!((stats.mean - 0.90).abs() < 1e-9);
        assert!((stats.median - 0.90).abs() < 1e-9);
        assert!(tbl.to_markdown().contains("| Sample | F1 |"));

        assert!(validate_readonly_sql("SELECT * FROM benchmarks LIMIT 10").is_ok());
        assert!(matches!(
            validate_readonly_sql("DELETE FROM benchmarks"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_readonly_sql("SELECT 1; DROP TABLE x"),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn readonly_sql_blocks_fileio_and_allows_multiline_select() {
        for blocked in [
            "SELECT load_extension('/tmp/evil.so')",
            "SELECT writefile('/tmp/pwn', 'abc')",
            "SELECT readfile('/etc/passwd')",
            "SELECT edit('x', 'vim')",
            "SELECT fts3_tokenizer('simple')",
        ] {
            assert!(
                matches!(
                    validate_readonly_sql(blocked),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for: {blocked}"
            );
        }

        assert!(validate_readonly_sql(
            "SELECT\n  sample_id,\n  f1\nFROM benchmarks\nWHERE action = 'DELETE'"
        )
        .is_ok());
        assert!(validate_readonly_sql(
            "-- header comment\nWITH\n  cte AS (SELECT 1)\nSELECT * FROM cte"
        )
        .is_ok());
        assert!(validate_readonly_sql("EXPLAIN\nSELECT 1").is_ok());

        let uri = encode_sqlite_ro_uri(Path::new("/tmp/café db?mode=rw#frag%20.sqlite"));
        assert_eq!(
            uri,
            "file:/tmp/café%20db%3Fmode=rw%23frag%2520.sqlite?mode=ro&immutable=1"
        );
    }

    #[test]
    fn csv_parse_strips_bom_and_handles_multiline_quotes() {
        let tbl = CsvTable::parse("\u{feff}Name,Note\n\"Alpha\",\"line1\nline2|pipe\"\n", ',');
        assert_eq!(tbl.headers, vec!["Name", "Note"]);
        assert_eq!(tbl.rows.len(), 1);
        assert_eq!(tbl.rows[0][1], "line1\nline2|pipe");
        assert!(tbl.to_markdown().contains("line1 line2\\|pipe"));
    }

    #[test]
    fn rt2_readonly_sql_blocks_sqlite_dot_commands_nul_and_control_chars() {
        for hostile in [
            ".shell touch /tmp/pwn",
            "  .system id",
            ".output /tmp/pwn",
            ".once /tmp/pwn",
            ".load /tmp/evil.so",
            ".read /etc/passwd",
            "SELECT 1\n.shell touch /tmp/pwn",
            "SELECT 'ok\n  .shell touch /tmp/pwn\n'",
            "SELECT 1\r.system id",
            "-- comment\n.shell id\nSELECT 1",
            "SELECT 1\0",
            "SELECT 1\x01",
            "SELECT 1\x1b[31m",
            "SELECT 1\x7f",
        ] {
            assert!(
                matches!(
                    validate_readonly_sql(hostile),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for hostile SQL: {hostile:?}"
            );
        }

        // Real sqlite3 roundtrip (when sqlite3 CLI is installed): safe query passes and dot-command fails closed.
        let tmp_dir = std::env::temp_dir().join(format!("heyho_rt2_sqlite_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("test.sqlite");
        let canary = tmp_dir.join("pwn.canary");

        let created = Command::new("sqlite3")
            .arg(&db_path)
            .arg("CREATE TABLE t (k TEXT, v INT); INSERT INTO t VALUES ('ok', 42);")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if created {
            let tbl = query_sqlite_readonly(&db_path, "SELECT k, v FROM t").expect("safe select");
            assert_eq!(tbl.headers, vec!["k", "v"]);
            assert_eq!(tbl.rows, vec![vec!["ok", "42"]]);

            let attack = format!("SELECT 'hi\n.shell touch {}\n'", canary.display());
            assert!(matches!(
                query_sqlite_readonly(&db_path, &attack),
                Err(HeyHoError::SecurityViolation(_))
            ));
            assert!(!canary.exists(), "sqlite .shell created canary file!");
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rt4_readonly_sql_blocks_host_params_recursive_union_cte_dots_and_writes() {
        // 1. SQLite host parameter placeholders (:1, @1, $1, :name, @name, $name, ?, ?1)
        for hostile_param in [
            "SELECT :1",
            "SELECT @1",
            "SELECT $1",
            "SELECT :secret_param",
            "SELECT @user_var",
            "SELECT $env_var",
            "SELECT ?",
            "SELECT ?1",
            "SELECT * FROM benchmarks WHERE id = :1",
        ] {
            assert!(
                matches!(
                    validate_readonly_sql(hostile_param),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for host parameter SQL: {hostile_param}"
            );
        }

        // Valid string literals and quoted identifiers containing :, @, $, ? remain permitted
        assert!(validate_readonly_sql(
            "SELECT \"col:1\", '12:30:00', 'a@b.org', '$10', 'ok?' FROM benchmarks"
        )
        .is_ok());

        // 2. Recursive UNION CTE bombs (both explicit WITH RECURSIVE and SQLite's keyword-less form!)
        for rec_cte in [
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT x FROM cnt",
            "WITH cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT x FROM cnt",
            "WITH bomb(s) AS (SELECT 'AAAA' UNION SELECT s||s FROM bomb) SELECT length(s) FROM bomb",
            "WITH a(x) AS (SELECT 1), b(y) AS (SELECT 1 UNION ALL SELECT y+1 FROM b) SELECT * FROM b",
        ] {
            assert!(
                matches!(
                    validate_readonly_sql(rec_cte),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for recursive CTE bomb: {rec_cte}"
            );
        }

        // Non-recursive CTE and non-recursive UNION remain permitted
        assert!(validate_readonly_sql(
            "WITH a AS (SELECT 1 AS v), b AS (SELECT 2 AS v) SELECT v FROM a UNION ALL SELECT v FROM b"
        )
        .is_ok());

        // 3. Write / ATTACH / LOAD_EXTENSION / PRAGMA / dot-commands all refused
        for blocked in [
            "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
            "SELECT load_extension('/tmp/pwn.so')",
            "PRAGMA writable_schema = ON",
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET v = 2",
            "DROP TABLE t",
            ".load /tmp/pwn.so",
            "SELECT 1\n.shell id",
        ] {
            assert!(
                matches!(
                    validate_readonly_sql(blocked),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for blocked SQL: {blocked}"
            );
        }
    }
}
