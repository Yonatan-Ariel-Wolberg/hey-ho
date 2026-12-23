//! Pure-Rust CSV/TSV table query engine and strict read-only (`?mode=ro`) local SQLite adapter.

use heyho_core::error::{HeyHoError, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::Command;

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
    /// Parses RFC 4180 CSV or TSV text into a [`CsvTable`].
    #[must_use]
    pub fn parse(input: &str, delimiter: char) -> Self {
        let mut lines = input.lines().filter(|l| !l.trim().is_empty());
        let Some(first) = lines.next() else {
            return Self::default();
        };
        let headers = split_delimited_line(first, delimiter);
        let mut rows = Vec::new();
        for line in lines {
            let mut cells = split_delimited_line(line, delimiter);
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
        let mut out = Vec::new();
        out.push(format!("| {} |", self.headers.join(" | ")));
        let sep: Vec<&str> = self.headers.iter().map(|_| "---").collect();
        out.push(format!("| {} |", sep.join(" | ")));
        for row in &self.rows {
            out.push(format!("| {} |", row.join(" | ")));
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
    "TRIGGER",
];

/// Validates that a SQL query is strictly read-only (`SELECT` / `WITH` / `EXPLAIN`)
/// and contains zero mutating keywords or stacked statements.
pub fn validate_readonly_sql(sql: &str) -> Result<()> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err(HeyHoError::InvalidFormat("empty SQL query".into()));
    }
    if trimmed.contains(';') {
        return Err(HeyHoError::SecurityViolation(
            "stacked SQL statements are forbidden in read-only mode".into(),
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    if !(upper.starts_with("SELECT ") || upper.starts_with("WITH ") || upper.starts_with("EXPLAIN "))
    {
        return Err(HeyHoError::SecurityViolation(
            "only SELECT / WITH / EXPLAIN queries are permitted in read-only SQLite mode".into(),
        ));
    }
    for tok in upper.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if MUTATING_SQL_KEYWORDS.contains(&tok) {
            return Err(HeyHoError::SecurityViolation(format!(
                "mutating SQL keyword '{tok}' blocked by read-only guard"
            )));
        }
    }
    Ok(())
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

/// Executes a strictly read-only SQL query against a local SQLite database using
/// `sqlite3` CLI with URI `file:<path>?mode=ro&immutable=1` and `-readonly`.
pub fn query_sqlite_readonly(db_path: &Path, sql: &str) -> Result<CsvTable> {
    validate_readonly_sql(sql)?;
    verify_sqlite_header(db_path)?;
    let canon = std::fs::canonicalize(db_path)?;
    let uri = format!("file:{}?mode=ro&immutable=1", canon.display());

    let output = Command::new("sqlite3")
        .arg("-readonly")
        .arg("-csv")
        .arg("-header")
        .arg(&uri)
        .arg(sql)
        .output()
        .map_err(|e| HeyHoError::Other(format!("failed executing local sqlite3 CLI: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HeyHoError::Other(format!("sqlite3 query failed: {stderr}")));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(CsvTable::parse(&stdout, ','))
}

fn split_delimited_line(line: &str, delimiter: char) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            c if c == delimiter && !in_quotes => {
                cells.push(std::mem::take(&mut cur).trim().to_string());
            }
            c => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    cells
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
}
