//! Pure-Rust CSV/TSV table query engine and strict read-only (`?mode=ro`) local SQLite adapter.

use heyho_core::error::{HeyHoError, Result};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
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
        let mut iter = records.into_iter().filter(|r| {
            !(r.is_empty() || (r.len() == 1 && r[0].trim().is_empty()))
        });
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
    "LOAD_EXTENSION",
    "WRITEFILE",
    "READFILE",
    "EDIT",
    "FTS3_TOKENIZER",
];

/// Strips SQL line/block comments and single-quoted string literals so keyword & statement
/// validation inspects executable SQL structure without false positives on quoted values.
fn strip_sql_comments_and_strings(sql: &str) -> Result<String> {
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
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Validates that a SQL query is strictly read-only (`SELECT` / `WITH` / `EXPLAIN`)
/// and contains zero mutating/file-I/O keywords or stacked statements.
pub fn validate_readonly_sql(sql: &str) -> Result<()> {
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

/// Executes a strictly read-only SQL query against a local SQLite database using
/// `sqlite3` CLI with percent-encoded URI `file:<path>?mode=ro&immutable=1` and `-readonly`.
pub fn query_sqlite_readonly(db_path: &Path, sql: &str) -> Result<CsvTable> {
    validate_readonly_sql(sql)?;
    verify_sqlite_header(db_path)?;
    let canon = std::fs::canonicalize(db_path)?;
    let uri = encode_sqlite_ro_uri(&canon);

    let mut child = Command::new("sqlite3")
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

        assert!(validate_readonly_sql("SELECT\n  sample_id,\n  f1\nFROM benchmarks\nWHERE action = 'DELETE'").is_ok());
        assert!(validate_readonly_sql("-- header comment\nWITH\n  cte AS (SELECT 1)\nSELECT * FROM cte").is_ok());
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
}
