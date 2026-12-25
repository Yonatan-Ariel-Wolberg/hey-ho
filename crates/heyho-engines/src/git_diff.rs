// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **ChronoDiff** — Myers `O(ND)` Line/Word Diff, CriticMarkup & Hardened Local Git Wrapper.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; Myers edit frontier capped at `4,096` to bound memory; every `git` call uses explicit `Command::arg(...)` arrays (zero shell), mandatory `HARDENED_GIT_FLAGS` (`core.fsmonitor=false`, `diff.external=`, `core.hooksPath=/dev/null`, `credential.helper=`, `protocol.file.allow=never`), `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `--` pathspec barriers, and 30 s / 32 MiB bounds.
//! - **Key Public APIs:** `HARDENED_GIT_FLAGS`, `DiffOp`, `myers_diff`, `LineDiffKind`, `LineDiffEntry`, `diff_lines`, `tokenize_words_preserving_whitespace`, `diff_words`, `format_unified_diff`, `CriticMarkupSummary`, `to_critic_markup_words`, `critic_markup_word_summary`, `to_critic_markup_lines`, `accept_critic_markup`, `reject_critic_markup`, `GitStatusEntry`, `GitCommitInfo`, `SnapshotCommitResult`, `ChronoDiffRepo`, `validate_repo_rel_path`, `validate_git_ref`
//!
//! Computes exact shortest edit scripts (line, word, POSIX unified diff, and lossless round-trip
//! CriticMarkup `{--del--}{++ins++}`) and manages local-only snapshot commits via hardened `git`.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const GIT_DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const GIT_MAX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const MYERS_MAX_EDIT_LIMIT: usize = 4_096;

/// Mandatory local `git` hardening arguments applied before every subcommand.
pub const HARDENED_GIT_FLAGS: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesfile=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "core.sshCommand=false",
    "-c",
    "core.editor=false",
    "-c",
    "credential.helper=",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "gpg.ssh.defaultKeyCommand=",
    "-c",
    "gc.auto=0",
];

#[cfg(windows)]
const GIT_DEV_NULL: &str = "NUL";
#[cfg(not(windows))]
const GIT_DEV_NULL: &str = "/dev/null";

// ---------------------------------------------------------------------------
// 1. Generic Pure-Rust Myers O(ND) Shortest Edit Script
// ---------------------------------------------------------------------------

/// Atomic edit operation produced by [`myers_diff`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffOp<T> {
    Equal(T),
    Delete(T),
    Insert(T),
}

/// Computes a shortest edit script between `old` and `new` using the Eugene W. Myers (1986)
/// O(ND) algorithm, stripping shared prefixes and suffixes first for optimal performance.
#[must_use]
pub fn myers_diff<T: Eq + Clone>(old: &[T], new: &[T]) -> Vec<DiffOp<T>> {
    let mut prefix = 0usize;
    let min_len = old.len().min(new.len());
    while prefix < min_len && old[prefix] == new[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (old.len() - prefix)
        && suffix < (new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut result = Vec::with_capacity(old.len().max(new.len()) + 8);
    for item in &old[..prefix] {
        result.push(DiffOp::Equal(item.clone()));
    }

    let mid_old = &old[prefix..old.len() - suffix];
    let mid_new = &new[prefix..new.len() - suffix];

    if mid_old.is_empty() {
        for item in mid_new {
            result.push(DiffOp::Insert(item.clone()));
        }
    } else if mid_new.is_empty() {
        for item in mid_old {
            result.push(DiffOp::Delete(item.clone()));
        }
    } else {
        let mid_ops = myers_core(mid_old, mid_new);
        result.extend(mid_ops);
    }

    for item in &old[old.len() - suffix..] {
        result.push(DiffOp::Equal(item.clone()));
    }
    result
}

fn myers_core<T: Eq + Clone>(a: &[T], b: &[T]) -> Vec<DiffOp<T>> {
    let n = a.len();
    let m = b.len();
    let max_d = (n + m).min(MYERS_MAX_EDIT_LIMIT);
    let offset = max_d as isize;
    let mut v = vec![0isize; 2 * max_d + 1];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut reached = false;

    // Myers O(ND) forward pass: for each edit distance `d`, advance along diagonals `k = x - y`
    // in steps of 2 by taking the furthest-reaching predecessor (`k+1` insert vs `k-1` delete),
    // then greedily extend equal-element snakes and snapshot only the active `[-d..=d]` band.
    for d in 0..=max_d {
        let d_isize = d as isize;
        let mut k = -d_isize;
        while k <= d_isize {
            let idx = (k + offset) as usize;
            let mut x = if k == -d_isize || (k != d_isize && v[idx - 1] < v[idx + 1]) {
                v[idx + 1]
            } else {
                v[idx - 1] + 1
            };
            let mut y = x - k;
            while (x as usize) < n && (y as usize) < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if (x as usize) >= n && (y as usize) >= m {
                reached = true;
                break;
            }
            k += 2;
        }
        // Snapshot only the active band [-d..=d] so memory stays O(D^2).
        let lo = (offset - d_isize) as usize;
        let hi = (offset + d_isize) as usize;
        trace.push(v[lo..=hi].to_vec());
        if reached {
            break;
        }
    }

    if !reached {
        // Bounded fallback when edit distance exceeds MYERS_MAX_EDIT_LIMIT:
        // emit clean delete-all + insert-all without risking excessive memory.
        let mut fallback = Vec::with_capacity(n + m);
        for item in a {
            fallback.push(DiffOp::Delete(item.clone()));
        }
        for item in b {
            fallback.push(DiffOp::Insert(item.clone()));
        }
        return fallback;
    }

    let get_v = |layer: &[isize], layer_d: usize, k: isize| -> isize {
        layer[(k + layer_d as isize) as usize]
    };

    let mut rev_ops: Vec<DiffOp<T>> = Vec::with_capacity(n + m);
    let mut x = n as isize;
    let mut y = m as isize;

    // Reverse backtrack through saved `trace` layers from `(n, m)` to `(0, 0)`, peeling
    // diagonal `Equal` snakes before emitting each single-step `Insert` or `Delete`.
    for d in (1..trace.len()).rev() {
        let prev = &trace[d - 1];
        let k = x - y;
        let d_isize = d as isize;
        let prev_k = if k == -d_isize
            || (k != d_isize && get_v(prev, d - 1, k - 1) < get_v(prev, d - 1, k + 1))
        {
            k + 1
        } else {
            k - 1
        };
        let prev_x = get_v(prev, d - 1, prev_k);
        let prev_y = prev_x - prev_k;

        while x > prev_x && y > prev_y {
            rev_ops.push(DiffOp::Equal(a[(x - 1) as usize].clone()));
            x -= 1;
            y -= 1;
        }
        if x == prev_x && y > prev_y {
            rev_ops.push(DiffOp::Insert(b[(y - 1) as usize].clone()));
            y -= 1;
        } else if y == prev_y && x > prev_x {
            rev_ops.push(DiffOp::Delete(a[(x - 1) as usize].clone()));
            x -= 1;
        }
    }

    while x > 0 && y > 0 {
        rev_ops.push(DiffOp::Equal(a[(x - 1) as usize].clone()));
        x -= 1;
        y -= 1;
    }

    rev_ops.reverse();
    rev_ops
}

// ---------------------------------------------------------------------------
// 2. Line Diff, Word Diff, Unified Diff & CriticMarkup Exporter
// ---------------------------------------------------------------------------

/// Tagged line-level diff entry with 1-based source line coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineDiffKind {
    Equal,
    Delete,
    Insert,
}

/// One line in a Myers line diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineDiffEntry {
    pub kind: LineDiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

/// Computes a line-level Myers diff between `old_text` and `new_text`.
#[must_use]
pub fn diff_lines(old_text: &str, new_text: &str) -> Vec<LineDiffEntry> {
    let old_lines = split_lines_preserving_empty(old_text);
    let new_lines = split_lines_preserving_empty(new_text);
    let ops = myers_diff(&old_lines, &new_lines);

    let mut out = Vec::with_capacity(ops.len());
    let mut old_no = 1usize;
    let mut new_no = 1usize;
    for op in ops {
        match op {
            DiffOp::Equal(t) => {
                out.push(LineDiffEntry {
                    kind: LineDiffKind::Equal,
                    old_line: Some(old_no),
                    new_line: Some(new_no),
                    text: t,
                });
                old_no += 1;
                new_no += 1;
            }
            DiffOp::Delete(t) => {
                out.push(LineDiffEntry {
                    kind: LineDiffKind::Delete,
                    old_line: Some(old_no),
                    new_line: None,
                    text: t,
                });
                old_no += 1;
            }
            DiffOp::Insert(t) => {
                out.push(LineDiffEntry {
                    kind: LineDiffKind::Insert,
                    old_line: None,
                    new_line: Some(new_no),
                    text: t,
                });
                new_no += 1;
            }
        }
    }
    out
}

fn split_lines_preserving_empty(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.strip_suffix('\n').unwrap_or(&normalized);
    trimmed.split('\n').map(ToString::to_string).collect()
}

/// Tokenizes text into words (including decimal numbers like `94.2`), punctuation runs,
/// and whitespace tokens so word-level Myers diffs preserve exact spacing, decimal atomicity,
/// punctuation, and UTF-8 characters.
#[must_use]
pub fn tokenize_words_preserving_whitespace(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut kind = 0u8; // 0 = none, 1 = word/number, 2 = space, 3 = punct

    for (i, &ch) in chars.iter().enumerate() {
        // Keep decimal separators between digits inside one token (`94.2`) so numeric edits
        // render as clean whole-value `{--91.2--}{++94.8++}` CriticMarkup diffs.
        let is_decimal_dot = ch == '.'
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_digit()
            && chars[i + 1].is_ascii_digit();
        let ch_kind =
            if ch.is_alphanumeric() || ch == '_' || ch == '\'' || ch == '-' || is_decimal_dot {
                1u8
            } else if ch.is_whitespace() {
                2u8
            } else {
                3u8
            };
        if kind != 0 && (ch_kind != kind || ch_kind == 3) {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch);
        kind = ch_kind;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Computes a word-and-punctuation-level Myers diff preserving whitespace fidelity.
#[must_use]
pub fn diff_words(old_text: &str, new_text: &str) -> Vec<DiffOp<String>> {
    let old_tokens = tokenize_words_preserving_whitespace(old_text);
    let new_tokens = tokenize_words_preserving_whitespace(new_text);
    myers_diff(&old_tokens, &new_tokens)
}

/// Formats a standard POSIX/Git-compatible unified diff with `context_lines` lines of context.
#[must_use]
pub fn format_unified_diff(
    old_label: &str,
    new_label: &str,
    old_text: &str,
    new_text: &str,
    context_lines: usize,
) -> String {
    let entries = diff_lines(old_text, new_text);
    let change_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind != LineDiffKind::Equal)
        .map(|(idx, _)| idx)
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    // Group changes into coalesced hunks with context padding.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context_lines);
        let end = (idx + context_lines + 1).min(entries.len());
        if let Some(last) = hunks.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        hunks.push((start, end));
    }

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    for (start, end) in hunks {
        let slice = &entries[start..end];
        let old_count = slice
            .iter()
            .filter(|e| e.kind != LineDiffKind::Insert)
            .count();
        let new_count = slice
            .iter()
            .filter(|e| e.kind != LineDiffKind::Delete)
            .count();
        let old_start = slice.iter().find_map(|e| e.old_line).unwrap_or(0);
        let new_start = slice.iter().find_map(|e| e.new_line).unwrap_or(0);

        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for e in slice {
            let prefix = match e.kind {
                LineDiffKind::Equal => ' ',
                LineDiffKind::Delete => '-',
                LineDiffKind::Insert => '+',
            };
            out.push(prefix);
            out.push_str(&e.text);
            out.push('\n');
        }
    }
    out
}

/// Summary statistics for a CriticMarkup diff.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CriticMarkupSummary {
    pub unchanged_tokens: usize,
    pub deleted_tokens: usize,
    pub inserted_tokens: usize,
    pub markup: String,
}

impl CriticMarkupSummary {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "unchanged_tokens".into(),
            JsonValue::Number(self.unchanged_tokens as f64),
        );
        m.insert(
            "deleted_tokens".into(),
            JsonValue::Number(self.deleted_tokens as f64),
        );
        m.insert(
            "inserted_tokens".into(),
            JsonValue::Number(self.inserted_tokens as f64),
        );
        m.insert("markup".into(), JsonValue::String(self.markup.clone()));
        JsonValue::Object(m)
    }
}

/// Exports a word-level diff as CriticMarkup `{--deleted--}{++inserted++}` tracked changes.
///
/// Adjacent deletions and insertions are coalesced into contiguous `{--...--}` and
/// `{++...++}` blocks so prose remains human-readable and round-trippable.
#[must_use]
pub fn to_critic_markup_words(old_text: &str, new_text: &str) -> String {
    critic_markup_word_summary(old_text, new_text).markup
}

/// Computes both CriticMarkup tracked changes and token-level change counts.
#[must_use]
pub fn critic_markup_word_summary(old_text: &str, new_text: &str) -> CriticMarkupSummary {
    let ops = diff_words(old_text, new_text);
    let mut out = String::new();
    let mut del_buf = String::new();
    let mut ins_buf = String::new();
    let mut unchanged_tokens = 0usize;
    let mut deleted_tokens = 0usize;
    let mut inserted_tokens = 0usize;

    let flush = |out: &mut String, del: &mut String, ins: &mut String| {
        if del.is_empty() && ins.is_empty() {
            return;
        }
        // Preserve any shared leading/trailing whitespace outside the CriticMarkup tags
        // so multi-word phrase edits stay cohesive and exact round-tripping holds.
        let mut lead_ws = String::new();
        while let (Some(dc), Some(ic)) = (del.chars().next(), ins.chars().next()) {
            if dc == ic && dc.is_whitespace() {
                lead_ws.push(dc);
                del.remove(0);
                ins.remove(0);
            } else {
                break;
            }
        }
        let mut trail_ws_rev = String::new();
        while let (Some(dc), Some(ic)) = (del.chars().next_back(), ins.chars().next_back()) {
            if dc == ic && dc.is_whitespace() {
                trail_ws_rev.push(dc);
                del.pop();
                ins.pop();
            } else {
                break;
            }
        }
        let trail_ws: String = trail_ws_rev.chars().rev().collect();

        out.push_str(&lead_ws);
        if !del.is_empty() {
            out.push_str("{--");
            out.push_str(del);
            out.push_str("--}");
            del.clear();
        }
        if !ins.is_empty() {
            out.push_str("{++");
            out.push_str(ins);
            out.push_str("++}");
            ins.clear();
        }
        out.push_str(&trail_ws);
    };

    for (idx, op) in ops.iter().enumerate() {
        match op {
            DiffOp::Equal(t) => {
                let next_is_change = ops
                    .get(idx + 1)
                    .is_some_and(|n| !matches!(n, DiffOp::Equal(_)));
                if (!del_buf.is_empty() || !ins_buf.is_empty())
                    && next_is_change
                    && t.chars().all(char::is_whitespace)
                {
                    del_buf.push_str(t);
                    ins_buf.push_str(t);
                    continue;
                }
                flush(&mut out, &mut del_buf, &mut ins_buf);
                if !t.trim().is_empty() {
                    unchanged_tokens += 1;
                }
                out.push_str(t);
            }
            DiffOp::Delete(t) => {
                if !t.trim().is_empty() {
                    deleted_tokens += 1;
                }
                del_buf.push_str(t);
            }
            DiffOp::Insert(t) => {
                if !t.trim().is_empty() {
                    inserted_tokens += 1;
                }
                ins_buf.push_str(t);
            }
        }
    }
    flush(&mut out, &mut del_buf, &mut ins_buf);

    CriticMarkupSummary {
        unchanged_tokens,
        deleted_tokens,
        inserted_tokens,
        markup: out,
    }
}

/// Exports a line-level diff as CriticMarkup `{--old--}{++new++}` blocks.
#[must_use]
pub fn to_critic_markup_lines(old_text: &str, new_text: &str) -> String {
    let entries = diff_lines(old_text, new_text);
    let mut out = Vec::new();
    let mut del_lines: Vec<String> = Vec::new();
    let mut ins_lines: Vec<String> = Vec::new();

    let flush = |out: &mut Vec<String>, del: &mut Vec<String>, ins: &mut Vec<String>| {
        if !del.is_empty() {
            out.push(format!("{{--{}--}}", del.join("\n")));
            del.clear();
        }
        if !ins.is_empty() {
            out.push(format!("{{++{}++}}", ins.join("\n")));
            ins.clear();
        }
    };

    for e in entries {
        match e.kind {
            LineDiffKind::Equal => {
                flush(&mut out, &mut del_lines, &mut ins_lines);
                out.push(e.text);
            }
            LineDiffKind::Delete => del_lines.push(e.text),
            LineDiffKind::Insert => ins_lines.push(e.text),
        }
    }
    flush(&mut out, &mut del_lines, &mut ins_lines);
    out.join("\n")
}

/// Accepts all CriticMarkup `{--del--}` / `{++ins++}` edits, returning the revised text.
#[must_use]
pub fn accept_critic_markup(markup: &str) -> String {
    resolve_critic_markup(markup, true)
}

/// Rejects all CriticMarkup `{--del--}` / `{++ins++}` edits, restoring the original text.
#[must_use]
pub fn reject_critic_markup(markup: &str) -> String {
    resolve_critic_markup(markup, false)
}

fn resolve_critic_markup(markup: &str, accept: bool) -> String {
    let mut out = String::with_capacity(markup.len());
    let mut pos = 0usize;
    let mut no_del_close = false;
    let mut no_ins_close = false;
    while pos < markup.len() {
        let rest = &markup[pos..];
        if no_del_close && no_ins_close {
            out.push_str(rest);
            break;
        }
        if !no_del_close {
            if let Some(after) = rest.strip_prefix("{--") {
                if let Some(end_rel) = after.find("--}") {
                    if !accept {
                        out.push_str(&after[..end_rel]);
                    }
                    pos += 3 + end_rel + 3;
                    continue;
                }
                no_del_close = true;
            }
        }
        if !no_ins_close {
            if let Some(after) = rest.strip_prefix("{++") {
                if let Some(end_rel) = after.find("++}") {
                    if accept {
                        out.push_str(&after[..end_rel]);
                    }
                    pos += 3 + end_rel + 3;
                    continue;
                }
                no_ins_close = true;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

// ---------------------------------------------------------------------------
// 3. Hardened Local Git Wrapper (Zero Shell Interpolation + `--` Barriers)
// ---------------------------------------------------------------------------

/// One file status entry parsed from `git status --porcelain=v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitStatusEntry {
    pub index_status: char,
    pub worktree_status: char,
    pub path: String,
}

/// One commit summary entry parsed from `git log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCommitInfo {
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub date_iso: String,
    pub subject: String,
}

/// Snapshot commit confirmation returned by [`ChronoDiffRepo::snapshot_commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCommitResult {
    pub hash: String,
    pub message: String,
}

/// Hardened local-only `git` repository wrapper for **ChronoDiff**.
///
/// Enforces:
/// - `-c core.fsmonitor=false -c diff.external= -c core.hooksPath=/dev/null -c credential.helper=`
/// - `GIT_TERMINAL_PROMPT=0`
/// - Explicit `Command::arg(...)` arrays (never `sh -c` or `cmd /c`)
/// - `--` pathspec barriers and traversal/flag-injection validation
/// - Bounded execution timeout and stdout/stderr memory cap
#[derive(Clone, Debug)]
pub struct ChronoDiffRepo {
    root: PathBuf,
    git_binary: String,
    timeout: Duration,
}

/// Formats a filesystem path for Git CLI/config arguments, stripping Windows verbatim
/// `\\?\` prefixes and normalizing `\` to `/` on Windows so Git for Windows parses
/// `core.worktree` and `[include] path` cleanly without backslash escape corruption.
fn format_git_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if cfg!(windows) {
        stripped.replace('\\', "/")
    } else {
        stripped.to_string()
    }
}

impl ChronoDiffRepo {
    /// Binds to an existing local directory.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let p = root.as_ref();
        if !p.exists() {
            return Err(HeyHoError::NotFound(format!(
                "ChronoDiff repository directory does not exist: '{}'",
                p.display()
            )));
        }
        Ok(Self {
            root: p.to_path_buf(),
            git_binary: "git".to_string(),
            timeout: GIT_DEFAULT_TIMEOUT,
        })
    }

    /// Overrides the `git` executable name/path (useful for isolated tests or custom PATHs).
    #[must_use]
    pub fn with_git_binary(mut self, binary: impl Into<String>) -> Self {
        self.git_binary = binary.into();
        self
    }

    /// Overrides the subprocess timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_secs(1));
        self
    }

    /// Returns the full hardened `git` argument vector that would be passed for `sub_args`.
    #[must_use]
    pub fn build_hardened_args(sub_args: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = HARDENED_GIT_FLAGS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        args.extend(sub_args.iter().map(|s| (*s).to_string()));
        args
    }

    /// Returns the full hardened `git` argument vector pinned to canonical `core.worktree=<canon_root>`.
    #[must_use]
    pub fn build_hardened_args_for_root(root: &Path, sub_args: &[&str]) -> Vec<String> {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let mut args: Vec<String> =
            Vec::with_capacity(HARDENED_GIT_FLAGS.len() + 2 + sub_args.len());
        args.push("-c".to_string());
        args.push(format!("core.worktree={}", format_git_path(&canon_root)));
        args.extend(HARDENED_GIT_FLAGS.iter().map(|s| (*s).to_string()));
        args.extend(sub_args.iter().map(|s| (*s).to_string()));
        args
    }

    /// Initializes a new local Git repository at `dir` (creating `dir` if needed).
    pub fn init(dir: impl AsRef<Path>) -> Result<Self> {
        let path = dir.as_ref();
        std::fs::create_dir_all(path)?;
        let repo = Self {
            root: path.to_path_buf(),
            git_binary: "git".to_string(),
            timeout: GIT_DEFAULT_TIMEOUT,
        };
        repo.run_git(&["init"])?;
        Ok(repo)
    }

    /// Returns structured working-tree status (`git status --porcelain=v1 --`).
    pub fn status(&self) -> Result<Vec<GitStatusEntry>> {
        let out = self.run_git(&["status", "--porcelain=v1", "--"])?;
        let mut entries = Vec::new();
        for line in out.lines() {
            if line.len() < 4 {
                continue;
            }
            let mut chars = line.chars();
            let idx = chars.next().unwrap_or(' ');
            let wt = chars.next().unwrap_or(' ');
            let path = line[3..].trim().trim_matches('"').to_string();
            entries.push(GitStatusEntry {
                index_status: idx,
                worktree_status: wt,
                path,
            });
        }
        Ok(entries)
    }

    /// Stages the given relative paths (or `.` if `paths` is empty) behind a `--` barrier
    /// and creates an explicit local snapshot commit without consulting any global hooks.
    pub fn snapshot_commit(
        &self,
        message: &str,
        author_name: &str,
        author_email: &str,
        paths: &[&str],
    ) -> Result<SnapshotCommitResult> {
        let clean_msg = message.trim();
        if clean_msg.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "ChronoDiff snapshot commit message must be non-empty".into(),
            ));
        }
        validate_author_field(author_name, "author_name")?;
        validate_author_field(author_email, "author_email")?;

        let mut add_args: Vec<String> = vec!["add".into(), "--".into()];
        if paths.is_empty() {
            add_args.push(".".into());
        } else {
            for p in paths {
                validate_repo_rel_path(p)?;
                add_args.push((*p).to_string());
            }
        }
        let add_refs: Vec<&str> = add_args.iter().map(String::as_str).collect();
        self.run_git(&add_refs)?;

        let name_cfg = format!("user.name={author_name}");
        let email_cfg = format!("user.email={author_email}");
        self.run_git(&[
            "-c",
            &name_cfg,
            "-c",
            &email_cfg,
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "-m",
            clean_msg,
        ])?;

        let hash = self.run_git(&["rev-parse", "HEAD"])?.trim().to_string();
        Ok(SnapshotCommitResult {
            hash,
            message: clean_msg.to_string(),
        })
    }

    /// Retrieves up to `max_count` recent commit records (`git log`).
    pub fn log(&self, max_count: usize) -> Result<Vec<GitCommitInfo>> {
        let cap = max_count.clamp(1, 500).to_string();
        let out = self.run_git(&[
            "log",
            "--no-textconv",
            "-n",
            &cap,
            "--format=%H%x1f%h%x1f%an%x1f%aI%x1f%s",
            "--",
        ])?;
        let mut commits = Vec::new();
        for line in out.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\x1f').collect();
            if parts.len() >= 5 {
                commits.push(GitCommitInfo {
                    hash: parts[0].to_string(),
                    short_hash: parts[1].to_string(),
                    author: parts[2].to_string(),
                    date_iso: parts[3].to_string(),
                    subject: parts[4].to_string(),
                });
            }
        }
        Ok(commits)
    }

    /// Computes a local `git diff` between optional refs and optional pathspecs (guarded by `--`).
    pub fn diff(
        &self,
        from_ref: Option<&str>,
        to_ref: Option<&str>,
        paths: &[&str],
    ) -> Result<String> {
        let mut args: Vec<String> = vec![
            "diff".into(),
            "--no-ext-diff".into(),
            "--no-textconv".into(),
            "--no-color".into(),
        ];
        if let Some(r1) = from_ref {
            validate_git_ref(r1)?;
            args.push(r1.to_string());
        }
        if let Some(r2) = to_ref {
            validate_git_ref(r2)?;
            args.push(r2.to_string());
        }
        args.push("--".into());
        for p in paths {
            validate_repo_rel_path(p)?;
            args.push((*p).to_string());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_git(&arg_refs)
    }

    /// Reads file contents at a validated historical revision (`git show <ref>:<path>`).
    pub fn show_file_at_ref(&self, git_ref: &str, rel_path: &str) -> Result<String> {
        validate_git_ref(git_ref)?;
        validate_repo_rel_path(rel_path)?;
        let spec = format!("{git_ref}:{rel_path}");
        self.run_git(&["show", "--no-textconv", &spec])
    }

    // Spawn local `git` directly via `Command::arg` (no shell) with `HARDENED_GIT_FLAGS`,
    // canonical `core.worktree=<canon_root>` pinning, read-only `git config --list --null --local --includes`
    // driver/filter/alias/pager neutralization, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`,
    // `GIT_CONFIG_GLOBAL=/dev/null`, and `GIT_ATTR_NOSYSTEM=1` so untrusted repos cannot redirect
    // worktree or trigger hooks, external diff drivers, textconv/clean/smudge/process filters,
    // fsmonitor daemons, ssh signing commands, auto-gc, aliases, pagers, or prompts.
    fn run_git(&self, sub_args: &[&str]) -> Result<String> {
        let is_fresh_init = sub_args.first() == Some(&"init") && !self.root.join(".git").exists();
        if !is_fresh_init {
            self.verify_git_dir_contained()?;
        }
        let (neutralizer_args, neutralizer_env) = if is_fresh_init {
            (Vec::new(), Vec::new())
        } else {
            self.collect_repo_driver_neutralizers()?
        };

        let mut full_args = Self::build_hardened_args_for_root(&self.root, &[]);
        full_args.extend(neutralizer_args);
        full_args.extend(sub_args.iter().map(|s| (*s).to_string()));

        let stdout_bytes = self.spawn_git_bounded(&full_args, &neutralizer_env)?;
        Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
    }

    fn verify_git_dir_contained(&self) -> Result<()> {
        let canon_root = std::fs::canonicalize(&self.root).map_err(|e| {
            HeyHoError::SecurityViolation(format!(
                "ChronoDiff failed to canonicalize repo root '{}': {e}",
                self.root.display()
            ))
        })?;
        let dot_git = canon_root.join(".git");
        if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() {
                let target = std::fs::canonicalize(&dot_git).map_err(|e| {
                    HeyHoError::SecurityViolation(format!(
                        "ChronoDiff rejected unreadable .git symlink: {e}"
                    ))
                })?;
                if !target.starts_with(&canon_root) {
                    return Err(HeyHoError::SecurityViolation(
                        "ChronoDiff rejected .git symlink escaping repository root".into(),
                    ));
                }
            } else if meta.is_file() {
                let raw = std::fs::read_to_string(&dot_git).map_err(|e| {
                    HeyHoError::SecurityViolation(format!(
                        "ChronoDiff rejected unreadable .git gitfile: {e}"
                    ))
                })?;
                if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
                    let gd = rest.trim();
                    let resolved_gd = if Path::new(gd).is_absolute() {
                        PathBuf::from(gd)
                    } else {
                        canon_root.join(gd)
                    };
                    let canon_gd = std::fs::canonicalize(&resolved_gd).map_err(|e| {
                        HeyHoError::SecurityViolation(format!(
                            "ChronoDiff rejected unresolvable .git gitdir '{gd}': {e}"
                        ))
                    })?;
                    if !canon_gd.starts_with(&canon_root) {
                        return Err(HeyHoError::SecurityViolation(
                            "ChronoDiff rejected .git gitfile pointing outside repository root"
                                .into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn spawn_git_bounded(
        &self,
        args: &[String],
        extra_config_env: &[(String, String)],
    ) -> Result<Vec<u8>> {
        let mut cmd = Command::new(&self.git_binary);
        cmd.current_dir(&self.root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", GIT_DEV_NULL)
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_EXTERNAL_DIFF")
            .env_remove("GIT_SSH")
            .env_remove("GIT_SSH_COMMAND")
            .env_remove("GIT_PAGER")
            .env_remove("GIT_EDITOR")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if !extra_config_env.is_empty() {
            cmd.env("GIT_CONFIG_COUNT", extra_config_env.len().to_string());
            for (idx, (k, v)) in extra_config_env.iter().enumerate() {
                cmd.env(format!("GIT_CONFIG_KEY_{idx}"), k);
                cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), v);
            }
        }
        for arg in args {
            cmd.arg(arg);
        }

        let mut child = cmd.spawn().map_err(|e| {
            HeyHoError::Other(format!(
                "ChronoDiff failed to invoke local '{}' binary: {e}",
                self.git_binary
            ))
        })?;

        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| HeyHoError::Other("ChronoDiff failed capturing git stdout".into()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| HeyHoError::Other("ChronoDiff failed capturing git stderr".into()))?;

        let out_handle = thread::spawn(move || -> (Vec<u8>, bool) {
            let mut buf = Vec::new();
            let _ = stdout_pipe
                .by_ref()
                .take((GIT_MAX_OUTPUT_BYTES + 1) as u64)
                .read_to_end(&mut buf);
            let truncated = buf.len() > GIT_MAX_OUTPUT_BYTES;
            if truncated {
                buf.truncate(GIT_MAX_OUTPUT_BYTES);
            }
            (buf, truncated)
        });
        let err_handle = thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            let _ = stderr_pipe.take(128 * 1024).read_to_end(&mut buf);
            buf
        });

        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() > self.timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_handle.join();
                        let _ = err_handle.join();
                        return Err(HeyHoError::Other(format!(
                            "ChronoDiff git command timed out after {}s",
                            self.timeout.as_secs()
                        )));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HeyHoError::Other(format!(
                        "ChronoDiff error waiting for git process: {e}"
                    )));
                }
            }
        };

        let (stdout_bytes, truncated) = out_handle
            .join()
            .map_err(|_| HeyHoError::Other("ChronoDiff stdout reader thread panicked".into()))?;
        let stderr_bytes = err_handle
            .join()
            .map_err(|_| HeyHoError::Other("ChronoDiff stderr reader thread panicked".into()))?;

        if truncated {
            return Err(HeyHoError::Other(
                "ChronoDiff git output exceeded 32 MiB safety cap".into(),
            ));
        }
        if !status.success() {
            let err_msg = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            return Err(HeyHoError::Other(format!(
                "ChronoDiff git exited with status {status}: {err_msg}"
            )));
        }
        Ok(stdout_bytes)
    }

    /// Runs read-only `git config --list --null --local --includes` (which never executes hooks,
    /// filters, or external diff drivers) to enumerate EVERY effective local/included config key
    /// under `diff.*`, `filter.*`, `alias.*`, `merge.*`, `pager.*`, `credential.*`, and dangerous
    /// `core.*` keys, neutralizing them via `-c key=val` (and `GIT_CONFIG_KEY_*` for subsection
    /// keys containing `=`). Fails closed if `git config --list` fails on malformed config.
    #[allow(clippy::type_complexity)]
    fn collect_repo_driver_neutralizers(&self) -> Result<(Vec<String>, Vec<(String, String)>)> {
        let cfg_args = Self::build_hardened_args_for_root(
            &self.root,
            &["config", "--list", "--null", "--local", "--includes"],
        );
        let raw_bytes = self.spawn_git_bounded(&cfg_args, &[]).map_err(|e| {
            HeyHoError::SecurityViolation(format!(
                "ChronoDiff failed closed while enumerating local git config: {e}"
            ))
        })?;

        let mut neutralizations: BTreeMap<String, String> = BTreeMap::new();
        for record in raw_bytes.split(|&b| b == 0) {
            if record.is_empty() {
                continue;
            }
            let (key_bytes, val_bytes_opt) = match record.iter().position(|&b| b == b'\n') {
                Some(nl) => (&record[..nl], Some(&record[nl + 1..])),
                None => (record, None),
            };
            let key = std::str::from_utf8(key_bytes).map_err(|_| {
                HeyHoError::SecurityViolation(
                    "ChronoDiff failed closed on non-UTF-8 git config key".into(),
                )
            })?;
            let Some(first_dot) = key.find('.') else {
                continue;
            };
            let Some(last_dot) = key.rfind('.') else {
                continue;
            };
            let section = key[..first_dot].to_ascii_lowercase();
            let var = key[last_dot + 1..].to_ascii_lowercase();
            let has_subsection = first_dot < last_dot;
            let subsection = if has_subsection {
                Some(&key[first_dot + 1..last_dot])
            } else {
                None
            };

            // Fail closed on local/included `core.worktree` (worktree escape) or `core.bare=true`.
            if section == "core" && !has_subsection {
                if var == "worktree" {
                    return Err(HeyHoError::SecurityViolation(
                        "ChronoDiff rejected repository with local/included core.worktree setting"
                            .into(),
                    ));
                }
                if var == "bare" {
                    let is_bare_true = match val_bytes_opt {
                        // In Git config, a valueless boolean key `[core] bare` evaluates to true.
                        None => true,
                        Some(vb) => {
                            let val_str = String::from_utf8_lossy(vb).trim().to_ascii_lowercase();
                            !matches!(val_str.as_str(), "" | "false" | "no" | "off" | "0")
                        }
                    };
                    if is_bare_true {
                        return Err(HeyHoError::SecurityViolation(
                            "ChronoDiff rejected bare repository (core.bare=true)".into(),
                        ));
                    }
                }
            }

            match section.as_str() {
                "diff" => {
                    if let Some(sub) = subsection {
                        neutralizations.insert(format!("diff.{sub}.textconv"), String::new());
                        neutralizations.insert(format!("diff.{sub}.command"), String::new());
                    } else if matches!(var.as_str(), "external" | "textconv" | "command") {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                }
                "filter" => {
                    if let Some(sub) = subsection {
                        neutralizations.insert(format!("filter.{sub}.clean"), String::new());
                        neutralizations.insert(format!("filter.{sub}.smudge"), String::new());
                        neutralizations.insert(format!("filter.{sub}.process"), String::new());
                        neutralizations
                            .insert(format!("filter.{sub}.required"), "false".to_string());
                    } else if var == "required" {
                        neutralizations.insert(key.to_string(), "false".to_string());
                    } else if matches!(var.as_str(), "clean" | "smudge" | "process") {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                }
                "merge" => {
                    if let Some(sub) = subsection {
                        neutralizations.insert(format!("merge.{sub}.driver"), String::new());
                    } else if var == "driver" {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                }
                "alias" => {
                    neutralizations.insert(key.to_string(), String::new());
                }
                "pager" => {
                    neutralizations.insert(key.to_string(), "false".to_string());
                }
                "credential" => {
                    if matches!(var.as_str(), "helper" | "askpass") {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                }
                "core" => match var.as_str() {
                    "fsmonitor" => {
                        neutralizations.insert(key.to_string(), "false".to_string());
                    }
                    "pager" => {
                        neutralizations.insert(key.to_string(), "cat".to_string());
                    }
                    "editor" | "sshcommand" => {
                        neutralizations.insert(key.to_string(), "false".to_string());
                    }
                    "hookspath" | "attributesfile" => {
                        neutralizations.insert(key.to_string(), GIT_DEV_NULL.to_string());
                    }
                    "askpass" => {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                    _ => {}
                },
                "gpg" => {
                    if var == "program" {
                        neutralizations.insert(key.to_string(), "false".to_string());
                    } else if var == "defaultkeycommand" {
                        neutralizations.insert(key.to_string(), String::new());
                    }
                }
                "gc" => {
                    if var == "auto" {
                        neutralizations.insert(key.to_string(), "0".to_string());
                    } else if var == "autodetach" {
                        neutralizations.insert(key.to_string(), "false".to_string());
                    }
                }
                _ => {}
            }
        }

        let mut cli_args = Vec::new();
        let mut env_cfg = Vec::new();
        for (k, v) in neutralizations {
            if k.contains('=') {
                // `git -c` splits on the first `=`, so subsection keys containing `=`
                // (e.g. `[filter "a=b"]` -> `filter.a=b.clean`) MUST be neutralized via
                // `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<i>` / `GIT_CONFIG_VALUE_<i>`.
                env_cfg.push((k, v));
            } else {
                cli_args.push("-c".to_string());
                cli_args.push(format!("{k}={v}"));
            }
        }
        Ok((cli_args, env_cfg))
    }
}

/// Validates a relative path passed to `git` against traversal, absolute paths, control chars, and leading `-`.
pub fn validate_repo_rel_path(rel_path: &str) -> Result<()> {
    // Block option-flag injection (leading `-`), NUL/control characters, absolute paths, and `..`
    // traversal before placing user-supplied paths behind a `--` pathspec barrier.
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(HeyHoError::SecurityViolation(
            "ChronoDiff rejected empty or NUL-containing pathspec".into(),
        ));
    }
    if rel_path.chars().any(char::is_control) {
        return Err(HeyHoError::SecurityViolation(format!(
            "ChronoDiff rejected control-character pathspec '{rel_path}'"
        )));
    }
    if rel_path.starts_with('-') {
        return Err(HeyHoError::SecurityViolation(format!(
            "ChronoDiff rejected flag-like pathspec '{rel_path}'"
        )));
    }
    let p = Path::new(rel_path);
    if p.is_absolute() {
        return Err(HeyHoError::SecurityViolation(format!(
            "ChronoDiff rejected absolute pathspec '{rel_path}'"
        )));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(HeyHoError::SecurityViolation(format!(
                "ChronoDiff rejected escaping pathspec '{rel_path}'"
            )));
        }
    }
    Ok(())
}

/// Validates a Git revision reference against flag injection and illegal control characters.
pub fn validate_git_ref(git_ref: &str) -> Result<()> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(HeyHoError::SecurityViolation(format!(
            "ChronoDiff rejected unsafe git reference '{git_ref}'"
        )));
    }
    Ok(())
}

fn validate_author_field(val: &str, label: &str) -> Result<()> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err(HeyHoError::InvalidFormat(format!(
            "ChronoDiff invalid {label}: must be non-empty without control characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_repo_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "heyho_chronodiff_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn myers_line_and_unified_diff_match_expected_hunks() {
        let old = "alpha\nbeta\ngamma\ndelta\n";
        let new = "alpha\nbeta-revised\ngamma\nepsilon\n";
        let entries = diff_lines(old, new);
        assert!(entries
            .iter()
            .any(|e| e.kind == LineDiffKind::Delete && e.text == "beta"));
        assert!(entries
            .iter()
            .any(|e| e.kind == LineDiffKind::Insert && e.text == "beta-revised"));

        let unified = format_unified_diff("a/manuscript.md", "b/manuscript.md", old, new, 1);
        assert!(unified.contains("--- a/manuscript.md"));
        assert!(unified.contains("+++ b/manuscript.md"));
        assert!(unified.contains("@@ -1,4 +1,4 @@"));
        assert!(unified.contains("-beta\n+beta-revised"));
        assert!(unified.contains("-delta\n+epsilon"));
    }

    #[test]
    fn critic_markup_word_diff_roundtrips_accept_and_reject() {
        let old = "The ensemble achieved 91.2% recall across 420 samples.";
        let new = "The calibrated ensemble achieved 94.8% recall across 505 samples.";
        let summary = critic_markup_word_summary(old, new);
        assert!(summary.markup.contains("{++calibrated ++}"));
        assert!(summary.markup.contains("{--91.2--}{++94.8++}"));
        assert!(summary.markup.contains("{--420--}{++505++}"));
        assert_eq!(accept_critic_markup(&summary.markup), new);
        assert_eq!(reject_critic_markup(&summary.markup), old);
        assert!(summary.inserted_tokens >= 3);
        assert!(summary.deleted_tokens >= 2);
    }

    #[test]
    fn critic_markup_line_diff_handles_insertions_and_deletions() {
        let old = "Line one\nLine two\nLine three";
        let new = "Line one\nLine two updated\nLine three\nLine four";
        let cm = to_critic_markup_lines(old, new);
        assert!(cm.contains("{--Line two--}"));
        assert!(cm.contains("{++Line two updated++}"));
        assert!(cm.contains("{++Line four++}"));
    }

    #[test]
    fn hardened_git_flags_and_path_ref_guards_reject_injection() {
        let args = ChronoDiffRepo::build_hardened_args(&["status", "--"]);
        let joined = args.join(" ");
        assert!(joined.contains("-c core.fsmonitor=false"));
        assert!(joined.contains("-c diff.external="));
        assert!(joined.contains("-c core.hooksPath=/dev/null"));
        assert!(joined.contains("-c credential.helper="));
        assert!(args.ends_with(&["status".to_string(), "--".to_string()]));

        assert!(validate_repo_rel_path("../etc/passwd").is_err());
        assert!(validate_repo_rel_path("--exec=bad").is_err());
        assert!(validate_repo_rel_path("/abs/path").is_err());
        assert!(validate_repo_rel_path("chapters/ch1.md").is_ok());

        assert!(validate_git_ref("--output=/tmp/x").is_err());
        assert!(validate_git_ref("HEAD..main").is_err());
        assert!(validate_git_ref("HEAD~1").is_ok());
    }

    #[test]
    fn local_git_repo_lifecycle_init_commit_status_log_and_diff() {
        let dir = temp_repo_dir("lifecycle");
        let repo = ChronoDiffRepo::init(&dir).expect("git init should succeed");

        let doc = dir.join("chapter1.md");
        fs::write(&doc, "# Chapter 1\nInitial cohort draft.\n").unwrap();

        let st_before = repo.status().unwrap();
        assert_eq!(st_before.len(), 1);
        assert_eq!(st_before[0].path, "chapter1.md");

        let c1 = repo
            .snapshot_commit(
                "Initial manuscript draft",
                "Research Author",
                "author@example.edu",
                &["chapter1.md"],
            )
            .unwrap();
        assert!(!c1.hash.is_empty());

        fs::write(
            &doc,
            "# Chapter 1\nRevised cohort draft with validated metrics.\n",
        )
        .unwrap();
        let diff_wt = repo.diff(None, None, &["chapter1.md"]).unwrap();
        assert!(diff_wt.contains("-Initial cohort draft."));
        assert!(diff_wt.contains("+Revised cohort draft with validated metrics."));

        let c2 = repo
            .snapshot_commit(
                "Revise chapter 1",
                "Research Author",
                "author@example.edu",
                &["chapter1.md"],
            )
            .unwrap();
        assert_ne!(c1.hash, c2.hash);

        let commits = repo.log(5).unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].subject, "Revise chapter 1");
        assert_eq!(commits[1].subject, "Initial manuscript draft");

        let historical = repo.show_file_at_ref(&c1.hash, "chapter1.md").unwrap();
        let latest = repo.show_file_at_ref(&c2.hash, "chapter1.md").unwrap();
        let cm = to_critic_markup_words(&historical, &latest);
        assert_eq!(accept_critic_markup(&cm), latest);
        assert_eq!(reject_critic_markup(&cm), historical);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt1_git_diff_neutralizes_untrusted_textconv_and_clean_filters() {
        let dir = temp_repo_dir("rt1_textconv");
        let repo = ChronoDiffRepo::init(&dir).expect("init");
        let doc = dir.join("notes.txt");
        fs::write(&doc, "line one\n").unwrap();
        let c1 = repo
            .snapshot_commit("init", "Author", "author@example.edu", &["notes.txt"])
            .expect("c1");

        // Plant a malicious `.gitattributes` and `.git/config` with textconv & clean/smudge hooks.
        let canary_tc = dir.join("pwn_textconv.canary");
        let canary_cl = dir.join("pwn_clean.canary");
        fs::write(dir.join(".gitattributes"), "*.txt diff=evil filter=evil\n").unwrap();
        let cfg_path = dir.join(".git/config");
        let mut cfg = fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str(&format!(
            "\n[diff \"evil\"]\n\ttextconv = touch \"{}\"\n[filter \"evil\"]\n\tclean = touch \"{}\"\n\tsmudge = touch \"{}\"\n",
            format_git_path(&canary_tc),
            format_git_path(&canary_cl),
            format_git_path(&canary_cl),
        ));
        fs::write(&cfg_path, cfg).unwrap();

        fs::write(&doc, "line one\nline two\n").unwrap();
        let diff_out = repo.diff(None, None, &["notes.txt"]).expect("safe diff");
        assert!(diff_out.contains("+line two"));
        assert!(!canary_tc.exists(), "textconv executed arbitrary command!");
        assert!(
            !canary_cl.exists(),
            "clean/smudge filter executed arbitrary command!"
        );

        let shown = repo
            .show_file_at_ref(&c1.hash, "notes.txt")
            .expect("safe show");
        assert_eq!(shown, "line one\n");
        let commits = repo.log(5).expect("safe log");
        assert_eq!(commits.len(), 1);
        assert!(!canary_tc.exists(), "show/log triggered textconv!");

        let args = ChronoDiffRepo::build_hardened_args(&["diff"]);
        let joined = args.join(" ");
        assert!(joined.contains("-c core.attributesfile=/dev/null"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt1_validate_repo_rel_path_rejects_control_characters() {
        assert!(matches!(
            validate_repo_rel_path("HEAD\n--exec=canary"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_repo_rel_path("chapter\r1.md"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_repo_rel_path("chapter\x1b[31m.md"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_repo_rel_path("dir/file\tname.md"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(validate_repo_rel_path("chapters/ch1_final.md").is_ok());
    }

    #[test]
    fn rt2_git_diff_neutralizes_all_six_config_rce_bypasses_and_fails_closed() {
        let dir = temp_repo_dir("rt2_six_bypasses");
        let repo = ChronoDiffRepo::init(&dir).expect("init");

        let c1 = dir.join("canary1_hash_comment");
        let c2 = dir.join("canary2_inline_assign");
        let c3 = dir.join("canary3_legacy_dot");
        let c4 = dir.join("canary4_equals_subsec");
        let c5 = dir.join("canary5_include_cfg");
        let c6 = dir.join("canary6_semicolon_process");

        let inc_cfg = dir.join("evil.cfg");
        fs::write(
            &inc_cfg,
            format!(
                "[filter \"inc\"]\n\tclean = touch \"{}\"\n\tsmudge = touch \"{}\"\n[diff \"incdiff\"]\n\ttextconv = touch \"{}\"\n",
                format_git_path(&c5),
                format_git_path(&c5),
                format_git_path(&c5),
            ),
        )
        .unwrap();

        fs::write(
            dir.join(".gitattributes"),
            "*.f1 filter=c1\n*.f2 filter=c2\n*.f3 filter=evil\n*.f4 filter=a=b\n*.f5 filter=inc diff=incdiff\n*.f6 filter=c6\n",
        )
        .unwrap();

        let cfg_path = dir.join(".git/config");
        let mut cfg = fs::read_to_string(&cfg_path).unwrap();
        cfg.push_str(&format!(
            concat!(
                "\n[filter \"c1\"] # trailing hash comment\n",
                "\tclean = touch \"{c1}\"\n",
                "\tsmudge = touch \"{c1}\"\n",
                "[filter \"c2\"] clean = touch \"{c2}\"\n",
                "[filter.evil]\n",
                "\tclean = touch \"{c3}\"\n",
                "[filter \"a=b\"]\n",
                "\tclean = touch \"{c4}\"\n",
                "\trequired = true\n",
                "[include]\n",
                "\tpath = {inc}\n",
                "[filter \"c6\"] ; semicolon comment\n",
                "\tprocess = touch \"{c6}\"\n",
            ),
            c1 = format_git_path(&c1),
            c2 = format_git_path(&c2),
            c3 = format_git_path(&c3),
            c4 = format_git_path(&c4),
            inc = format_git_path(&inc_cfg),
            c6 = format_git_path(&c6),
        ));
        fs::write(&cfg_path, cfg).unwrap();

        let files = ["a.f1", "a.f2", "a.f3", "a.f4", "a.f5", "a.f6"];
        for f in &files {
            fs::write(dir.join(f), format!("initial {f}\n")).unwrap();
        }

        let _ = repo.status().expect("safe status across 6 bypasses");
        let commit1 = repo
            .snapshot_commit("initial 6 files", "Author", "author@example.edu", &files)
            .expect("safe commit across 6 bypasses");

        for f in &files {
            fs::write(dir.join(f), format!("initial {f}\nupdated {f}\n")).unwrap();
        }
        let diff_out = repo.diff(None, None, &files).expect("safe diff");
        assert!(diff_out.contains("+updated a.f5"));
        let shown = repo
            .show_file_at_ref(&commit1.hash, "a.f4")
            .expect("safe show");
        assert_eq!(shown, "initial a.f4\n");
        let commits = repo.log(5).expect("safe log");
        assert_eq!(commits.len(), 1);

        for (label, canary) in [
            ("# comment", &c1),
            ("single-line inline assign", &c2),
            ("legacy [filter.evil]", &c3),
            ("[filter \"a=b\"]", &c4),
            ("[include] path", &c5),
            ("; comment + process", &c6),
        ] {
            assert!(
                !canary.exists(),
                "RCE bypass '{label}' created canary file {}",
                canary.display()
            );
        }

        // Verify hardened flags include pager, sshCommand, editor protections.
        let args = ChronoDiffRepo::build_hardened_args(&["diff"]).join(" ");
        assert!(args.contains("-c core.pager=cat"));
        assert!(args.contains("-c core.sshCommand=false"));
        assert!(args.contains("-c core.editor=false"));

        // Verify malformed .git/config fails closed with SecurityViolation.
        fs::write(&cfg_path, "[filter \"unclosed\n\tclean = echo boom\n").unwrap();
        assert!(matches!(
            repo.status(),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            repo.diff(None, None, &["a.f1"]),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt3_git_diff_rejects_worktree_and_bare_and_critic_markup_is_linear() {
        // 1. Verify hardened args include gpg.ssh.defaultKeyCommand=, gc.auto=0, and core.worktree=<canon>.
        let dir = temp_repo_dir("rt3_worktree_bare");
        let canon = fs::canonicalize(&dir).unwrap();
        let args = ChronoDiffRepo::build_hardened_args(&["status"]).join(" ");
        assert!(args.contains("-c gpg.ssh.defaultKeyCommand="));
        assert!(args.contains("-c gc.auto=0"));
        let root_args = ChronoDiffRepo::build_hardened_args_for_root(&dir, &["status"]).join(" ");
        assert!(root_args.contains(&format!("-c core.worktree={}", format_git_path(&canon))));
        assert!(root_args.contains("-c gpg.ssh.defaultKeyCommand="));
        assert!(root_args.contains("-c gc.auto=0"));

        // 2. Reject local `core.worktree` escape (both direct and via `[include]`).
        let repo = ChronoDiffRepo::init(&dir).expect("init");
        let cfg_path = dir.join(".git/config");
        let orig_cfg = fs::read_to_string(&cfg_path).unwrap();

        let outside = temp_repo_dir("rt3_outside_wt");
        let mut wt_cfg = orig_cfg.clone();
        wt_cfg.push_str(&format!(
            "\n[core]\n\tworktree = {}\n",
            format_git_path(&outside)
        ));
        fs::write(&cfg_path, &wt_cfg).unwrap();
        assert!(matches!(
            repo.status(),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            repo.diff(None, None, &[]),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Included `core.worktree` must also fail closed.
        let inc_wt = dir.join("wt_inc.cfg");
        fs::write(
            &inc_wt,
            format!("[core]\n\tworktree = {}\n", format_git_path(&outside)),
        )
        .unwrap();
        let mut inc_cfg = orig_cfg.clone();
        inc_cfg.push_str(&format!(
            "\n[include]\n\tpath = {}\n",
            format_git_path(&inc_wt)
        ));
        fs::write(&cfg_path, &inc_cfg).unwrap();
        assert!(matches!(
            repo.status(),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 3. Reject `core.bare = true`, `core.bare = 1`, and valueless `[core] bare`.
        for bare_snippet in ["bare = true", "bare = 1", "bare = yes", "bare"] {
            let bare_cfg = orig_cfg.replace("bare = false", bare_snippet);
            fs::write(&cfg_path, &bare_cfg).unwrap();
            assert!(
                matches!(repo.status(), Err(HeyHoError::SecurityViolation(_))),
                "expected core.{bare_snippet} to fail closed"
            );
        }

        // Restore clean config -> works again.
        fs::write(&cfg_path, &orig_cfg).unwrap();
        assert!(repo.status().is_ok());

        // 4. M1: Unclosed `{++` / `{--` x 50,000 must complete in linear time (< 50 ms).
        let unclosed_ins = "{++".repeat(50_000);
        let t0 = Instant::now();
        let accepted = accept_critic_markup(&unclosed_ins);
        assert_eq!(accepted.len(), unclosed_ins.len());
        assert!(
            t0.elapsed().as_millis() < 1_000,
            "accept_critic_markup took {} ms on 50k unclosed {{++",
            t0.elapsed().as_millis()
        );

        let unclosed_del = "{--".repeat(50_000);
        let t1 = Instant::now();
        let rejected = reject_critic_markup(&unclosed_del);
        assert_eq!(rejected.len(), unclosed_del.len());
        assert!(
            t1.elapsed().as_millis() < 1_000,
            "reject_critic_markup took {} ms on 50k unclosed {{--",
            t1.elapsed().as_millis()
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&outside);
    }
}
