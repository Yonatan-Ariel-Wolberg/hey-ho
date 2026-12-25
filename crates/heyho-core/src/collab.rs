//! **`RelaySync` & `ChronoDiff` Collaboration** — Structural 3-Way Merge, Signed `.hhreview` Bundles & 6-Digit PIN LAN Pairing.
//!
//! - **Crate / Layer:** `heyho-core` (Zero-Cloud Multi-Author Collaboration Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; enforces strict
//!   loopback/RFC1918/ULA-only pairing IP allowlisting (blocking public IPs & `169.254.169.254` SSRF),
//!   unbiased CSPRNG PIN rejection sampling, constant-time HMAC verification, replay-nonce tracking,
//!   attempt limiting, TTL expiry, and volatile PIN zeroization on `Drop`.
//! - **Key Public APIs:** `OmniSyncPairing`, `MergeConflict`, `ThreeWayMergeResult`, `ReviewComment`,
//!   `ReviewChange`, `ReviewBundle`, `LanPairingResponse`, `PairedPeerGrant`, `LanPairingSession`,
//!   `merge_three_way`, `merge_three_way_labeled`, `create_review_bundle`, `verify_review_bundle`,
//!   `seal_review_bundle_encrypted`, `open_review_bundle_encrypted`, `write_review_bundle_file`,
//!   `read_review_bundle_file`, `validate_pairing_ip`, `parse_and_validate_pairing_ip`.
//!
//! Combines LCS-aligned paragraph `diff3` merging (zero silent text loss), length-prefixed `ProofSeal`
//! `.hhreview` manifests (optionally `CipherGate` v2 encrypted), and HKDF/HMAC-SHA256 LAN pairing.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::atomic_write_bytes;
use crate::json::{parse_json, JsonValue};
use crate::lan_i18n::validate_peer_id;
use crate::sha256::{sha256_hex, Sha256};
use crate::vault::{
    ct_eq, decrypt_vault_bytes, encrypt_vault_bytes_v2_with_iters, hkdf_sha256, hmac_sha256,
    hmac_sha256_hex, random_bytes, zeroize_bytes,
};
use crate::zip::{ZipReader, ZipWriter};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical schema version for `.hhreview` collaboration bundles.
pub const REVIEW_BUNDLE_SCHEMA: &str = "heyho-omnisync-review-v1";
/// 8-byte magic header prefixing a CipherGate-encrypted `.hhreview` payload.
pub const REVIEW_BUNDLE_ENCRYPTED_MAGIC: &[u8; 8] = b"HHREVENC";
/// Default TTL for a 6-digit LAN pairing handshake (120 seconds).
pub const DEFAULT_PAIRING_TTL_SECS: u64 = 120;
/// Maximum allowed TTL for a 6-digit LAN pairing handshake (10 minutes).
pub const MAX_PAIRING_TTL_SECS: u64 = 600;
/// Maximum failed PIN verification attempts before a pairing session locks permanently.
pub const MAX_PAIRING_ATTEMPTS: u32 = 5;

const PAIRING_CHALLENGE_INFO: &[u8] = b"heyho-omnisync-pin-challenge-v1";
const PAIRING_SESSION_KEY_INFO: &[u8] = b"heyho-omnisync-lan-session-v1";

/// Locked product alias for [`LanPairingSession`].
pub type OmniSyncPairing = LanPairingSession;

// ===========================================================================
// 1. Structural 3-Way Paragraph Merge (`ChronoDiff` / `RelaySync`)
// ===========================================================================

/// One overlapping paragraph conflict produced by [`merge_three_way`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    /// Zero-based sequential conflict number within the merged document.
    pub index: usize,
    /// Common ancestor paragraph text (may be empty if both sides inserted at the same gap).
    pub base_paragraph: String,
    /// Local (`OURS`) variant text.
    pub ours_paragraph: String,
    /// Remote (`THEIRS`) variant text.
    pub theirs_paragraph: String,
}

impl MergeConflict {
    /// Serializes the conflict record to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("index".into(), JsonValue::Number(self.index as f64));
        m.insert(
            "base_paragraph".into(),
            JsonValue::String(self.base_paragraph.clone()),
        );
        m.insert(
            "ours_paragraph".into(),
            JsonValue::String(self.ours_paragraph.clone()),
        );
        m.insert(
            "theirs_paragraph".into(),
            JsonValue::String(self.theirs_paragraph.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Deterministic output of a structural 3-way paragraph merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreeWayMergeResult {
    /// Merged manuscript text (contains deterministic diff3 conflict blocks iff `!clean`).
    pub merged: String,
    /// `true` when zero overlapping conflicts occurred.
    pub clean: bool,
    /// Structured conflict records for UI resolution or programmatic inspection.
    pub conflicts: Vec<MergeConflict>,
    /// Number of non-conflicting change hunks applied from `ours`.
    pub ours_changes_applied: usize,
    /// Number of non-conflicting change hunks applied from `theirs`.
    pub theirs_changes_applied: usize,
}

impl ThreeWayMergeResult {
    /// Serializes the 3-way merge result to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("merged".into(), JsonValue::String(self.merged.clone()));
        m.insert("clean".into(), JsonValue::Bool(self.clean));
        m.insert(
            "conflict_count".into(),
            JsonValue::Number(self.conflicts.len() as f64),
        );
        m.insert(
            "ours_changes_applied".into(),
            JsonValue::Number(self.ours_changes_applied as f64),
        );
        m.insert(
            "theirs_changes_applied".into(),
            JsonValue::Number(self.theirs_changes_applied as f64),
        );
        m.insert(
            "conflicts".into(),
            JsonValue::Array(self.conflicts.iter().map(MergeConflict::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Performs a deterministic, LCS-aligned structural 3-way paragraph merge (`diff3`).
///
/// - Disjoint edits, insertions, and deletions merge cleanly with zero conflicts.
/// - Identical convergent edits by both authors collapse cleanly without false conflicts.
/// - Overlapping divergent edits emit deterministic diff3 markers (`<<<<<<< OURS`,
///   `||||||| BASE`, `=======`, `>>>>>>> THEIRS`) and structured [`MergeConflict`] records
///   so zero author text is ever silently lost.
#[must_use]
pub fn merge_three_way(base: &str, ours: &str, theirs: &str) -> ThreeWayMergeResult {
    merge_three_way_labeled(base, ours, theirs, "OURS", "THEIRS")
}

/// Variant of [`merge_three_way`] allowing custom author labels in conflict markers.
#[must_use]
pub fn merge_three_way_labeled(
    base: &str,
    ours: &str,
    theirs: &str,
    ours_label: &str,
    theirs_label: &str,
) -> ThreeWayMergeResult {
    let base_paras = split_paragraphs(base);
    let ours_paras = split_paragraphs(ours);
    let theirs_paras = split_paragraphs(theirs);

    let ours_hunks = diff_to_hunks(&base_paras, &ours_paras);
    let theirs_hunks = diff_to_hunks(&base_paras, &theirs_paras);

    let mut output_paras: Vec<String> = Vec::with_capacity(base_paras.len());
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut ours_applied = 0usize;
    let mut theirs_applied = 0usize;

    let mut base_pos = 0usize;
    let mut oi = 0usize;
    let mut ti = 0usize;

    while oi < ours_hunks.len() || ti < theirs_hunks.len() {
        let next_o = ours_hunks
            .get(oi)
            .map(|h| h.base_start)
            .unwrap_or(usize::MAX);
        let next_t = theirs_hunks
            .get(ti)
            .map(|h| h.base_start)
            .unwrap_or(usize::MAX);
        let next_start = next_o.min(next_t);

        // Emit unchanged base paragraphs strictly preceding the next edit.
        while base_pos < next_start && base_pos < base_paras.len() {
            output_paras.push(base_paras[base_pos].clone());
            base_pos += 1;
        }

        // Case 1: Only `ours` has a hunk starting before `theirs` (non-overlapping).
        if oi < ours_hunks.len()
            && (ti >= theirs_hunks.len()
                || hunk_strictly_before(&ours_hunks[oi], &theirs_hunks[ti]))
        {
            let h = &ours_hunks[oi];
            for p in &ours_paras[h.mod_start..h.mod_end] {
                output_paras.push(p.clone());
            }
            base_pos = h.base_end;
            ours_applied += 1;
            oi += 1;
            continue;
        }

        // Case 2: Only `theirs` has a hunk starting before `ours` (non-overlapping).
        if ti < theirs_hunks.len()
            && (oi >= ours_hunks.len() || hunk_strictly_before(&theirs_hunks[ti], &ours_hunks[oi]))
        {
            let h = &theirs_hunks[ti];
            for p in &theirs_paras[h.mod_start..h.mod_end] {
                output_paras.push(p.clone());
            }
            base_pos = h.base_end;
            theirs_applied += 1;
            ti += 1;
            continue;
        }

        // Case 3: Overlapping or co-located edits — expand cluster until both sides re-sync on base.
        let cluster_base_start = next_start;
        let mut cluster_base_end = cluster_base_start;
        let oi_start = oi;
        let ti_start = ti;

        if oi < ours_hunks.len() && ours_hunks[oi].base_start == cluster_base_start {
            cluster_base_end = cluster_base_end.max(ours_hunks[oi].base_end);
            oi += 1;
        }
        if ti < theirs_hunks.len() && theirs_hunks[ti].base_start == cluster_base_start {
            cluster_base_end = cluster_base_end.max(theirs_hunks[ti].base_end);
            ti += 1;
        }

        loop {
            let mut extended = false;
            while oi < ours_hunks.len()
                && hunk_overlaps_span(&ours_hunks[oi], cluster_base_start, cluster_base_end)
            {
                cluster_base_end = cluster_base_end.max(ours_hunks[oi].base_end);
                oi += 1;
                extended = true;
            }
            while ti < theirs_hunks.len()
                && hunk_overlaps_span(&theirs_hunks[ti], cluster_base_start, cluster_base_end)
            {
                cluster_base_end = cluster_base_end.max(theirs_hunks[ti].base_end);
                ti += 1;
                extended = true;
            }
            if !extended {
                break;
            }
        }

        let base_slice = &base_paras[cluster_base_start..cluster_base_end];
        let ours_reconstructed = reconstruct_side_slice(
            &base_paras,
            &ours_paras,
            &ours_hunks[oi_start..oi],
            cluster_base_start,
            cluster_base_end,
        );
        let theirs_reconstructed = reconstruct_side_slice(
            &base_paras,
            &theirs_paras,
            &theirs_hunks[ti_start..ti],
            cluster_base_start,
            cluster_base_end,
        );

        if ours_reconstructed == theirs_reconstructed {
            // Convergent identical edits on both sides: merge cleanly!
            for p in &ours_reconstructed {
                output_paras.push(p.clone());
            }
            if ours_reconstructed != base_slice {
                ours_applied += 1;
                theirs_applied += 1;
            }
        } else {
            let base_joined = base_slice.join("\n\n");
            let ours_joined = ours_reconstructed.join("\n\n");
            let theirs_joined = theirs_reconstructed.join("\n\n");

            let conflict_idx = conflicts.len();
            conflicts.push(MergeConflict {
                index: conflict_idx,
                base_paragraph: base_joined.clone(),
                ours_paragraph: ours_joined.clone(),
                theirs_paragraph: theirs_joined.clone(),
            });

            output_paras.push(format_conflict_block(
                ours_label,
                theirs_label,
                &base_joined,
                &ours_joined,
                &theirs_joined,
            ));
        }

        base_pos = cluster_base_end;
    }

    // Emit any remaining unchanged trailing base paragraphs.
    while base_pos < base_paras.len() {
        output_paras.push(base_paras[base_pos].clone());
        base_pos += 1;
    }

    ThreeWayMergeResult {
        merged: output_paras.join("\n\n"),
        clean: conflicts.is_empty(),
        conflicts,
        ours_changes_applied: ours_applied,
        theirs_changes_applied: theirs_applied,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DiffHunk {
    base_start: usize,
    base_end: usize,
    mod_start: usize,
    mod_end: usize,
}

fn hunk_strictly_before(a: &DiffHunk, b: &DiffHunk) -> bool {
    if a.base_start == a.base_end && b.base_start == b.base_end {
        // Two pure insertions at the same base gap collide; at distinct gaps they do not.
        a.base_start < b.base_start
    } else if a.base_start == a.base_end {
        // Pure insertion at `a.base_start` precedes a replacement starting strictly after it.
        a.base_start < b.base_start
    } else if b.base_start == b.base_end {
        // Replacement ending at `a.base_end` precedes an insertion strictly after `a.base_end`.
        a.base_end < b.base_start
    } else {
        a.base_end <= b.base_start
    }
}

fn hunk_overlaps_span(h: &DiffHunk, span_start: usize, span_end: usize) -> bool {
    if span_start == span_end {
        h.base_start == span_start
    } else if h.base_start == h.base_end {
        h.base_start >= span_start && h.base_start <= span_end
    } else {
        h.base_start < span_end && h.base_end > span_start
    }
}

fn reconstruct_side_slice(
    base_paras: &[String],
    mod_paras: &[String],
    hunks: &[DiffHunk],
    span_start: usize,
    span_end: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = span_start;
    for h in hunks {
        while pos < h.base_start {
            out.push(base_paras[pos].clone());
            pos += 1;
        }
        for p in &mod_paras[h.mod_start..h.mod_end] {
            out.push(p.clone());
        }
        pos = h.base_end;
    }
    while pos < span_end {
        out.push(base_paras[pos].clone());
        pos += 1;
    }
    out
}

fn format_conflict_block(
    ours_label: &str,
    theirs_label: &str,
    base_text: &str,
    ours_text: &str,
    theirs_text: &str,
) -> String {
    let mut block = String::new();
    block.push_str(&format!("<<<<<<< {ours_label}\n"));
    if !ours_text.is_empty() {
        block.push_str(ours_text);
        block.push('\n');
    }
    block.push_str("||||||| BASE\n");
    if !base_text.is_empty() {
        block.push_str(base_text);
        block.push('\n');
    }
    block.push_str("=======\n");
    if !theirs_text.is_empty() {
        block.push_str(theirs_text);
        block.push('\n');
    }
    block.push_str(&format!(">>>>>>> {theirs_label}"));
    block
}

/// Splits text into logical paragraphs separated by one or more blank lines (`\n\n`).
/// Normalizes `\r\n` and `\r` line endings deterministically.
fn split_paragraphs(text: &str) -> Vec<String> {
    let owned;
    let normalized: &str = if text.contains('\r') {
        owned = text.replace("\r\n", "\n").replace('\r', "\n");
        &owned
    } else {
        text
    };
    let mut paras = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in normalized.split('\n') {
        if line.trim().is_empty() {
            if !current.is_empty() {
                if current.len() == 1 {
                    paras.push(current[0].to_string());
                } else {
                    paras.push(current.join("\n"));
                }
                current.clear();
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        if current.len() == 1 {
            paras.push(current[0].to_string());
        } else {
            paras.push(current.join("\n"));
        }
    }
    paras
}

/// Computes minimal base-anchored change hunks between `base` and `modified` via exact LCS.
///
/// Adjacent 1-to-1 paragraph replacements (`base_len == mod_len > 1`) are emitted per paragraph
/// so independent edits to neighboring paragraphs merge cleanly without false overlap conflicts.
fn diff_to_hunks(base: &[String], modified: &[String]) -> Vec<DiffHunk> {
    let anchors = lcs_anchors(base, modified);
    let mut hunks = Vec::new();
    let mut bi = 0usize;
    let mut mi = 0usize;

    for (ab, am) in anchors {
        push_hunk_range(&mut hunks, bi, ab, mi, am);
        bi = ab + 1;
        mi = am + 1;
    }
    push_hunk_range(&mut hunks, bi, base.len(), mi, modified.len());
    hunks
}

fn push_hunk_range(
    hunks: &mut Vec<DiffHunk>,
    base_start: usize,
    base_end: usize,
    mod_start: usize,
    mod_end: usize,
) {
    let base_len = base_end - base_start;
    let mod_len = mod_end - mod_start;
    if base_len == 0 && mod_len == 0 {
        return;
    }
    if base_len == mod_len && base_len > 1 {
        for offset in 0..base_len {
            hunks.push(DiffHunk {
                base_start: base_start + offset,
                base_end: base_start + offset + 1,
                mod_start: mod_start + offset,
                mod_end: mod_start + offset + 1,
            });
        }
    } else {
        hunks.push(DiffHunk {
            base_start,
            base_end,
            mod_start,
            mod_end,
        });
    }
}

/// Maximum exact DP table cells (256 * 256 = 65,536 u32 entries ≈ 256 KiB RAM).
const MAX_LCS_DP_CELLS: usize = 65_536;

/// Fast-path Myers edit distance tried before hashing for Patience anchors.
const FAST_MYERS_EDIT_DIST: usize = 64;

/// Maximum Myers edit distance before falling back to deterministic chunked alignment.
const MAX_MYERS_EDIT_DIST: usize = 256;

/// Deterministic chunk size used when a huge sub-slice has zero unique Patience anchors and
/// exceeds [`MAX_MYERS_EDIT_DIST`].
const CHUNK_LCS_WINDOW: usize = 128;

/// Computes deterministic Longest Common Subsequence index pairs `(base_idx, mod_idx)` using
/// O(N) prefix/suffix stripping, fast bounded Myers diff, Patience unique-paragraph LIS
/// divide-and-conquer, and exact DP on bounded sub-slices (guaranteed sub-second & < 10 MiB RAM
/// even on 25,000+ paragraph manuscripts).
fn lcs_anchors(base: &[String], modified: &[String]) -> Vec<(usize, usize)> {
    let mut anchors = Vec::with_capacity(base.len().min(modified.len()));
    lcs_anchors_range(
        base,
        0,
        base.len(),
        modified,
        0,
        modified.len(),
        &mut anchors,
    );
    anchors
}

fn lcs_anchors_range(
    base: &[String],
    mut b_lo: usize,
    mut b_hi: usize,
    modified: &[String],
    mut m_lo: usize,
    mut m_hi: usize,
    out: &mut Vec<(usize, usize)>,
) {
    // 1. O(N) common prefix stripping (zero allocation).
    while b_lo < b_hi && m_lo < m_hi && base[b_lo] == modified[m_lo] {
        out.push((b_lo, m_lo));
        b_lo += 1;
        m_lo += 1;
    }

    // 2. O(N) common suffix stripping (collected and appended after inner slice).
    let mut suffix_len = 0usize;
    while b_lo < b_hi - suffix_len
        && m_lo < m_hi - suffix_len
        && base[b_hi - 1 - suffix_len] == modified[m_hi - 1 - suffix_len]
    {
        suffix_len += 1;
    }
    b_hi -= suffix_len;
    m_hi -= suffix_len;

    let n = b_hi - b_lo;
    let m = m_hi - m_lo;
    if n > 0 && m > 0 {
        if n.saturating_mul(m) <= MAX_LCS_DP_CELLS {
            lcs_dp_exact(base, b_lo, b_hi, modified, m_lo, m_hi, out);
        } else if let Some(myers) =
            myers_anchors_bounded(base, b_lo, b_hi, modified, m_lo, m_hi, FAST_MYERS_EDIT_DIST)
        {
            out.extend(myers);
        } else {
            let patience = patience_unique_anchors(base, b_lo, b_hi, modified, m_lo, m_hi);
            if !patience.is_empty() {
                let mut cur_b = b_lo;
                let mut cur_m = m_lo;
                for (pb, pm) in patience {
                    if cur_b < pb && cur_m < pm {
                        lcs_anchors_range(base, cur_b, pb, modified, cur_m, pm, out);
                    }
                    out.push((pb, pm));
                    cur_b = pb + 1;
                    cur_m = pm + 1;
                }
                if cur_b < b_hi && cur_m < m_hi {
                    lcs_anchors_range(base, cur_b, b_hi, modified, cur_m, m_hi, out);
                }
            } else if let Some(myers) =
                myers_anchors_bounded(base, b_lo, b_hi, modified, m_lo, m_hi, MAX_MYERS_EDIT_DIST)
            {
                out.extend(myers);
            } else {
                lcs_chunked_fallback(base, b_lo, b_hi, modified, m_lo, m_hi, out);
            }
        }
    }

    for k in 0..suffix_len {
        out.push((b_hi + k, m_hi + k));
    }
}

/// Exact DP LCS on bounded sub-slices (`(b_hi - b_lo) * (m_hi - m_lo) <= MAX_LCS_DP_CELLS`).
fn lcs_dp_exact(
    base: &[String],
    b_lo: usize,
    b_hi: usize,
    modified: &[String],
    m_lo: usize,
    m_hi: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let n = b_hi - b_lo;
    let m = m_hi - m_lo;
    if n == 0 || m == 0 {
        return;
    }

    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if base[b_lo + i] == modified[m_lo + j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if base[b_lo + i] == modified[m_lo + j] {
            out.push((b_lo + i, m_lo + j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
}

/// Deterministic Patience diff anchors: finds paragraphs appearing exactly once in both sub-slices
/// and computes their Longest Increasing Subsequence (LIS) in O(N log N) time and O(N) memory.
fn patience_unique_anchors(
    base: &[String],
    b_lo: usize,
    b_hi: usize,
    modified: &[String],
    m_lo: usize,
    m_hi: usize,
) -> Vec<(usize, usize)> {
    let mut base_counts: HashMap<&str, usize> = HashMap::with_capacity(b_hi - b_lo);
    for p in &base[b_lo..b_hi] {
        *base_counts.entry(p.as_str()).or_insert(0) += 1;
    }
    let mut mod_counts: HashMap<&str, (usize, usize)> = HashMap::with_capacity(m_hi - m_lo);
    for (offset, p) in modified[m_lo..m_hi].iter().enumerate() {
        let entry = mod_counts.entry(p.as_str()).or_insert((0, m_lo + offset));
        entry.0 += 1;
    }

    // Iterate `base` in index order for 100% deterministic ordering independent of HashMap seeds.
    let mut unique_pairs: Vec<(usize, usize)> = Vec::new();
    for (offset, p) in base[b_lo..b_hi].iter().enumerate() {
        let s = p.as_str();
        if base_counts.get(s) == Some(&1) {
            if let Some(&(1, mi)) = mod_counts.get(s) {
                unique_pairs.push((b_lo + offset, mi));
            }
        }
    }
    if unique_pairs.is_empty() {
        return Vec::new();
    }

    // Standard O(K log K) patience sorting LIS on `mi`.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; unique_pairs.len()];
    for (idx, &(_, mi)) in unique_pairs.iter().enumerate() {
        let pos = tails.partition_point(|&ti| unique_pairs[ti].1 < mi);
        if pos > 0 {
            prev[idx] = Some(tails[pos - 1]);
        }
        if pos == tails.len() {
            tails.push(idx);
        } else {
            tails[pos] = idx;
        }
    }

    let mut lis = Vec::with_capacity(tails.len());
    let mut cur = tails.last().copied();
    while let Some(idx) = cur {
        lis.push(unique_pairs[idx]);
        cur = prev[idx];
    }
    lis.reverse();
    lis
}

/// Exact bounded-D Myers diff returning matching anchor pairs when edit distance <= `max_d`.
/// Uses O(D^2) memory (<= 512 KiB for `max_d = 256`) and O((N + M) + D^2) time.
fn myers_anchors_bounded(
    base: &[String],
    b_lo: usize,
    b_hi: usize,
    modified: &[String],
    m_lo: usize,
    m_hi: usize,
    max_d: usize,
) -> Option<Vec<(usize, usize)>> {
    let a = &base[b_lo..b_hi];
    let b = &modified[m_lo..m_hi];
    let n = a.len();
    let m = b.len();
    let limit = max_d.min(n.saturating_add(m));
    let off = limit as isize;
    let mut v = vec![0usize; 2 * limit + 1];
    let mut trace: Vec<Vec<usize>> = Vec::with_capacity(limit + 1);

    // d = 0 snake
    let mut x0 = 0usize;
    while x0 < n && x0 < m && a[x0] == b[x0] {
        x0 += 1;
    }
    v[limit] = x0;
    trace.push(vec![x0]);
    if x0 == n && x0 == m {
        return Some((0..n).map(|k| (b_lo + k, m_lo + k)).collect());
    }

    let mut found_d = None;
    'outer: for d in 1..=limit {
        let di = d as isize;
        let mut k = -di;
        while k <= di {
            let ki = (k + off) as usize;
            let mut x = if k == -di || (k != di && v[ki - 1] < v[ki + 1]) {
                v[ki + 1]
            } else {
                v[ki - 1] + 1
            };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[ki] = x;
            if x == n && y == m {
                found_d = Some(d);
                break 'outer;
            }
            k += 2;
        }
        trace.push(v[limit - d..=limit + d].to_vec());
    }

    let d_end = found_d?;
    let mut anchors = Vec::new();
    let mut x = n;
    let mut y = m;
    for d in (1..=d_end).rev() {
        let di = d as isize;
        let prev_d = (d - 1) as isize;
        let prev_v = &trace[d - 1];
        let prev_get = |diag: isize| -> usize { prev_v[(diag + prev_d) as usize] };

        let k = x as isize - y as isize;
        let prev_k = if k == -di || (k != di && prev_get(k - 1) < prev_get(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = prev_get(prev_k);
        let prev_y = (prev_x as isize - prev_k) as usize;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            anchors.push((b_lo + x, m_lo + y));
        }
        x = prev_x;
        y = prev_y;
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        anchors.push((b_lo + x, m_lo + y));
    }
    anchors.reverse();
    Some(anchors)
}

/// Deterministic bounded-memory fallback for pathological huge inputs with zero unique anchors
/// and edit distance > `MAX_MYERS_EDIT_DIST`. Fast-paths disjoint sets in O(N + M), else aligns
/// proportional windows of size <= `CHUNK_LCS_WINDOW`.
fn lcs_chunked_fallback(
    base: &[String],
    b_lo: usize,
    b_hi: usize,
    modified: &[String],
    m_lo: usize,
    m_hi: usize,
    out: &mut Vec<(usize, usize)>,
) {
    let mod_set: HashSet<&str> = modified[m_lo..m_hi].iter().map(String::as_str).collect();
    if !base[b_lo..b_hi]
        .iter()
        .any(|p| mod_set.contains(p.as_str()))
    {
        return;
    }

    let n = b_hi - b_lo;
    let m = m_hi - m_lo;
    let chunks = n.max(m).div_ceil(CHUNK_LCS_WINDOW).max(1);
    for c in 0..chunks {
        let cb_lo = b_lo + (c * n) / chunks;
        let cb_hi = b_lo + ((c + 1) * n) / chunks;
        let cm_lo = m_lo + (c * m) / chunks;
        let cm_hi = m_lo + ((c + 1) * m) / chunks;
        lcs_dp_exact(base, cb_lo, cb_hi, modified, cm_lo, cm_hi, out);
    }
}

// ===========================================================================
// 2. Signed / Optionally-Encrypted `.hhreview` Review Bundles (`ProofSeal` + `CipherGate`)
// ===========================================================================

/// One reviewer comment anchored to a document path and paragraph index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewComment {
    pub id: String,
    pub author: String,
    pub document_path: String,
    pub paragraph_index: usize,
    pub body: String,
    pub created_epoch: u64,
    pub resolved: bool,
}

impl ReviewComment {
    /// Serializes to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("author".into(), JsonValue::String(self.author.clone()));
        m.insert(
            "document_path".into(),
            JsonValue::String(self.document_path.clone()),
        );
        m.insert(
            "paragraph_index".into(),
            JsonValue::Number(self.paragraph_index as f64),
        );
        m.insert("body".into(), JsonValue::String(self.body.clone()));
        m.insert(
            "created_epoch".into(),
            JsonValue::Number(self.created_epoch as f64),
        );
        m.insert("resolved".into(), JsonValue::Bool(self.resolved));
        JsonValue::Object(m)
    }

    /// Parses from JSON.
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            id: req_str(v, "id")?,
            author: req_str(v, "author")?,
            document_path: req_str(v, "document_path")?,
            paragraph_index: v
                .get("paragraph_index")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("missing ReviewComment 'paragraph_index'".into())
                })? as usize,
            body: req_str(v, "body")?,
            created_epoch: v
                .get("created_epoch")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            resolved: v
                .get("resolved")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        })
    }
}

/// One proposed textual change (`before_text` -> `after_text`) recorded in a `.hhreview` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewChange {
    pub id: String,
    pub author: String,
    pub document_path: String,
    pub paragraph_index: usize,
    pub before_text: String,
    pub after_text: String,
    pub rationale: String,
    pub created_epoch: u64,
}

impl ReviewChange {
    /// Serializes to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.clone()));
        m.insert("author".into(), JsonValue::String(self.author.clone()));
        m.insert(
            "document_path".into(),
            JsonValue::String(self.document_path.clone()),
        );
        m.insert(
            "paragraph_index".into(),
            JsonValue::Number(self.paragraph_index as f64),
        );
        m.insert(
            "before_text".into(),
            JsonValue::String(self.before_text.clone()),
        );
        m.insert(
            "after_text".into(),
            JsonValue::String(self.after_text.clone()),
        );
        m.insert(
            "rationale".into(),
            JsonValue::String(self.rationale.clone()),
        );
        m.insert(
            "created_epoch".into(),
            JsonValue::Number(self.created_epoch as f64),
        );
        JsonValue::Object(m)
    }

    /// Parses from JSON.
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            id: req_str(v, "id")?,
            author: req_str(v, "author")?,
            document_path: req_str(v, "document_path")?,
            paragraph_index: v
                .get("paragraph_index")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("missing ReviewChange 'paragraph_index'".into())
                })? as usize,
            before_text: req_str(v, "before_text")?,
            after_text: req_str(v, "after_text")?,
            rationale: req_str(v, "rationale")?,
            created_epoch: v
                .get("created_epoch")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
        })
    }
}

/// Tamper-evident `.hhreview` review bundle backed by a canonical SHA-256 `ProofSeal` manifest,
/// optional HMAC-SHA256 signature, and optional `CipherGate` v2 encryption at rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewBundle {
    pub schema: String,
    pub bundle_id: String,
    pub project_title: String,
    pub reviewer: String,
    pub base_document_sha256: String,
    pub created_epoch: u64,
    pub comments: Vec<ReviewComment>,
    pub changes: Vec<ReviewChange>,
    pub metadata: BTreeMap<String, String>,
    /// Canonical length-prefixed SHA-256 `ProofSeal` manifest digest over all fields above.
    pub proofseal_sha256: String,
    /// Optional HMAC-SHA256 signature over `HHREVIEW-SIG-V1:<proofseal_sha256>`.
    pub signature_hmac_hex: Option<String>,
}

impl ReviewBundle {
    /// Computes the collision-free, length-prefixed SHA-256 `ProofSeal` digest covering all
    /// bundle payload fields (excluding `proofseal_sha256` and `signature_hmac_hex`).
    #[must_use]
    pub fn compute_proofseal_hash(&self) -> String {
        let mut h = Sha256::new();
        hash_lp_str(&mut h, &self.schema);
        hash_lp_str(&mut h, &self.bundle_id);
        hash_lp_str(&mut h, &self.project_title);
        hash_lp_str(&mut h, &self.reviewer);
        hash_lp_str(&mut h, &self.base_document_sha256);
        h.update(&self.created_epoch.to_be_bytes());

        h.update(&(self.comments.len() as u64).to_be_bytes());
        for c in &self.comments {
            hash_lp_str(&mut h, &c.id);
            hash_lp_str(&mut h, &c.author);
            hash_lp_str(&mut h, &c.document_path);
            h.update(&(c.paragraph_index as u64).to_be_bytes());
            hash_lp_str(&mut h, &c.body);
            h.update(&c.created_epoch.to_be_bytes());
            h.update(&[u8::from(c.resolved)]);
        }

        h.update(&(self.changes.len() as u64).to_be_bytes());
        for ch in &self.changes {
            hash_lp_str(&mut h, &ch.id);
            hash_lp_str(&mut h, &ch.author);
            hash_lp_str(&mut h, &ch.document_path);
            h.update(&(ch.paragraph_index as u64).to_be_bytes());
            hash_lp_str(&mut h, &ch.before_text);
            hash_lp_str(&mut h, &ch.after_text);
            hash_lp_str(&mut h, &ch.rationale);
            h.update(&ch.created_epoch.to_be_bytes());
        }

        h.update(&(self.metadata.len() as u64).to_be_bytes());
        for (k, v) in &self.metadata {
            hash_lp_str(&mut h, k);
            hash_lp_str(&mut h, v);
        }

        h.finalize_hex()
    }

    /// Serializes the review bundle to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("schema".into(), JsonValue::String(self.schema.clone()));
        m.insert(
            "bundle_id".into(),
            JsonValue::String(self.bundle_id.clone()),
        );
        m.insert(
            "project_title".into(),
            JsonValue::String(self.project_title.clone()),
        );
        m.insert("reviewer".into(), JsonValue::String(self.reviewer.clone()));
        m.insert(
            "base_document_sha256".into(),
            JsonValue::String(self.base_document_sha256.clone()),
        );
        m.insert(
            "created_epoch".into(),
            JsonValue::Number(self.created_epoch as f64),
        );
        m.insert(
            "comments".into(),
            JsonValue::Array(self.comments.iter().map(ReviewComment::to_json).collect()),
        );
        m.insert(
            "changes".into(),
            JsonValue::Array(self.changes.iter().map(ReviewChange::to_json).collect()),
        );
        let meta_obj: BTreeMap<String, JsonValue> = self
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
            .collect();
        m.insert("metadata".into(), JsonValue::Object(meta_obj));
        m.insert(
            "proofseal_sha256".into(),
            JsonValue::String(self.proofseal_sha256.clone()),
        );
        m.insert(
            "signature_hmac_hex".into(),
            match &self.signature_hmac_hex {
                Some(sig) => JsonValue::String(sig.clone()),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(m)
    }

    /// Parses a [`ReviewBundle`] from JSON.
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        if v.as_object().is_none() {
            return Err(HeyHoError::InvalidFormat(
                "ReviewBundle JSON must be an object".into(),
            ));
        }
        let mut comments = Vec::new();
        if let Some(arr) = v.get("comments").and_then(JsonValue::as_array) {
            for item in arr {
                comments.push(ReviewComment::from_json(item)?);
            }
        }
        let mut changes = Vec::new();
        if let Some(arr) = v.get("changes").and_then(JsonValue::as_array) {
            for item in arr {
                changes.push(ReviewChange::from_json(item)?);
            }
        }
        let mut metadata = BTreeMap::new();
        if let Some(obj) = v.get("metadata").and_then(JsonValue::as_object) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    metadata.insert(k.clone(), s.to_string());
                }
            }
        }
        let signature_hmac_hex = match v.get("signature_hmac_hex") {
            Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        Ok(Self {
            schema: req_str(v, "schema")?,
            bundle_id: req_str(v, "bundle_id")?,
            project_title: req_str(v, "project_title")?,
            reviewer: req_str(v, "reviewer")?,
            base_document_sha256: req_str(v, "base_document_sha256")?,
            created_epoch: v
                .get("created_epoch")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            comments,
            changes,
            metadata,
            proofseal_sha256: req_str(v, "proofseal_sha256")?,
            signature_hmac_hex,
        })
    }
}

/// Creates a tamper-evident [`ReviewBundle`] backed by a SHA-256 `ProofSeal` manifest and
/// optional HMAC-SHA256 review signature.
#[allow(clippy::too_many_arguments)]
pub fn create_review_bundle(
    bundle_id: impl Into<String>,
    project_title: impl Into<String>,
    reviewer: impl Into<String>,
    base_document: &[u8],
    comments: Vec<ReviewComment>,
    changes: Vec<ReviewChange>,
    metadata: BTreeMap<String, String>,
    signing_key: Option<&[u8]>,
) -> Result<ReviewBundle> {
    let bundle_id = bundle_id.into();
    let reviewer = reviewer.into();
    if bundle_id.trim().is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "review bundle_id must not be empty".into(),
        ));
    }
    if reviewer.trim().is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "review bundle reviewer must not be empty".into(),
        ));
    }
    if let Some(key) = signing_key {
        if key.is_empty() {
            return Err(HeyHoError::SecurityViolation(
                "review bundle signing key must not be empty".into(),
            ));
        }
    }

    let mut bundle = ReviewBundle {
        schema: REVIEW_BUNDLE_SCHEMA.to_string(),
        bundle_id,
        project_title: project_title.into(),
        reviewer,
        base_document_sha256: sha256_hex(base_document),
        created_epoch: now_epoch_secs(),
        comments,
        changes,
        metadata,
        proofseal_sha256: String::new(),
        signature_hmac_hex: None,
    };
    bundle.proofseal_sha256 = bundle.compute_proofseal_hash();
    if let Some(key) = signing_key {
        let sig_input = format!("HHREVIEW-SIG-V1:{}", bundle.proofseal_sha256);
        bundle.signature_hmac_hex = Some(hmac_sha256_hex(key, sig_input.as_bytes()));
    }
    Ok(bundle)
}

/// Verifies a [`ReviewBundle`]'s `ProofSeal` manifest SHA-256 hash, optional base-document
/// digest binding, and optional HMAC-SHA256 signature in constant time.
pub fn verify_review_bundle(
    bundle: &ReviewBundle,
    expected_base_document: Option<&[u8]>,
    signing_key: Option<&[u8]>,
) -> Result<()> {
    if bundle.schema != REVIEW_BUNDLE_SCHEMA {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported .hhreview schema '{}'",
            bundle.schema
        )));
    }
    let recomputed = bundle.compute_proofseal_hash();
    if !ct_eq(recomputed.as_bytes(), bundle.proofseal_sha256.as_bytes()) {
        return Err(HeyHoError::IntegrityError(
            "ProofSeal manifest SHA-256 mismatch: .hhreview bundle was tampered with".into(),
        ));
    }
    if let Some(base_bytes) = expected_base_document {
        let actual_base_sha = sha256_hex(base_bytes);
        if !ct_eq(
            actual_base_sha.as_bytes(),
            bundle.base_document_sha256.as_bytes(),
        ) {
            return Err(HeyHoError::IntegrityError(
                "base document SHA-256 does not match .hhreview bundle anchor".into(),
            ));
        }
    }
    if let Some(key) = signing_key {
        if key.is_empty() {
            return Err(HeyHoError::SecurityViolation(
                "review bundle verification signing key must not be empty".into(),
            ));
        }
        let sig = bundle.signature_hmac_hex.as_deref().ok_or_else(|| {
            HeyHoError::IntegrityError(
                "review bundle is unsigned but signature verification was requested".into(),
            )
        })?;
        let sig_input = format!("HHREVIEW-SIG-V1:{}", bundle.proofseal_sha256);
        let expected_sig = hmac_sha256_hex(key, sig_input.as_bytes());
        if !ct_eq(expected_sig.as_bytes(), sig.as_bytes()) {
            return Err(HeyHoError::IntegrityError(
                "review bundle HMAC-SHA256 signature verification failed".into(),
            ));
        }
    }
    Ok(())
}

/// Verifies and seals a [`ReviewBundle`] into a CipherGate v2 encrypted `.hhreview` payload
/// (`HHREVENC` magic + PBKDF2-HMAC-SHA256 + RFC 5869 HKDF-SHA256 authenticated envelope).
pub fn seal_review_bundle_encrypted(
    bundle: &ReviewBundle,
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    verify_review_bundle(bundle, None, None)?;

    let json_bytes = bundle.to_json().to_pretty_string().into_bytes();
    let manifest_line = format!("{}  review.json\n", bundle.proofseal_sha256);

    let mut zip = ZipWriter::new();
    zip.add_deflated("review.json", &json_bytes)?;
    zip.add_deflated("proofseal.sha256", manifest_line.as_bytes())?;
    let archive_bytes = zip.finish()?;

    let vault_bytes = encrypt_vault_bytes_v2_with_iters(&archive_bytes, passphrase, iterations)?;
    let mut out = Vec::with_capacity(REVIEW_BUNDLE_ENCRYPTED_MAGIC.len() + vault_bytes.len());
    out.extend_from_slice(REVIEW_BUNDLE_ENCRYPTED_MAGIC);
    out.extend_from_slice(&vault_bytes);
    Ok(out)
}

/// Authenticates, decrypts, extracts, and verifies the `ProofSeal` manifest of an encrypted
/// `.hhreview` payload created by [`seal_review_bundle_encrypted`].
pub fn open_review_bundle_encrypted(
    encrypted_bytes: &[u8],
    passphrase: &str,
) -> Result<ReviewBundle> {
    if encrypted_bytes.len() < REVIEW_BUNDLE_ENCRYPTED_MAGIC.len()
        || &encrypted_bytes[..8] != REVIEW_BUNDLE_ENCRYPTED_MAGIC
    {
        return Err(HeyHoError::InvalidFormat(
            "invalid encrypted .hhreview magic header".into(),
        ));
    }
    let archive_bytes = decrypt_vault_bytes(&encrypted_bytes[8..], passphrase)?;
    let reader = ZipReader::from_bytes(&archive_bytes)?;

    let mut review_json_bytes: Option<&[u8]> = None;
    let mut proofseal_file_bytes: Option<&[u8]> = None;
    for entry in reader.entries() {
        match entry.name.as_str() {
            "review.json" => review_json_bytes = Some(&entry.data),
            "proofseal.sha256" => proofseal_file_bytes = Some(&entry.data),
            _ => {}
        }
    }

    let raw_json = review_json_bytes.ok_or_else(|| {
        HeyHoError::InvalidFormat("encrypted .hhreview archive missing review.json".into())
    })?;
    let json_str = std::str::from_utf8(raw_json)
        .map_err(|_| HeyHoError::InvalidFormat("review.json is not valid UTF-8".into()))?;
    let parsed = parse_json(json_str)?;
    let bundle = ReviewBundle::from_json(&parsed)?;
    verify_review_bundle(&bundle, None, None)?;

    if let Some(ps_bytes) = proofseal_file_bytes {
        let ps_text = std::str::from_utf8(ps_bytes).unwrap_or("");
        let recorded = ps_text.split_whitespace().next().unwrap_or("");
        if !ct_eq(recorded.as_bytes(), bundle.proofseal_sha256.as_bytes()) {
            return Err(HeyHoError::IntegrityError(
                "encrypted .hhreview proofseal.sha256 sidecar mismatch".into(),
            ));
        }
    }

    Ok(bundle)
}

/// Atomically writes a `.hhreview` bundle to disk (plaintext JSON or CipherGate v2 encrypted).
pub fn write_review_bundle_file(
    path: &Path,
    bundle: &ReviewBundle,
    passphrase: Option<&str>,
    iterations: u32,
) -> Result<()> {
    verify_review_bundle(bundle, None, None)?;
    let bytes = match passphrase {
        Some(pass) => seal_review_bundle_encrypted(bundle, pass, iterations)?,
        None => bundle.to_json().to_pretty_string().into_bytes(),
    };
    atomic_write_bytes(path, &bytes)
}

/// Reads and verifies a `.hhreview` bundle from disk (plaintext JSON or CipherGate v2 encrypted).
pub fn read_review_bundle_file(path: &Path, passphrase: Option<&str>) -> Result<ReviewBundle> {
    let raw = fs::read(path)?;
    if raw.starts_with(REVIEW_BUNDLE_ENCRYPTED_MAGIC) {
        let pass = passphrase.ok_or_else(|| {
            HeyHoError::SecurityViolation(
                "encrypted .hhreview bundle requires a passphrase to open".into(),
            )
        })?;
        open_review_bundle_encrypted(&raw, pass)
    } else {
        let text = std::str::from_utf8(&raw)
            .map_err(|_| HeyHoError::InvalidFormat(".hhreview file is not valid UTF-8".into()))?;
        let parsed = parse_json(text)?;
        let bundle = ReviewBundle::from_json(&parsed)?;
        verify_review_bundle(&bundle, None, None)?;
        Ok(bundle)
    }
}

// ===========================================================================
// 3. Local-LAN 6-Digit PIN Pairing Handshake (`RelaySync`)
// ===========================================================================

/// Validates that an IP address is strictly loopback (`127.0.0.0/8`, `::1`),
/// RFC1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), or IPv6 ULA (`fc00::/7`).
///
/// Explicitly rejects all public/cloud IPs, IPv4 link-local (`169.254.0.0/16` cloud metadata),
/// unspecified (`0.0.0.0`, `::`), broadcast, and multicast addresses.
pub fn validate_pairing_ip(ip: IpAddr) -> Result<()> {
    let allowed = match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00
        }
    };
    if !allowed {
        return Err(HeyHoError::SecurityViolation(format!(
            "air-gap LAN pairing guard rejected public or non-RFC1918 IP '{ip}'"
        )));
    }
    Ok(())
}

/// Parses a literal IP address string (rejecting DNS hostnames) and enforces
/// [`validate_pairing_ip`].
pub fn parse_and_validate_pairing_ip(ip_str: &str) -> Result<IpAddr> {
    let trimmed = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = trimmed.parse().map_err(|_| {
        HeyHoError::SecurityViolation(format!(
            "LAN pairing requires a literal loopback or RFC1918 IP address (DNS/cloud rejected): '{ip_str}'"
        ))
    })?;
    validate_pairing_ip(ip)?;
    Ok(ip)
}

/// Challenge-response pairing message sent by a joining LAN peer (never contains raw PIN).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanPairingResponse {
    pub session_id: String,
    pub peer_id: String,
    pub peer_ip: String,
    pub peer_nonce_hex: String,
    pub response_mac_hex: String,
    pub timestamp_epoch: u64,
}

impl LanPairingResponse {
    /// Serializes the pairing response to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "session_id".into(),
            JsonValue::String(self.session_id.clone()),
        );
        m.insert("peer_id".into(), JsonValue::String(self.peer_id.clone()));
        m.insert("peer_ip".into(), JsonValue::String(self.peer_ip.clone()));
        m.insert(
            "peer_nonce_hex".into(),
            JsonValue::String(self.peer_nonce_hex.clone()),
        );
        m.insert(
            "response_mac_hex".into(),
            JsonValue::String(self.response_mac_hex.clone()),
        );
        m.insert(
            "timestamp_epoch".into(),
            JsonValue::Number(self.timestamp_epoch as f64),
        );
        JsonValue::Object(m)
    }

    /// Parses a pairing response from JSON.
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            session_id: req_str(v, "session_id")?,
            peer_id: req_str(v, "peer_id")?,
            peer_ip: req_str(v, "peer_ip")?,
            peer_nonce_hex: req_str(v, "peer_nonce_hex")?,
            response_mac_hex: req_str(v, "response_mac_hex")?,
            timestamp_epoch: v
                .get("timestamp_epoch")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("missing LanPairingResponse 'timestamp_epoch'".into())
                })?,
        })
    }
}

/// Verified pairing grant emitted upon successful HMAC-SHA256 PIN challenge verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeerGrant {
    pub session_id: String,
    pub peer_id: String,
    pub peer_ip: IpAddr,
    /// Fresh 32-byte (64-hex) HKDF-SHA256 session key for subsequent encrypted LAN sync.
    pub session_key_hex: String,
    pub paired_at_epoch: u64,
}

/// Local-LAN 6-digit PIN pairing session with CSPRNG PIN generation, HMAC-SHA256
/// challenge-response verification, RFC1918/loopback IP allowlisting, replay-nonce tracking,
/// attempt limiting, and TTL enforcement.
#[derive(Clone, Debug)]
pub struct LanPairingSession {
    session_id: String,
    host_peer_id: String,
    host_ip: IpAddr,
    pin_bytes: [u8; 6],
    challenge_nonce_hex: String,
    created_epoch: u64,
    ttl_secs: u64,
    expires_epoch: u64,
    failed_attempts: u32,
    seen_peer_nonces: HashSet<String>,
}

impl Drop for LanPairingSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.pin_bytes);
    }
}

impl LanPairingSession {
    /// Initiates a new local-LAN 6-digit PIN pairing session at the current system clock.
    pub fn initiate(host_peer_id: &str, host_ip: &str, ttl_secs: u64) -> Result<Self> {
        Self::initiate_at(host_peer_id, host_ip, ttl_secs, now_epoch_secs())
    }

    /// Initiates a new local-LAN 6-digit PIN pairing session at an explicit UNIX epoch (testable).
    pub fn initiate_at(
        host_peer_id: &str,
        host_ip: &str,
        ttl_secs: u64,
        now_epoch: u64,
    ) -> Result<Self> {
        validate_peer_id(host_peer_id)?;
        let host_ip_addr = parse_and_validate_pairing_ip(host_ip)?;
        if ttl_secs == 0 || ttl_secs > MAX_PAIRING_TTL_SECS {
            return Err(HeyHoError::SecurityViolation(format!(
                "LAN pairing TTL ({ttl_secs}s) must be within 1..={MAX_PAIRING_TTL_SECS}s"
            )));
        }

        let sid_raw: [u8; 16] = random_bytes()?;
        let challenge_raw: [u8; 16] = random_bytes()?;
        let pin_bytes = generate_csprng_6digit_pin()?;

        Ok(Self {
            session_id: bytes_to_hex(&sid_raw),
            host_peer_id: host_peer_id.to_string(),
            host_ip: host_ip_addr,
            pin_bytes,
            challenge_nonce_hex: bytes_to_hex(&challenge_raw),
            created_epoch: now_epoch,
            ttl_secs,
            expires_epoch: now_epoch.saturating_add(ttl_secs),
            failed_attempts: 0,
            seen_peer_nonces: HashSet::new(),
        })
    }

    /// Returns the 6-digit OS-CSPRNG pairing PIN for local out-of-band display.
    #[must_use]
    pub fn pin(&self) -> &str {
        // `pin_bytes` is strictly ASCII digits `b'0'..=b'9'`.
        std::str::from_utf8(&self.pin_bytes).unwrap_or("000000")
    }

    /// Returns the unique pairing session ID (32-hex).
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the host peer ID.
    #[must_use]
    pub fn host_peer_id(&self) -> &str {
        &self.host_peer_id
    }

    /// Returns the validated host loopback/RFC1918 IP address.
    #[must_use]
    pub fn host_ip(&self) -> IpAddr {
        self.host_ip
    }

    /// Returns the 16-byte (32-hex) host challenge nonce.
    #[must_use]
    pub fn challenge_nonce_hex(&self) -> &str {
        &self.challenge_nonce_hex
    }

    /// Returns creation epoch seconds.
    #[must_use]
    pub fn created_epoch(&self) -> u64 {
        self.created_epoch
    }

    /// Returns expiry epoch seconds.
    #[must_use]
    pub fn expires_epoch(&self) -> u64 {
        self.expires_epoch
    }

    /// Returns `true` if `now_epoch` is strictly past `expires_epoch`.
    #[must_use]
    pub fn is_expired_at(&self, now_epoch: u64) -> bool {
        now_epoch > self.expires_epoch
    }

    /// Returns count of failed verification attempts recorded on this session.
    #[must_use]
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Builds a joining peer's HMAC-SHA256 challenge-response handshake token using the
    /// out-of-band 6-digit PIN (the raw PIN is never placed inside the returned payload).
    pub fn build_peer_response(
        session_id: &str,
        challenge_nonce_hex: &str,
        pin: &str,
        peer_id: &str,
        peer_ip: &str,
        now_epoch: u64,
    ) -> Result<LanPairingResponse> {
        validate_peer_id(peer_id)?;
        let validated_ip = parse_and_validate_pairing_ip(peer_ip)?;
        validate_six_digit_pin(pin)?;
        if !is_valid_hex_bytes(session_id, 16) || !is_valid_hex_bytes(challenge_nonce_hex, 16) {
            return Err(HeyHoError::InvalidFormat(
                "session_id and challenge_nonce_hex must be 32 lowercase hex characters".into(),
            ));
        }

        let peer_nonce_raw: [u8; 16] = random_bytes()?;
        let peer_nonce_hex = bytes_to_hex(&peer_nonce_raw);
        let canonical_ip = validated_ip.to_string();

        let mac_hex = compute_pairing_response_mac(
            pin.as_bytes(),
            session_id,
            challenge_nonce_hex,
            peer_id,
            &canonical_ip,
            &peer_nonce_hex,
            now_epoch,
        )?;

        Ok(LanPairingResponse {
            session_id: session_id.to_string(),
            peer_id: peer_id.to_string(),
            peer_ip: canonical_ip,
            peer_nonce_hex,
            response_mac_hex: mac_hex,
            timestamp_epoch: now_epoch,
        })
    }

    /// Verifies a peer's challenge-response token at the current system clock.
    pub fn verify_peer_response(
        &mut self,
        response: &LanPairingResponse,
    ) -> Result<PairedPeerGrant> {
        self.verify_peer_response_at(response, now_epoch_secs())
    }

    /// Verifies a peer's challenge-response token at an explicit UNIX epoch, enforcing:
    /// - max failed attempt cap ([`MAX_PAIRING_ATTEMPTS`]),
    /// - strict session TTL expiry,
    /// - strict RFC1918/loopback-only peer IP allowlist,
    /// - replay-nonce uniqueness,
    /// - constant-time HMAC-SHA256 response authentication.
    pub fn verify_peer_response_at(
        &mut self,
        response: &LanPairingResponse,
        now_epoch: u64,
    ) -> Result<PairedPeerGrant> {
        if self.failed_attempts >= MAX_PAIRING_ATTEMPTS {
            return Err(HeyHoError::SecurityViolation(format!(
                "LAN pairing session locked after {MAX_PAIRING_ATTEMPTS} failed PIN attempts"
            )));
        }
        if self.is_expired_at(now_epoch) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LAN pairing session TTL expired (now={now_epoch} > expires={})",
                self.expires_epoch
            )));
        }
        if !ct_eq(response.session_id.as_bytes(), self.session_id.as_bytes()) {
            return Err(HeyHoError::SecurityViolation(
                "LAN pairing session_id mismatch".into(),
            ));
        }

        validate_peer_id(&response.peer_id)?;
        let peer_ip = parse_and_validate_pairing_ip(&response.peer_ip)?;
        let canonical_ip = peer_ip.to_string();

        if !is_valid_hex_bytes(&response.peer_nonce_hex, 16) {
            return Err(HeyHoError::InvalidFormat(
                "LAN pairing peer_nonce_hex must be 32 hex characters".into(),
            ));
        }
        if response.timestamp_epoch > self.expires_epoch
            || now_epoch.abs_diff(response.timestamp_epoch) > self.ttl_secs
        {
            return Err(HeyHoError::SecurityViolation(
                "LAN pairing response timestamp outside active session TTL window".into(),
            ));
        }
        if self.seen_peer_nonces.contains(&response.peer_nonce_hex) {
            return Err(HeyHoError::SecurityViolation(format!(
                "LAN pairing replay detected: nonce '{}' already consumed",
                response.peer_nonce_hex
            )));
        }

        let expected_mac_hex = compute_pairing_response_mac(
            &self.pin_bytes,
            &self.session_id,
            &self.challenge_nonce_hex,
            &response.peer_id,
            &canonical_ip,
            &response.peer_nonce_hex,
            response.timestamp_epoch,
        )?;

        if !ct_eq(
            expected_mac_hex.as_bytes(),
            response.response_mac_hex.as_bytes(),
        ) {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            return Err(HeyHoError::IntegrityError(
                "LAN pairing PIN challenge-response HMAC verification failed".into(),
            ));
        }

        self.seen_peer_nonces
            .insert(response.peer_nonce_hex.clone());

        // Derive fresh 32-byte session key bound to both nonces, session_id, and peer identity
        // via RFC 5869 HKDF-SHA256 with domain-separated `PAIRING_SESSION_KEY_INFO` (distinct
        // from `PAIRING_CHALLENGE_INFO`), then zeroize IKM and raw key buffers immediately.
        let salt = format!("{}:{}", self.challenge_nonce_hex, response.peer_nonce_hex);
        let mut ikm =
            Vec::with_capacity(6 + 1 + self.session_id.len() + 1 + response.peer_id.len());
        ikm.extend_from_slice(&self.pin_bytes);
        ikm.push(b'|');
        ikm.extend_from_slice(self.session_id.as_bytes());
        ikm.push(b'|');
        ikm.extend_from_slice(response.peer_id.as_bytes());
        let mut session_key = hkdf_sha256(salt.as_bytes(), &ikm, PAIRING_SESSION_KEY_INFO, 32)?;
        let session_key_hex = bytes_to_hex(&session_key);
        zeroize_bytes(&mut ikm);
        zeroize_bytes(&mut session_key);

        Ok(PairedPeerGrant {
            session_id: self.session_id.clone(),
            peer_id: response.peer_id.clone(),
            peer_ip,
            session_key_hex,
            paired_at_epoch: now_epoch,
        })
    }
}

/// Generates a uniformly distributed 6-digit PIN (`000000`..`999999`) from the OS CSPRNG
/// using rejection sampling (`v < 4_294_000_000`) to eliminate modulo bias.
fn generate_csprng_6digit_pin() -> Result<[u8; 6]> {
    const LIMIT: u32 = 4_294_000_000; // Largest multiple of 1_000_000 <= u32::MAX
    loop {
        let raw: [u8; 4] = random_bytes()?;
        let val = u32::from_be_bytes(raw);
        if val < LIMIT {
            let mut n = val % 1_000_000;
            let mut out = [b'0'; 6];
            for idx in (0..6).rev() {
                out[idx] = b'0' + (n % 10) as u8;
                n /= 10;
            }
            return Ok(out);
        }
    }
}

fn validate_six_digit_pin(pin: &str) -> Result<()> {
    let b = pin.as_bytes();
    if b.len() != 6 || !b.iter().all(u8::is_ascii_digit) {
        return Err(HeyHoError::SecurityViolation(
            "LAN pairing PIN must be exactly 6 ASCII digits".into(),
        ));
    }
    Ok(())
}

fn compute_pairing_response_mac(
    pin_bytes: &[u8],
    session_id: &str,
    challenge_nonce_hex: &str,
    peer_id: &str,
    canonical_peer_ip: &str,
    peer_nonce_hex: &str,
    timestamp_epoch: u64,
) -> Result<String> {
    // Domain-separated RFC 5869 HKDF challenge key bound to `session_id:challenge_nonce_hex`,
    // authenticating a length-prefixed transcript so the raw 6-digit PIN never crosses the wire.
    let salt = format!("{session_id}:{challenge_nonce_hex}");
    let mut mac_key = hkdf_sha256(salt.as_bytes(), pin_bytes, PAIRING_CHALLENGE_INFO, 32)?;

    let mut transcript = Vec::new();
    append_lp(&mut transcript, b"HHPAIR1");
    append_lp(&mut transcript, session_id.as_bytes());
    append_lp(&mut transcript, challenge_nonce_hex.as_bytes());
    append_lp(&mut transcript, peer_id.as_bytes());
    append_lp(&mut transcript, canonical_peer_ip.as_bytes());
    append_lp(&mut transcript, peer_nonce_hex.as_bytes());
    transcript.extend_from_slice(&timestamp_epoch.to_be_bytes());

    let mac = hmac_sha256(&mac_key, &transcript);
    zeroize_bytes(&mut mac_key);
    Ok(bytes_to_hex(&mac))
}

fn append_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn hash_lp_str(h: &mut Sha256, s: &str) {
    h.update(&(s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn req_str(v: &JsonValue, key: &str) -> Result<String> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| HeyHoError::InvalidFormat(format!("missing string field '{key}'")))
}

fn is_valid_hex_bytes(s: &str, byte_len: usize) -> bool {
    s.len() == byte_len * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_comment(id: &str, body: &str) -> ReviewComment {
        ReviewComment {
            id: id.to_string(),
            author: "Prof. Reviewer".to_string(),
            document_path: "chapters/ch4.md".to_string(),
            paragraph_index: 2,
            body: body.to_string(),
            created_epoch: 1_760_000_001,
            resolved: false,
        }
    }

    fn sample_change(id: &str, before: &str, after: &str) -> ReviewChange {
        ReviewChange {
            id: id.to_string(),
            author: "Prof. Reviewer".to_string(),
            document_path: "chapters/ch4.md".to_string(),
            paragraph_index: 2,
            before_text: before.to_string(),
            after_text: after.to_string(),
            rationale: "Tighten methodology phrasing".to_string(),
            created_epoch: 1_760_000_002,
        }
    }

    #[test]
    fn three_way_merge_cleanly_merges_disjoint_edits_insertions_and_convergent_fixes() {
        let base = "Paragraph one original.\n\nParagraph two original.\n\nParagraph three original.\n\nParagraph four original.";
        let ours = "Paragraph one revised by Author A.\n\nParagraph two convergent fix.\n\nParagraph three original.\n\nParagraph four original.";
        let theirs = "Paragraph one original.\n\nParagraph two convergent fix.\n\nParagraph three revised by Author B.\n\nParagraph four original.\n\nParagraph five appended by Author B.";

        let res = merge_three_way(base, ours, theirs);
        assert!(res.clean, "disjoint + convergent edits must merge cleanly");
        assert!(res.conflicts.is_empty());
        assert_eq!(
            res.merged,
            "Paragraph one revised by Author A.\n\nParagraph two convergent fix.\n\nParagraph three revised by Author B.\n\nParagraph four original.\n\nParagraph five appended by Author B."
        );
        assert!(res.ours_changes_applied >= 1);
        assert!(res.theirs_changes_applied >= 2);
    }

    #[test]
    fn three_way_merge_emits_deterministic_conflict_markers_with_zero_silent_loss() {
        let base = "Intro paragraph.\n\nShared methodology sentence.\n\nConclusion paragraph.";
        let ours = "Intro paragraph.\n\nAuthor A rewrote methodology with sensitivity focus.\n\nConclusion paragraph.";
        let theirs = "Intro paragraph.\n\nAuthor B rewrote methodology with precision focus.\n\nConclusion paragraph.";

        let res = merge_three_way(base, ours, theirs);
        assert!(!res.clean);
        assert_eq!(res.conflicts.len(), 1);

        let c = &res.conflicts[0];
        assert_eq!(c.index, 0);
        assert_eq!(c.base_paragraph, "Shared methodology sentence.");
        assert_eq!(
            c.ours_paragraph,
            "Author A rewrote methodology with sensitivity focus."
        );
        assert_eq!(
            c.theirs_paragraph,
            "Author B rewrote methodology with precision focus."
        );

        assert!(res.merged.contains("Intro paragraph."));
        assert!(res.merged.contains("<<<<<<< OURS"));
        assert!(res
            .merged
            .contains("Author A rewrote methodology with sensitivity focus."));
        assert!(res.merged.contains("||||||| BASE"));
        assert!(res.merged.contains("Shared methodology sentence."));
        assert!(res.merged.contains("======="));
        assert!(res
            .merged
            .contains("Author B rewrote methodology with precision focus."));
        assert!(res.merged.contains(">>>>>>> THEIRS"));
        assert!(res.merged.contains("Conclusion paragraph."));

        // Edit-vs-delete conflict also preserves both sides without silent loss
        let del_res = merge_three_way(
            "Keep A.\n\nParagraph B.\n\nKeep C.",
            "Keep A.\n\nEdited B.\n\nKeep C.",
            "Keep A.\n\nKeep C.",
        );
        assert!(!del_res.clean);
        assert_eq!(del_res.conflicts.len(), 1);
        assert_eq!(del_res.conflicts[0].base_paragraph, "Paragraph B.");
        assert_eq!(del_res.conflicts[0].ours_paragraph, "Edited B.");
        assert_eq!(del_res.conflicts[0].theirs_paragraph, "");
    }

    #[test]
    fn review_bundle_proofseal_verification_and_tamper_detection() {
        let base_doc = b"# Chapter 4\n\nMethods paragraph.\n";
        let sign_key = b"shared-editorial-review-hmac-key-2026";
        let mut meta = BTreeMap::new();
        meta.insert("round".into(), "1".into());

        let bundle = create_review_bundle(
            "rev-2026-001",
            "PhD Dissertation",
            "Prof. Reviewer",
            base_doc,
            vec![sample_comment("c1", "Clarify sample inclusion criterion.")],
            vec![sample_change(
                "ch1",
                "Methods paragraph.",
                "Methods paragraph revised.",
            )],
            meta,
            Some(sign_key),
        )
        .unwrap();

        // Valid verification with base document & signing key
        assert!(verify_review_bundle(&bundle, Some(base_doc), Some(sign_key)).is_ok());

        // JSON round-trip preserves ProofSeal & signature
        let roundtripped = ReviewBundle::from_json(&bundle.to_json()).unwrap();
        assert_eq!(roundtripped, bundle);
        assert!(verify_review_bundle(&roundtripped, Some(base_doc), Some(sign_key)).is_ok());

        // Tampering with comment body breaks ProofSeal digest
        let mut tampered_comment = bundle.clone();
        tampered_comment.comments[0].body.push_str(" [tampered]");
        assert!(matches!(
            verify_review_bundle(&tampered_comment, Some(base_doc), Some(sign_key)),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Tampering with proposed change breaks ProofSeal digest
        let mut tampered_change = bundle.clone();
        tampered_change.changes[0].after_text = "Injected text".into();
        assert!(matches!(
            verify_review_bundle(&tampered_change, None, None),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Wrong base document rejected
        assert!(matches!(
            verify_review_bundle(&bundle, Some(b"# Different document\n"), Some(sign_key)),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Wrong HMAC signing key rejected
        assert!(matches!(
            verify_review_bundle(&bundle, Some(base_doc), Some(b"wrong-signing-key")),
            Err(HeyHoError::IntegrityError(_))
        ));
    }

    #[test]
    fn encrypted_hhreview_bundle_roundtrip_and_tamper_rejection() {
        let base_doc = b"# Manuscript\n\nClinical cohort results.\n";
        let sign_key = b"review-signing-secret-key";
        let pass = "Review-Bundle-Passphrase-2026!";

        let bundle = create_review_bundle(
            "rev-enc-01",
            "Clinical Study",
            "Dr. Coauthor",
            base_doc,
            vec![sample_comment("c1", "Check Table 2 confidence interval.")],
            vec![sample_change(
                "ch1",
                "Clinical cohort results.",
                "Updated clinical cohort results.",
            )],
            BTreeMap::new(),
            Some(sign_key),
        )
        .unwrap();

        let sealed = seal_review_bundle_encrypted(&bundle, pass, 2_000).unwrap();
        assert!(sealed.starts_with(REVIEW_BUNDLE_ENCRYPTED_MAGIC));
        // Ciphertext must not leak plaintext review text
        assert!(!String::from_utf8_lossy(&sealed).contains("Check Table 2 confidence interval."));

        let opened = open_review_bundle_encrypted(&sealed, pass).unwrap();
        assert_eq!(opened, bundle);
        assert!(verify_review_bundle(&opened, Some(base_doc), Some(sign_key)).is_ok());

        // Wrong passphrase fails
        assert!(matches!(
            open_review_bundle_encrypted(&sealed, "WrongPassphrase!"),
            Err(HeyHoError::IntegrityError(_))
        ));

        // 1-bit tamper fails
        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(open_review_bundle_encrypted(&flipped, pass).is_err());

        // File atomic write/read round-trip
        let tmp_dir = std::env::temp_dir().join(format!(
            "heyho_collab_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let file_path = tmp_dir.join("feedback.hhreview");
        write_review_bundle_file(&file_path, &bundle, Some(pass), 2_000).unwrap();
        let from_disk = read_review_bundle_file(&file_path, Some(pass)).unwrap();
        assert_eq!(from_disk, bundle);
        assert!(read_review_bundle_file(&file_path, None).is_err());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn lan_pairing_pin_verify_public_ip_rejection_replay_and_ttl_enforcement() {
        let t0 = 1_760_000_000u64;

        // Public IPs, cloud metadata IP, and DNS names rejected at session initiation
        for bad_ip in [
            "8.8.8.8",
            "1.1.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "2001:4860:4860::8888",
            "cloud.example.com",
        ] {
            assert!(
                matches!(
                    LanPairingSession::initiate_at("host-laptop", bad_ip, 120, t0),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "host IP '{bad_ip}' should be rejected"
            );
        }

        // Valid RFC1918 host initiates session with 6-digit OS-CSPRNG PIN
        let mut session =
            LanPairingSession::initiate_at("host-laptop", "192.168.1.25", 120, t0).unwrap();
        assert_eq!(session.pin().len(), 6);
        assert!(session.pin().bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(session.host_ip().to_string(), "192.168.1.25");

        // Joining peer builds valid challenge-response on RFC1918 IP
        let resp = LanPairingSession::build_peer_response(
            session.session_id(),
            session.challenge_nonce_hex(),
            session.pin(),
            "coauthor-tablet",
            "192.168.1.42",
            t0 + 10,
        )
        .unwrap();
        // Raw PIN is never embedded inside response JSON fields
        assert_ne!(resp.response_mac_hex, session.pin());

        // Valid response verifies and yields a 32-byte (64-hex) HKDF session key
        let grant = session.verify_peer_response_at(&resp, t0 + 12).unwrap();
        assert_eq!(grant.peer_id, "coauthor-tablet");
        assert_eq!(grant.peer_ip.to_string(), "192.168.1.42");
        assert_eq!(grant.session_key_hex.len(), 64);

        // Replaying the exact same response nonce MUST be rejected
        assert!(matches!(
            session.verify_peer_response_at(&resp, t0 + 13),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Public IP in peer response MUST be rejected
        let mut spoofed_public = resp.clone();
        spoofed_public.peer_ip = "8.8.4.4".into();
        spoofed_public.peer_nonce_hex = "aa".repeat(16);
        assert!(matches!(
            session.verify_peer_response_at(&spoofed_public, t0 + 14),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            LanPairingSession::build_peer_response(
                session.session_id(),
                session.challenge_nonce_hex(),
                session.pin(),
                "attacker",
                "169.254.169.254",
                t0 + 15,
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Wrong PIN fails HMAC verification and increments failed_attempts
        let wrong_pin = if session.pin() == "000000" {
            "000001"
        } else {
            "000000"
        };
        let bad_resp = LanPairingSession::build_peer_response(
            session.session_id(),
            session.challenge_nonce_hex(),
            wrong_pin,
            "coauthor-tablet",
            "10.0.0.15",
            t0 + 20,
        )
        .unwrap();
        assert!(matches!(
            session.verify_peer_response_at(&bad_resp, t0 + 21),
            Err(HeyHoError::IntegrityError(_))
        ));
        assert_eq!(session.failed_attempts(), 1);

        // Expired TTL MUST be rejected even with the correct PIN
        let fresh_after_expiry = LanPairingSession::build_peer_response(
            session.session_id(),
            session.challenge_nonce_hex(),
            session.pin(),
            "late-peer",
            "127.0.0.1",
            t0 + 121,
        )
        .unwrap();
        assert!(session.is_expired_at(t0 + 121));
        assert!(matches!(
            session.verify_peer_response_at(&fresh_after_expiry, t0 + 121),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn rt1_merge_three_way_25000_paragraphs_fast_and_low_memory() {
        // Red-Team #7: 25,000-paragraph 3-way merges previously allocated a ~2.5 GiB quadratic DP
        // table and timed out. Test both unique paragraphs (edits at ends defeating prefix/suffix
        // strip) AND repeated paragraphs (defeating unique Patience anchors) to guarantee < 0.5s.
        let n = 25_000usize;
        let base_vec: Vec<String> = (0..n)
            .map(|i| format!("Paragraph {i} body text."))
            .collect();
        let mut ours_vec = base_vec.clone();
        let mut theirs_vec = base_vec.clone();
        ours_vec[0] = "Paragraph 0 edited by OURS.".into();
        ours_vec[12_500] = "Paragraph 12500 edited by OURS.".into();
        theirs_vec[n - 1] = "Paragraph 24999 edited by THEIRS.".into();

        let base = base_vec.join("\n\n");
        let ours = ours_vec.join("\n\n");
        let theirs = theirs_vec.join("\n\n");

        let t0 = std::time::Instant::now();
        let res = merge_three_way(&base, &ours, &theirs);
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_secs_f64() < 0.5,
            "25k-paragraph unique merge took too long: {elapsed:?}"
        );
        assert!(res.clean);
        assert_eq!(res.ours_changes_applied, 2);
        assert_eq!(res.theirs_changes_applied, 1);
        assert!(res.merged.contains("Paragraph 0 edited by OURS."));
        assert!(res.merged.contains("Paragraph 12500 edited by OURS."));
        assert!(res.merged.contains("Paragraph 24999 edited by THEIRS."));

        // Adversarial repeated-paragraph variant (zero unique anchors, edits at both ends):
        let rep_base: Vec<String> = (0..n)
            .map(|i| if i % 2 == 0 { "REPEAT_A" } else { "REPEAT_B" }.to_string())
            .collect();
        let mut rep_ours = rep_base.clone();
        let mut rep_theirs = rep_base.clone();
        rep_ours[0] = "OURS_HEAD".into();
        rep_theirs[n - 1] = "THEIRS_TAIL".into();

        let r_base = rep_base.join("\n\n");
        let r_ours = rep_ours.join("\n\n");
        let r_theirs = rep_theirs.join("\n\n");

        let t1 = std::time::Instant::now();
        let r_res = merge_three_way(&r_base, &r_ours, &r_theirs);
        let elapsed2 = t1.elapsed();
        assert!(
            elapsed2.as_secs_f64() < 0.5,
            "25k-paragraph repeated merge took too long: {elapsed2:?}"
        );
        assert!(r_res.clean);
        assert!(r_res.merged.starts_with("OURS_HEAD\n\n"));
        assert!(r_res.merged.ends_with("\n\nTHEIRS_TAIL"));
    }
}
