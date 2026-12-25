//! **PressForge** — PDF/A-2b pre-flight, Type-3 bitmap font inspector, spine calculator, and local print bridges.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; bounded `/FlateDecode` decompression (256 streams / 8 MiB total / 1 MiB per stream) blocking Zip-Bomb DoS; Ghostscript `-dSAFER` + `--` argument isolation; per-invocation isolated `soffice` temp profile with RFC 8089 `file:///` URI encoding and strict wall-clock timeouts
//! - **Key Public APIs:** `PaperStock`, `SpineCoverSpec`, `calculate_kdp_spine`, `PdfPreflightReport`, `inspect_pdf_bytes`, `find_ghostscript`, `convert_to_pdfa_2b`, `find_libreoffice`, `render_via_libreoffice_pdf`
//!
//! Inspects `.pdf` bytes (including compressed PDF 1.5+ `/FlateDecode` object streams) for header validity, Type-3 bitmap fonts, and PDF/A XMP metadata, computes paperback spine wrap geometry, and drives local `gs` and headless `soffice` converters safely for `.docx`/`.odt`/`.pdf` print verification.

use heyho_core::deflate::inflate_raw;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static LO_PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);
const DEFAULT_SUBPROCESS_TIMEOUT_SECS: u64 = 120;

/// Supported commercial print-on-demand paper stocks for spine-width calculation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperStock {
    White,
    Cream,
    PremiumColor,
    StandardColor,
}

impl PaperStock {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cream" => Self::Cream,
            "color" | "premium_color" | "premium" => Self::PremiumColor,
            "standard_color" => Self::StandardColor,
            _ => Self::White,
        }
    }

    /// Thickness per page in inches (KDP / IngramSpark published specs).
    #[must_use]
    pub fn inches_per_page(self) -> f64 {
        match self {
            Self::White => 0.002252,
            Self::Cream => 0.0025,
            Self::PremiumColor => 0.002347,
            Self::StandardColor => 0.002252,
        }
    }
}

/// Full cover wrap dimensions computed for KDP / IngramSpark paperback print.
#[derive(Clone, Debug)]
pub struct SpineCoverSpec {
    pub page_count: u32,
    pub trim_width_in: f64,
    pub trim_height_in: f64,
    pub bleed_in: f64,
    pub spine_width_in: f64,
    pub spine_width_mm: f64,
    pub total_cover_width_in: f64,
    pub total_cover_height_in: f64,
    pub spine_text_allowed: bool,
}

impl SpineCoverSpec {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "page_count".into(),
            JsonValue::Number(f64::from(self.page_count)),
        );
        m.insert(
            "trim_width_in".into(),
            JsonValue::Number(self.trim_width_in),
        );
        m.insert(
            "trim_height_in".into(),
            JsonValue::Number(self.trim_height_in),
        );
        m.insert("bleed_in".into(), JsonValue::Number(self.bleed_in));
        m.insert(
            "spine_width_in".into(),
            JsonValue::Number(self.spine_width_in),
        );
        m.insert(
            "spine_width_mm".into(),
            JsonValue::Number(self.spine_width_mm),
        );
        m.insert(
            "total_cover_width_in".into(),
            JsonValue::Number(self.total_cover_width_in),
        );
        m.insert(
            "total_cover_height_in".into(),
            JsonValue::Number(self.total_cover_height_in),
        );
        m.insert(
            "spine_text_allowed".into(),
            JsonValue::Bool(self.spine_text_allowed),
        );
        JsonValue::Object(m)
    }
}

/// Computes exact KDP / IngramSpark paperback spine and full wrap cover geometry.
pub fn calculate_kdp_spine(
    page_count: u32,
    trim_width_in: f64,
    trim_height_in: f64,
    stock: PaperStock,
    bleed_in: f64,
) -> Result<SpineCoverSpec> {
    if !(24..=828).contains(&page_count) {
        return Err(HeyHoError::InvalidFormat(format!(
            "KDP paperback page_count must be 24..=828 (got {page_count})"
        )));
    }
    if !trim_width_in.is_finite() || trim_width_in <= 0.0 || trim_width_in > 24.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "trim_width_in must be finite and in (0, 24] (got {trim_width_in})"
        )));
    }
    if !trim_height_in.is_finite() || trim_height_in <= 0.0 || trim_height_in > 24.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "trim_height_in must be finite and in (0, 24] (got {trim_height_in})"
        )));
    }
    if !bleed_in.is_finite() || bleed_in < 0.0 || bleed_in > 2.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "bleed_in must be finite and in [0, 2] (got {bleed_in})"
        )));
    }
    let spine_in = f64::from(page_count) * stock.inches_per_page();
    let spine_mm = spine_in * 25.4;
    let total_w = 2.0 * trim_width_in + spine_in + 2.0 * bleed_in;
    let total_h = trim_height_in + 2.0 * bleed_in;
    Ok(SpineCoverSpec {
        page_count,
        trim_width_in,
        trim_height_in,
        bleed_in,
        spine_width_in: (spine_in * 10_000.0).round() / 10_000.0,
        spine_width_mm: (spine_mm * 100.0).round() / 100.0,
        total_cover_width_in: (total_w * 10_000.0).round() / 10_000.0,
        total_cover_height_in: (total_h * 10_000.0).round() / 10_000.0,
        spine_text_allowed: page_count >= 79,
    })
}

/// Result of inspecting a PDF file for archival/print readiness.
#[derive(Clone, Debug)]
pub struct PdfPreflightReport {
    pub valid_pdf_header: bool,
    pub page_count_estimate: usize,
    pub type3_bitmap_fonts: usize,
    pub pdfa_xmp_present: bool,
    pub passed: bool,
    pub issues: Vec<String>,
}

impl PdfPreflightReport {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "valid_pdf_header".into(),
            JsonValue::Bool(self.valid_pdf_header),
        );
        m.insert(
            "page_count_estimate".into(),
            JsonValue::Number(self.page_count_estimate as f64),
        );
        m.insert(
            "type3_bitmap_fonts".into(),
            JsonValue::Number(self.type3_bitmap_fonts as f64),
        );
        m.insert(
            "pdfa_xmp_present".into(),
            JsonValue::Bool(self.pdfa_xmp_present),
        );
        m.insert("passed".into(), JsonValue::Bool(self.passed));
        m.insert(
            "issues".into(),
            JsonValue::Array(self.issues.iter().cloned().map(JsonValue::String).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Inspects raw PDF bytes (including PDF 1.5+ `/Type /XRef` and `/ObjStm` compressed
/// object streams via [`crate::pdf_toolkit::PdfDocument`], falling back to bounded
/// `/FlateDecode` scanning on unindexed fragments) for header validity, Type-3 bitmap fonts,
/// accurate page count, and PDF/A XMP metadata.
#[must_use]
pub fn inspect_pdf_bytes(bytes: &[u8]) -> PdfPreflightReport {
    let valid_pdf_header = bytes.starts_with(b"%PDF-");
    let raw_text = String::from_utf8_lossy(bytes);
    let (raw_pages, raw_type3, mut pdfa_part, mut pdfa_conf) = scan_pdf_text(&raw_text);

    let (page_count_estimate, type3) = if valid_pdf_header {
        if let Ok(doc) = crate::pdf_toolkit::PdfDocument::parse(bytes) {
            let exact_pages = doc
                .declared_page_count()
                .filter(|&c| c > 0)
                .unwrap_or_else(|| doc.page_count())
                .max(doc.page_count());
            let exact_type3 = doc.type3_bitmap_font_count().max(raw_type3);
            if !(pdfa_part && pdfa_conf) {
                for inflated in extract_flate_streams(bytes) {
                    let s = String::from_utf8_lossy(&inflated);
                    let (_, _, pp, pc) = scan_pdf_text(&s);
                    pdfa_part |= pp;
                    pdfa_conf |= pc;
                    if pdfa_part && pdfa_conf {
                        break;
                    }
                }
            }
            (exact_pages.max(1), exact_type3)
        } else {
            let mut pages = raw_pages;
            let mut t3_total = raw_type3;
            for inflated in extract_flate_streams(bytes) {
                let s = String::from_utf8_lossy(&inflated);
                let (p, t3, pp, pc) = scan_pdf_text(&s);
                pages += p;
                t3_total += t3;
                pdfa_part |= pp;
                pdfa_conf |= pc;
            }
            (pages.max(1), t3_total)
        }
    } else {
        (0, raw_type3)
    };

    let pdfa_xmp_present = pdfa_part && pdfa_conf;
    let mut issues = Vec::new();
    if !valid_pdf_header {
        issues.push("Missing %PDF- header signature".into());
    }
    if type3 > 0 {
        issues.push(format!(
            "Detected {type3} Type-3 bitmap font(s); vector TrueType/Type-42 fonts required"
        ));
    }
    let passed = valid_pdf_header && type3 == 0;
    PdfPreflightReport {
        valid_pdf_header,
        page_count_estimate,
        type3_bitmap_fonts: type3,
        pdfa_xmp_present,
        passed,
        issues,
    }
}

fn scan_pdf_text(text: &str) -> (usize, usize, bool, bool) {
    let raw_pages = text.matches("/Type /Page").count() + text.matches("/Type/Page").count();
    let pages_nodes = text.matches("/Type /Pages").count() + text.matches("/Type/Pages").count();
    let pages = raw_pages.saturating_sub(pages_nodes);
    let type3 = text.matches("/Subtype /Type3").count() + text.matches("/Subtype/Type3").count();
    let pdfa_part = text.contains("pdfaid:part");
    let pdfa_conf = text.contains("pdfaid:conformance");
    (pages, type3, pdfa_part, pdfa_conf)
}

fn extract_flate_streams(bytes: &[u8]) -> Vec<Vec<u8>> {
    // Bound stream count (256), cumulative inflated output (8 MiB), and per-stream cap (1 MiB)
    // so adversarial PDF 1.5+ `/FlateDecode` streams cannot exhaust memory during Type-3 font scanning.
    let mut results = Vec::new();
    let mut total_budget = 8 * 1024 * 1024usize;
    let mut pos = 0usize;
    while pos < bytes.len() && results.len() < 256 && total_budget > 0 {
        let Some(s_rel) = find_bytes(&bytes[pos..], b"stream") else {
            break;
        };
        let s_pos = pos + s_rel + b"stream".len();
        let mut data_start = s_pos;
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        } else {
            pos = s_pos;
            continue;
        }
        let Some(e_rel) = find_bytes(&bytes[data_start..], b"endstream") else {
            break;
        };
        let stream_bytes = &bytes[data_start..data_start + e_rel];
        // Zlib wrapper starts with CMF (0x78) + FLG where (CMF*256 + FLG) % 31 == 0
        if stream_bytes.len() > 6
            && stream_bytes[0] == 0x78
            && ((u16::from(stream_bytes[0]) * 256 + u16::from(stream_bytes[1])) % 31 == 0)
        {
            let cap = total_budget.min(1024 * 1024);
            if let Ok(inflated) = inflate_raw(&stream_bytes[2..], cap) {
                total_budget = total_budget.saturating_sub(inflated.len());
                results.push(inflated);
            }
        }
        pos = data_start + e_rel + b"endstream".len();
    }
    results
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Locates a local Ghostscript binary (`gs` / `gswin64c.exe` / `gswin32c.exe`) without network access.
#[must_use]
pub fn find_ghostscript() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &["gswin64c.exe", "gswin32c.exe", "gs.exe", "gs"]
    } else {
        &["/usr/bin/gs", "/usr/local/bin/gs", "gs"]
    };
    for cand in candidates {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Converts an existing PDF into archival ISO 19005-2 PDF/A-2b via local Ghostscript
/// with `-dSAFER`, `--` argument isolation, and a bounded subprocess timeout.
pub fn convert_to_pdfa_2b(input_pdf: &Path, output_pdf: &Path) -> Result<PdfPreflightReport> {
    let gs = find_ghostscript().ok_or_else(|| {
        HeyHoError::Other(
            "Ghostscript (`gs`) is not installed locally for PDF/A-2b conversion".into(),
        )
    })?;
    let mut cmd = Command::new(gs);
    // `-dSAFER` disables Ghostscript file-write/exec operators; `--` terminates option parsing so
    // an input filename starting with `-` cannot inject arbitrary Ghostscript flags.
    cmd.args([
        "-dSAFER",
        "-dPDFA=2",
        "-dBATCH",
        "-dNOPAUSE",
        "-dNOOUTERSAVE",
        "-sProcessColorModel=DeviceRGB",
        "-sColorConversionStrategy=RGB",
        "-sDEVICE=pdfwrite",
        "-dPDFACompatibilityPolicy=1",
    ])
    .arg(format!("-sOutputFile={}", output_pdf.display()))
    .arg("--")
    .arg(input_pdf);

    let output = run_command_with_timeout(
        &mut cmd,
        Duration::from_secs(DEFAULT_SUBPROCESS_TIMEOUT_SECS),
    )?;
    if !output.status.success() {
        return Err(HeyHoError::Other(format!(
            "Ghostscript PDF/A-2b conversion failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let out_bytes = fs::read(output_pdf)?;
    Ok(inspect_pdf_bytes(&out_bytes))
}

/// Locates a local headless LibreOffice binary across Linux, macOS, and Windows paths.
#[must_use]
pub fn find_libreoffice() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            "soffice.exe",
            "soffice",
            r"C:\Program Files\LibreOffice\program\soffice.exe",
            r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/Applications/LibreOffice.app/Contents/MacOS/soffice",
            "/usr/local/bin/soffice",
            "soffice",
        ]
    } else {
        &[
            "soffice",
            "libreoffice",
            "/usr/bin/soffice",
            "/usr/bin/libreoffice",
            "/usr/local/bin/soffice",
        ]
    };
    for cand in candidates {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Converts a `.docx` or `.odt` into a 1:1 print-rendered PDF using a unique per-invocation
/// isolated LibreOffice user profile, RFC 8089 `file:///` URI encoding, and bounded timeout.
pub fn render_via_libreoffice_pdf(input_doc: &Path, out_dir: &Path) -> Result<PathBuf> {
    let lo = find_libreoffice().ok_or_else(|| {
        HeyHoError::Other("LibreOffice (`soffice`) is not installed locally".into())
    })?;
    fs::create_dir_all(out_dir)?;
    let seq = LO_PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Unique per-invocation temp profile prevents concurrent headless `soffice` lock contention
    // and guarantees zero mutation of the caller's user home profile directory.
    let profile_dir = std::env::temp_dir().join(format!(
        "heyho_lo_profile_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    fs::create_dir_all(&profile_dir)?;
    let profile_uri = path_to_file_uri(&profile_dir);

    let mut cmd = Command::new(lo);
    cmd.arg(format!("-env:UserInstallation={profile_uri}"))
        .args([
            "--headless",
            "--norestore",
            "--nolockcheck",
            "--convert-to",
            "pdf",
            "--outdir",
        ])
        .arg(out_dir)
        .arg(input_doc);

    let res = run_command_with_timeout(
        &mut cmd,
        Duration::from_secs(DEFAULT_SUBPROCESS_TIMEOUT_SECS),
    );
    let _ = fs::remove_dir_all(&profile_dir);
    let output = res?;
    if !output.status.success() {
        return Err(HeyHoError::Other(format!(
            "LibreOffice conversion failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let stem = input_doc
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    Ok(out_dir.join(format!("{stem}.pdf")))
}

/// Formats a filesystem path as a percent-encoded RFC 8089 `file:///` URI (safe on Windows & spaces).
#[must_use]
pub(crate) fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let mut encoded = String::from("file://");
    if !stripped.starts_with('/') {
        encoded.push('/');
    }
    for b in stripped.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.' | '~' | ':') {
            encoded.push(ch);
        } else {
            encoded.push_str(&format!("%{:02X}", b));
        }
    }
    encoded
}

fn drain_pipe_bounded<R: std::io::Read>(mut reader: R, max_retained: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max_retained {
                    let take = (max_retained - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                }
                // Always keep draining until EOF so the child never deadlocks on a full OS pipe buffer.
            }
        }
    }
    out
}

/// Executes a child command with a strict wall-clock timeout using pure Rust `std`,
/// draining stdout/stderr concurrently so verbose outputs (e.g. 389-page `pdflatex` logs)
/// never deadlock on OS pipe buffers.
pub(crate) fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output> {
    const MAX_CAPTURED_PIPE_BYTES: usize = 4 * 1024 * 1024;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout_handle = child
        .stdout
        .take()
        .map(|s| thread::spawn(move || drain_pipe_bounded(s, MAX_CAPTURED_PIPE_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| thread::spawn(move || drain_pipe_bounded(s, MAX_CAPTURED_PIPE_BYTES)));

    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(HeyHoError::Other(format!(
                        "subprocess timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    };
    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdp_spine_math_and_text_threshold() {
        let small = calculate_kdp_spine(60, 6.0, 9.0, PaperStock::White, 0.125).unwrap();
        assert!(!small.spine_text_allowed);
        let big = calculate_kdp_spine(380, 6.0, 9.0, PaperStock::Cream, 0.125).unwrap();
        assert!(big.spine_text_allowed);
        assert!((big.spine_width_in - 0.95).abs() < 0.001);
        assert!(calculate_kdp_spine(10, 6.0, 9.0, PaperStock::White, 0.125).is_err());
        assert!(calculate_kdp_spine(100, f64::NAN, 9.0, PaperStock::White, 0.125).is_err());
        assert!(calculate_kdp_spine(100, 6.0, 9.0, PaperStock::White, -0.1).is_err());
    }

    #[test]
    fn pdf_preflight_catches_type3_and_passes_clean_pdf() {
        let clean = b"%PDF-1.7\n1 0 obj<< /Type /Page /Subtype /Type0 >>endobj\npdfaid:part pdfaid:conformance\n%%EOF";
        let rep = inspect_pdf_bytes(clean);
        assert!(rep.passed);
        assert!(rep.pdfa_xmp_present);

        let bad = b"%PDF-1.4\n1 0 obj<< /Type /Page /Subtype /Type3 >>endobj\n%%EOF";
        let rep_bad = inspect_pdf_bytes(bad);
        assert!(!rep_bad.passed);
        assert_eq!(rep_bad.type3_bitmap_fonts, 1);

        // RFC 8089 file URI encoding with spaces & Windows slashes
        assert_eq!(
            path_to_file_uri(Path::new("/tmp/my profile/dir")),
            "file:///tmp/my%20profile/dir"
        );
    }
}
