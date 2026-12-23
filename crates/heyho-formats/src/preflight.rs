//! Pure-Rust PDF/A-2b Ghostscript Pre-Flight, KDP/IngramSpark Spine & Trim Calculator,
//! Local LibreOffice (`soffice`) 1:1 Print Bridge, and Type-3 Bitmap Font Inspector.
//!
//! Zero external dependencies — built strictly on `heyho-core` and Rust `std`.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        m.insert("page_count".into(), JsonValue::Number(f64::from(self.page_count)));
        m.insert("trim_width_in".into(), JsonValue::Number(self.trim_width_in));
        m.insert("trim_height_in".into(), JsonValue::Number(self.trim_height_in));
        m.insert("bleed_in".into(), JsonValue::Number(self.bleed_in));
        m.insert("spine_width_in".into(), JsonValue::Number(self.spine_width_in));
        m.insert("spine_width_mm".into(), JsonValue::Number(self.spine_width_mm));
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
        m.insert("valid_pdf_header".into(), JsonValue::Bool(self.valid_pdf_header));
        m.insert(
            "page_count_estimate".into(),
            JsonValue::Number(self.page_count_estimate as f64),
        );
        m.insert(
            "type3_bitmap_fonts".into(),
            JsonValue::Number(self.type3_bitmap_fonts as f64),
        );
        m.insert("pdfa_xmp_present".into(), JsonValue::Bool(self.pdfa_xmp_present));
        m.insert("passed".into(), JsonValue::Bool(self.passed));
        m.insert(
            "issues".into(),
            JsonValue::Array(self.issues.iter().cloned().map(JsonValue::String).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Inspects raw PDF bytes for header validity, Type-3 bitmap fonts, page count, and PDF/A XMP.
#[must_use]
pub fn inspect_pdf_bytes(bytes: &[u8]) -> PdfPreflightReport {
    let valid_pdf_header = bytes.starts_with(b"%PDF-");
    let text = String::from_utf8_lossy(bytes);
    let page_count_estimate = text.matches("/Type /Page").count().saturating_sub(text.matches("/Type /Pages").count()).max(usize::from(valid_pdf_header));
    let type3_bitmap_fonts = text.matches("/Subtype /Type3").count() + text.matches("/Subtype/Type3").count();
    let pdfa_xmp_present = text.contains("pdfaid:part") && text.contains("pdfaid:conformance");
    let mut issues = Vec::new();
    if !valid_pdf_header {
        issues.push("Missing %PDF- header signature".into());
    }
    if type3_bitmap_fonts > 0 {
        issues.push(format!(
            "Detected {type3_bitmap_fonts} Type-3 bitmap font(s); vector TrueType/Type-42 fonts required"
        ));
    }
    let passed = valid_pdf_header && type3_bitmap_fonts == 0;
    PdfPreflightReport {
        valid_pdf_header,
        page_count_estimate,
        type3_bitmap_fonts,
        pdfa_xmp_present,
        passed,
        issues,
    }
}

/// Locates a local Ghostscript binary (`gs` / `/usr/bin/gs`) without network access.
#[must_use]
pub fn find_ghostscript() -> Option<PathBuf> {
    for cand in ["/usr/bin/gs", "/usr/local/bin/gs", "gs"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Converts an existing PDF into archival ISO 19005-2 PDF/A-2b via local Ghostscript (`-dPDFA=2`).
pub fn convert_to_pdfa_2b(input_pdf: &Path, output_pdf: &Path) -> Result<PdfPreflightReport> {
    let gs = find_ghostscript().ok_or_else(|| {
        HeyHoError::Other("Ghostscript (`gs`) is not installed locally for PDF/A-2b conversion".into())
    })?;
    let status = Command::new(gs)
        .args([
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
        .arg(input_pdf)
        .output()?;
    if !status.status.success() {
        return Err(HeyHoError::Other(format!(
            "Ghostscript PDF/A-2b conversion failed: {}",
            String::from_utf8_lossy(&status.stderr)
        )));
    }
    let out_bytes = fs::read(output_pdf)?;
    Ok(inspect_pdf_bytes(&out_bytes))
}

/// Locates a local headless LibreOffice binary (`soffice` / `libreoffice`) for 1:1 print bridge.
#[must_use]
pub fn find_libreoffice() -> Option<PathBuf> {
    for cand in ["soffice", "libreoffice", "/usr/bin/soffice", "/usr/bin/libreoffice"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

/// Converts a `.docx` or `.odt` into a 1:1 print-rendered PDF using an isolated local LibreOffice profile.
pub fn render_via_libreoffice_pdf(input_doc: &Path, out_dir: &Path) -> Result<PathBuf> {
    let lo = find_libreoffice().ok_or_else(|| {
        HeyHoError::Other("LibreOffice (`soffice`) is not installed locally".into())
    })?;
    fs::create_dir_all(out_dir)?;
    let profile_dir = out_dir.join(".lo_profile_isolated");
    fs::create_dir_all(&profile_dir)?;
    let status = Command::new(lo)
        .arg(format!("-env:UserInstallation=file://{}", profile_dir.display()))
        .args(["--headless", "--norestore", "--nolockcheck", "--convert-to", "pdf", "--outdir"])
        .arg(out_dir)
        .arg(input_doc)
        .output()?;
    let _ = fs::remove_dir_all(&profile_dir);
    if !status.status.success() {
        return Err(HeyHoError::Other(format!(
            "LibreOffice conversion failed: {}",
            String::from_utf8_lossy(&status.stderr)
        )));
    }
    let stem = input_doc
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("output");
    Ok(out_dir.join(format!("{stem}.pdf")))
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
    }
}
