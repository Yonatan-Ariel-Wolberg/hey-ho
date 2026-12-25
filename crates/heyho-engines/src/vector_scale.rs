// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **VectorPlot** & **PressForge** — 7-Medium Physical Scaling (`Business Card` -> `ISO A0`) & Optical/DPI Preflight.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; rejects `<!DOCTYPE`/`<!ENTITY` XXE declarations in SVG input; enforces XML well-formedness; bounds-checked binary header parsing with zero panics on truncated or malformed raster payloads.
//! - **Key Public APIs:** `MM_PER_INCH`, `PT_PER_INCH`, `PX_PER_INCH`, `PT_PER_MM`, `MM_PER_PT`, `PX_PER_MM`, `PhysicalMedium`, `MediumSpec`, `PHYSICAL_MEDIUM_SPECS`, `AuditStatus`, `OpticalFindingKind`, `OpticalFinding`, `OpticalAuditReport`, `EffectiveDpiReport`, `scale_svg_for_medium`, `scale_svg_with_bleed`, `audit_svg_optical_legibility`, `inspect_raster_dimensions`, `check_effective_raster_dpi`
//!
//! Scales SVGs across 7 physical media (`85 x 55 mm` Business Card to `841 x 1,189 mm` ISO A0
//! poster) with optional 3 mm bleed & crop marks, audits `viewBox -> mm -> pt` optical typography
//! and hairline-dropout floors across nested `<g transform>` trees, and computes Effective DPI.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::{validate_well_formed_xml, xml_escape, xml_unescape};
use std::collections::BTreeMap;

/// Exact ISO definition of millimetres per inch (`25.4 mm/in`).
pub const MM_PER_INCH: f64 = 25.4;
/// PostScript / Desktop Publishing points per inch (`72.0 pt/in`).
pub const PT_PER_INCH: f64 = 72.0;
/// W3C CSS / SVG reference pixels per inch (`96.0 px/in`).
pub const PX_PER_INCH: f64 = 96.0;
/// PostScript points per millimetre (`72.0 / 25.4 ≈ 2.834645669 pt/mm`).
pub const PT_PER_MM: f64 = PT_PER_INCH / MM_PER_INCH;
/// Millimetres per PostScript point (`25.4 / 72.0 ≈ 0.352777778 mm/pt`).
pub const MM_PER_PT: f64 = MM_PER_INCH / PT_PER_INCH;
/// W3C CSS reference pixels per millimetre (`96.0 / 25.4 ≈ 3.779527559 px/mm`).
pub const PX_PER_MM: f64 = PX_PER_INCH / MM_PER_INCH;

// ===========================================================================
// 1. Physical Medium Catalogue (Business Card -> ISO A0 Poster)
// ===========================================================================

/// Physical output medium spanning pocket print cards to ISO A0 conference posters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PhysicalMedium {
    BusinessCard,
    JournalSingleCol,
    JournalDoubleCol,
    A4Thesis,
    Slide16x9,
    IsoA1Poster,
    IsoA0Poster,
}

/// Complete physical dimension, bleed, typography/stroke floor, and DPI specification
/// for one [`PhysicalMedium`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MediumSpec {
    pub medium: PhysicalMedium,
    pub id: &'static str,
    pub display_name: &'static str,
    /// Trim width in millimetres.
    pub width_mm: f64,
    /// Trim height in millimetres.
    pub height_mm: f64,
    /// Standard print bleed per edge in millimetres (`3.0` for print-trimmed media, `0.0` otherwise).
    pub bleed_mm: f64,
    /// Minimum rendered body/tick/annotation font size in PostScript points (`pt`).
    pub min_body_font_pt: f64,
    /// Minimum rendered title/headline font size in PostScript points (`pt`).
    pub min_title_font_pt: f64,
    /// Minimum non-zero rendered stroke width in PostScript points (`pt`).
    pub min_stroke_pt: f64,
    /// Target publication raster resolution in DPI (`600` print, `300` slides/posters).
    pub target_dpi: u32,
    /// Hard minimum effective raster DPI floor before preflight failure (`300` or `150`).
    pub min_effective_dpi: u32,
}

/// Canonical specifications for all 7 multi-scale physical media.
pub const PHYSICAL_MEDIUM_SPECS: [MediumSpec; 7] = [
    MediumSpec {
        medium: PhysicalMedium::BusinessCard,
        id: "business_card",
        display_name: "Business Card (85 x 55 mm)",
        width_mm: 85.0,
        height_mm: 55.0,
        bleed_mm: 3.0,
        min_body_font_pt: 6.5,
        min_title_font_pt: 8.5,
        min_stroke_pt: 0.5,
        target_dpi: 600,
        min_effective_dpi: 300,
    },
    MediumSpec {
        medium: PhysicalMedium::JournalSingleCol,
        id: "journal_single_col",
        display_name: "Journal Single-Column (89 x 68 mm)",
        width_mm: 89.0,
        height_mm: 68.0,
        bleed_mm: 0.0,
        min_body_font_pt: 7.0,
        min_title_font_pt: 9.0,
        min_stroke_pt: 0.5,
        target_dpi: 600,
        min_effective_dpi: 300,
    },
    MediumSpec {
        medium: PhysicalMedium::JournalDoubleCol,
        id: "journal_double_col",
        display_name: "Journal Double-Column (183 x 120 mm)",
        width_mm: 183.0,
        height_mm: 120.0,
        bleed_mm: 0.0,
        min_body_font_pt: 7.5,
        min_title_font_pt: 10.0,
        min_stroke_pt: 0.6,
        target_dpi: 600,
        min_effective_dpi: 300,
    },
    MediumSpec {
        medium: PhysicalMedium::A4Thesis,
        id: "a4_thesis",
        display_name: "A4 Thesis Plate (160 x 110 mm)",
        width_mm: 160.0,
        height_mm: 110.0,
        bleed_mm: 0.0,
        min_body_font_pt: 8.0,
        min_title_font_pt: 11.0,
        min_stroke_pt: 0.75,
        target_dpi: 600,
        min_effective_dpi: 300,
    },
    MediumSpec {
        medium: PhysicalMedium::Slide16x9,
        id: "slide_16x9",
        display_name: "Presentation Slide 16:9 (338.67 x 190.5 mm)",
        width_mm: 338.67,
        height_mm: 190.5,
        bleed_mm: 0.0,
        min_body_font_pt: 14.0,
        min_title_font_pt: 24.0,
        min_stroke_pt: 1.25,
        target_dpi: 300,
        min_effective_dpi: 150,
    },
    MediumSpec {
        medium: PhysicalMedium::IsoA1Poster,
        id: "iso_a1_poster",
        display_name: "ISO A1 Conference Poster (594 x 841 mm)",
        width_mm: 594.0,
        height_mm: 841.0,
        bleed_mm: 3.0,
        min_body_font_pt: 20.0,
        min_title_font_pt: 56.0,
        min_stroke_pt: 1.5,
        target_dpi: 300,
        min_effective_dpi: 150,
    },
    MediumSpec {
        medium: PhysicalMedium::IsoA0Poster,
        id: "iso_a0_poster",
        display_name: "ISO A0 Conference Poster (841 x 1189 mm)",
        width_mm: 841.0,
        height_mm: 1189.0,
        bleed_mm: 3.0,
        min_body_font_pt: 24.0,
        min_title_font_pt: 72.0,
        min_stroke_pt: 2.0,
        target_dpi: 300,
        min_effective_dpi: 150,
    },
];

impl PhysicalMedium {
    /// Ordered array of all 7 supported physical media from smallest to largest.
    pub const ALL: [PhysicalMedium; 7] = [
        Self::BusinessCard,
        Self::JournalSingleCol,
        Self::JournalDoubleCol,
        Self::A4Thesis,
        Self::Slide16x9,
        Self::IsoA1Poster,
        Self::IsoA0Poster,
    ];

    /// Returns the canonical [`MediumSpec`] from [`PHYSICAL_MEDIUM_SPECS`].
    #[must_use]
    pub const fn spec(self) -> &'static MediumSpec {
        match self {
            Self::BusinessCard => &PHYSICAL_MEDIUM_SPECS[0],
            Self::JournalSingleCol => &PHYSICAL_MEDIUM_SPECS[1],
            Self::JournalDoubleCol => &PHYSICAL_MEDIUM_SPECS[2],
            Self::A4Thesis => &PHYSICAL_MEDIUM_SPECS[3],
            Self::Slide16x9 => &PHYSICAL_MEDIUM_SPECS[4],
            Self::IsoA1Poster => &PHYSICAL_MEDIUM_SPECS[5],
            Self::IsoA0Poster => &PHYSICAL_MEDIUM_SPECS[6],
        }
    }

    /// Canonical snake_case medium identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.spec().id
    }

    /// Parses a medium name or common alias (`business_card`, `single_col`, `a4_thesis`, `slide`, `a1`, `a0`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "business_card" | "businesscard" | "card" => Ok(Self::BusinessCard),
            "journal_single_col" | "single_col" | "single_column" | "journal_1col" => {
                Ok(Self::JournalSingleCol)
            }
            "journal_double_col" | "double_col" | "double_column" | "journal_2col" => {
                Ok(Self::JournalDoubleCol)
            }
            "a4_thesis" | "thesis" | "a4" | "a4_plate" => Ok(Self::A4Thesis),
            "slide_16x9" | "slide" | "16x9" | "beamer" | "presentation" => Ok(Self::Slide16x9),
            "iso_a1_poster" | "a1" | "iso_a1" | "poster_a1" => Ok(Self::IsoA1Poster),
            "iso_a0_poster" | "a0" | "iso_a0" | "poster_a0" | "poster" => Ok(Self::IsoA0Poster),
            other => Err(HeyHoError::InvalidFormat(format!(
                "PressForge unknown physical medium '{other}'"
            ))),
        }
    }
}

impl MediumSpec {
    /// Total physical width in mm, adding `2 * bleed_mm` when `include_bleed` is enabled.
    #[must_use]
    pub fn width_with_bleed_mm(&self, include_bleed: bool) -> f64 {
        if include_bleed && self.bleed_mm > 0.0 {
            self.width_mm + 2.0 * self.bleed_mm
        } else {
            self.width_mm
        }
    }

    /// Total physical height in mm, adding `2 * bleed_mm` when `include_bleed` is enabled.
    #[must_use]
    pub fn height_with_bleed_mm(&self, include_bleed: bool) -> f64 {
        if include_bleed && self.bleed_mm > 0.0 {
            self.height_mm + 2.0 * self.bleed_mm
        } else {
            self.height_mm
        }
    }

    /// Trim width converted to PostScript points (`pt`).
    #[must_use]
    pub fn width_pt(&self) -> f64 {
        self.width_mm * PT_PER_MM
    }

    /// Trim height converted to PostScript points (`pt`).
    #[must_use]
    pub fn height_pt(&self) -> f64 {
        self.height_mm * PT_PER_MM
    }

    /// Trim width converted to 96-DPI CSS/SVG reference pixels (`px`).
    #[must_use]
    pub fn width_px_96dpi(&self) -> f64 {
        self.width_mm * PX_PER_MM
    }

    /// Trim height converted to 96-DPI CSS/SVG reference pixels (`px`).
    #[must_use]
    pub fn height_px_96dpi(&self) -> f64 {
        self.height_mm * PX_PER_MM
    }

    /// Serialises this specification to a [`JsonValue`] object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("id".into(), JsonValue::String(self.id.into()));
        m.insert(
            "display_name".into(),
            JsonValue::String(self.display_name.into()),
        );
        m.insert("width_mm".into(), JsonValue::Number(self.width_mm));
        m.insert("height_mm".into(), JsonValue::Number(self.height_mm));
        m.insert("bleed_mm".into(), JsonValue::Number(self.bleed_mm));
        m.insert(
            "min_body_font_pt".into(),
            JsonValue::Number(self.min_body_font_pt),
        );
        m.insert(
            "min_title_font_pt".into(),
            JsonValue::Number(self.min_title_font_pt),
        );
        m.insert(
            "min_stroke_pt".into(),
            JsonValue::Number(self.min_stroke_pt),
        );
        m.insert(
            "target_dpi".into(),
            JsonValue::Number(f64::from(self.target_dpi)),
        );
        m.insert(
            "min_effective_dpi".into(),
            JsonValue::Number(f64::from(self.min_effective_dpi)),
        );
        JsonValue::Object(m)
    }
}

// ===========================================================================
// 2. Audit Status & Report Types
// ===========================================================================

/// Pass / Warn / Fail status for multi-scale optical legibility and raster DPI preflight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditStatus {
    Pass,
    Warn,
    Fail,
}

impl AuditStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Specific category of optical legibility finding discovered in an SVG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpticalFindingKind {
    InvalidSvg,
    MissingViewBox,
    BodyFontBelowFloor,
    TitleFontBelowFloor,
    StrokeWidthBelowFloor,
    EmbeddedRasterImage,
}

impl OpticalFindingKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSvg => "invalid_svg",
            Self::MissingViewBox => "missing_viewbox",
            Self::BodyFontBelowFloor => "body_font_below_floor",
            Self::TitleFontBelowFloor => "title_font_below_floor",
            Self::StrokeWidthBelowFloor => "stroke_width_below_floor",
            Self::EmbeddedRasterImage => "embedded_raster_image",
        }
    }
}

/// Single diagnostic finding from [`audit_svg_optical_legibility`].
#[derive(Clone, Debug, PartialEq)]
pub struct OpticalFinding {
    pub severity: AuditStatus,
    pub kind: OpticalFindingKind,
    pub element: String,
    pub measured_pt: Option<f64>,
    pub required_floor_pt: Option<f64>,
    pub message: String,
}

/// Physical optical legibility audit report for an SVG placed on a [`PhysicalMedium`].
#[derive(Clone, Debug, PartialEq)]
pub struct OpticalAuditReport {
    pub medium: PhysicalMedium,
    pub status: AuditStatus,
    pub viewbox_width: f64,
    pub viewbox_height: f64,
    pub target_width_mm: f64,
    pub target_height_mm: f64,
    /// Physical millimetres per SVG user unit under `xMidYMid meet`.
    pub mm_per_user_unit: f64,
    /// PostScript points (`1/72 in`) per SVG user unit under `xMidYMid meet`.
    pub pt_per_user_unit: f64,
    /// Ratio of physical scale vs nominal 96-DPI SVG pixel size (`< 1.0` = downscaled, `> 1.0` = upscaled).
    pub scale_factor: f64,
    pub text_elements_inspected: usize,
    pub stroke_elements_inspected: usize,
    pub min_rendered_font_pt: Option<f64>,
    pub max_rendered_font_pt: Option<f64>,
    pub min_rendered_stroke_pt: Option<f64>,
    pub findings: Vec<OpticalFinding>,
}

impl OpticalAuditReport {
    /// Returns `true` iff status is [`AuditStatus::Pass`].
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.status == AuditStatus::Pass
    }

    /// Serialises this optical audit report to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "medium".into(),
            JsonValue::String(self.medium.as_str().into()),
        );
        m.insert(
            "status".into(),
            JsonValue::String(self.status.as_str().into()),
        );
        m.insert(
            "viewbox_width".into(),
            JsonValue::Number(self.viewbox_width),
        );
        m.insert(
            "viewbox_height".into(),
            JsonValue::Number(self.viewbox_height),
        );
        m.insert(
            "target_width_mm".into(),
            JsonValue::Number(self.target_width_mm),
        );
        m.insert(
            "target_height_mm".into(),
            JsonValue::Number(self.target_height_mm),
        );
        m.insert(
            "mm_per_user_unit".into(),
            JsonValue::Number(self.mm_per_user_unit),
        );
        m.insert(
            "pt_per_user_unit".into(),
            JsonValue::Number(self.pt_per_user_unit),
        );
        m.insert("scale_factor".into(), JsonValue::Number(self.scale_factor));
        m.insert(
            "text_elements_inspected".into(),
            JsonValue::Number(self.text_elements_inspected as f64),
        );
        m.insert(
            "stroke_elements_inspected".into(),
            JsonValue::Number(self.stroke_elements_inspected as f64),
        );
        if let Some(v) = self.min_rendered_font_pt {
            m.insert("min_rendered_font_pt".into(), JsonValue::Number(v));
        }
        if let Some(v) = self.max_rendered_font_pt {
            m.insert("max_rendered_font_pt".into(), JsonValue::Number(v));
        }
        if let Some(v) = self.min_rendered_stroke_pt {
            m.insert("min_rendered_stroke_pt".into(), JsonValue::Number(v));
        }
        let findings = self
            .findings
            .iter()
            .map(|f| {
                let mut fm = BTreeMap::new();
                fm.insert(
                    "severity".into(),
                    JsonValue::String(f.severity.as_str().into()),
                );
                fm.insert("kind".into(), JsonValue::String(f.kind.as_str().into()));
                fm.insert("element".into(), JsonValue::String(f.element.clone()));
                if let Some(v) = f.measured_pt {
                    fm.insert("measured_pt".into(), JsonValue::Number(v));
                }
                if let Some(v) = f.required_floor_pt {
                    fm.insert("required_floor_pt".into(), JsonValue::Number(v));
                }
                fm.insert("message".into(), JsonValue::String(f.message.clone()));
                JsonValue::Object(fm)
            })
            .collect();
        m.insert("findings".into(), JsonValue::Array(findings));
        JsonValue::Object(m)
    }
}

/// Pure-Rust raster Effective-DPI preflight report returned by [`check_effective_raster_dpi`].
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveDpiReport {
    pub medium: PhysicalMedium,
    pub status: AuditStatus,
    pub format: Option<&'static str>,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub placed_width_mm: f64,
    pub placed_height_mm: f64,
    pub effective_dpi_x: f64,
    pub effective_dpi_y: f64,
    /// Bottleneck effective resolution (`effective_dpi_x.min(effective_dpi_y)`).
    pub effective_dpi: f64,
    pub target_dpi: u32,
    pub min_effective_dpi: u32,
    pub message: String,
    pub notes: Vec<String>,
}

impl EffectiveDpiReport {
    /// Returns `true` iff status is [`AuditStatus::Pass`].
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.status == AuditStatus::Pass
    }

    /// Serialises this Effective-DPI report to JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "medium".into(),
            JsonValue::String(self.medium.as_str().into()),
        );
        m.insert(
            "status".into(),
            JsonValue::String(self.status.as_str().into()),
        );
        m.insert(
            "format".into(),
            self.format
                .map(|f| JsonValue::String(f.into()))
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "pixel_width".into(),
            JsonValue::Number(f64::from(self.pixel_width)),
        );
        m.insert(
            "pixel_height".into(),
            JsonValue::Number(f64::from(self.pixel_height)),
        );
        m.insert(
            "placed_width_mm".into(),
            JsonValue::Number(self.placed_width_mm),
        );
        m.insert(
            "placed_height_mm".into(),
            JsonValue::Number(self.placed_height_mm),
        );
        m.insert(
            "effective_dpi_x".into(),
            JsonValue::Number(self.effective_dpi_x),
        );
        m.insert(
            "effective_dpi_y".into(),
            JsonValue::Number(self.effective_dpi_y),
        );
        m.insert(
            "effective_dpi".into(),
            JsonValue::Number(self.effective_dpi),
        );
        m.insert(
            "target_dpi".into(),
            JsonValue::Number(f64::from(self.target_dpi)),
        );
        m.insert(
            "min_effective_dpi".into(),
            JsonValue::Number(f64::from(self.min_effective_dpi)),
        );
        m.insert("message".into(), JsonValue::String(self.message.clone()));
        m.insert(
            "notes".into(),
            JsonValue::Array(
                self.notes
                    .iter()
                    .map(|n| JsonValue::String(n.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

// ===========================================================================
// 3. Physical SVG Medium Scaler (`scale_svg_for_medium`)
// ===========================================================================

/// Rewrites an SVG's root `<svg ...>` attributes to target an exact physical medium
/// (`width="<W>mm" height="<H>mm"`, `preserveAspectRatio="xMidYMid meet"`,
/// `shape-rendering="geometricPrecision"`, and valid `viewBox`).
///
/// When `include_bleed` is `true` and the medium defines a positive print bleed
/// (e.g., `3 mm` on [`PhysicalMedium::BusinessCard`], [`PhysicalMedium::IsoA1Poster`],
/// and [`PhysicalMedium::IsoA0Poster`]), the physical canvas and `viewBox` expand
/// symmetrically by `bleed_mm` per edge so artwork scale remains invariant, and a
/// press-ready bleed/trim border plus 8 corner crop marks are appended inside a
/// dedicated `<g id="pressforge-bleed-marks" data-pressforge-bleed="true">` layer.
pub fn scale_svg_for_medium(
    svg: &str,
    medium: PhysicalMedium,
    include_bleed: bool,
) -> Result<String> {
    let spec = medium.spec();
    let bleed_mm = if include_bleed { spec.bleed_mm } else { 0.0 };
    scale_svg_with_bleed(svg, medium, bleed_mm)
}

const MAX_SVG_COORD: f64 = 1.0e9;

fn check_svg_coord_bound(val: f64, label: &str) -> Result<f64> {
    if !val.is_finite() || val.abs() > MAX_SVG_COORD {
        return Err(HeyHoError::InvalidFormat(format!(
            "SVG {label} ({val}) must be finite and within +/-{MAX_SVG_COORD:.0e}"
        )));
    }
    Ok(val)
}

fn check_svg_positive_bound(val: f64, label: &str) -> Result<f64> {
    if !val.is_finite() || val <= 0.0 || val > MAX_SVG_COORD {
        return Err(HeyHoError::InvalidFormat(format!(
            "SVG {label} ({val}) must be finite and within (0, {MAX_SVG_COORD:.0e}]"
        )));
    }
    Ok(val)
}

/// Rewrites an SVG's root `<svg ...>` attributes for `medium` using an explicit
/// `bleed_mm` per-side margin (`>= 0.0`).
pub fn scale_svg_with_bleed(svg: &str, medium: PhysicalMedium, bleed_mm: f64) -> Result<String> {
    if !bleed_mm.is_finite() || bleed_mm < 0.0 || bleed_mm > 50.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "bleed_mm must be finite and within 0..=50 mm, got {bleed_mm}"
        )));
    }
    let lower = svg.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(HeyHoError::SecurityViolation(
            "DOCTYPE/ENTITY declarations are forbidden in SVG scaling input".into(),
        ));
    }
    validate_well_formed_xml(svg)?;

    let root = locate_root_svg(svg)?;
    let spec = medium.spec();

    let (vb_x, vb_y, vb_w, vb_h) = resolve_svg_viewbox(&root.attrs, spec)?;
    let total_w_mm = spec.width_mm + 2.0 * bleed_mm;
    let total_h_mm = spec.height_mm + 2.0 * bleed_mm;

    let (out_vb_x, out_vb_y, out_vb_w, out_vb_h, bleed_overlay) = if bleed_mm > 0.0 {
        // Under `preserveAspectRatio="xMidYMid meet"`, uniform scale inside trim is
        // `s = min(trim_w_mm / vb_w, trim_h_mm / vb_h)`. Expanding the viewBox first to the
        // centered trim frame and then outward by `bleed_u = bleed_mm / s` keeps artwork 1:1.
        let scale_mm_per_unit = (spec.width_mm / vb_w).min(spec.height_mm / vb_h);
        if !scale_mm_per_unit.is_finite() || scale_mm_per_unit <= 0.0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "SVG scale_mm_per_unit ({scale_mm_per_unit}) is non-finite or non-positive"
            )));
        }
        let trim_w_u = check_svg_positive_bound(spec.width_mm / scale_mm_per_unit, "trim_w_u")?;
        let trim_h_u = check_svg_positive_bound(spec.height_mm / scale_mm_per_unit, "trim_h_u")?;
        let bleed_u = check_svg_positive_bound(bleed_mm / scale_mm_per_unit, "bleed_u")?;

        let trim_x = check_svg_coord_bound(vb_x - (trim_w_u - vb_w) * 0.5, "trim_x")?;
        let trim_y = check_svg_coord_bound(vb_y - (trim_h_u - vb_h) * 0.5, "trim_y")?;
        let new_vb_x = check_svg_coord_bound(trim_x - bleed_u, "out_vb_x")?;
        let new_vb_y = check_svg_coord_bound(trim_y - bleed_u, "out_vb_y")?;
        let new_vb_w = check_svg_positive_bound(trim_w_u + 2.0 * bleed_u, "out_vb_w")?;
        let new_vb_h = check_svg_positive_bound(trim_h_u + 2.0 * bleed_u, "out_vb_h")?;

        // Hairline press registration stroke: 0.25 pt expressed in SVG user units.
        let crop_sw = check_svg_positive_bound((0.25 * MM_PER_PT) / scale_mm_per_unit, "crop_sw")?;
        let guide_sw =
            check_svg_positive_bound((0.35 * MM_PER_PT) / scale_mm_per_unit, "guide_sw")?;
        let dash = check_svg_positive_bound((1.5 * MM_PER_PT) / scale_mm_per_unit, "dash")?;
        let crop_gap = check_svg_positive_bound(bleed_u * 0.25, "crop_gap")?;

        let tx0 = trim_x;
        let ty0 = trim_y;
        let tx1 = check_svg_coord_bound(trim_x + trim_w_u, "tx1")?;
        let ty1 = check_svg_coord_bound(trim_y + trim_h_u, "ty1")?;
        let bx0 = new_vb_x;
        let by0 = new_vb_y;
        let bx1 = check_svg_coord_bound(new_vb_x + new_vb_w, "bx1")?;
        let by1 = check_svg_coord_bound(new_vb_y + new_vb_h, "by1")?;
        let tl_hx = check_svg_coord_bound(tx0 - crop_gap, "tl_hx")?;
        let tl_vy = check_svg_coord_bound(ty0 - crop_gap, "tl_vy")?;
        let tr_hx = check_svg_coord_bound(tx1 + crop_gap, "tr_hx")?;
        let bl_vy = check_svg_coord_bound(ty1 + crop_gap, "bl_vy")?;

        let overlay = format!(
            concat!(
                "  <g id=\"pressforge-bleed-marks\" data-pressforge-bleed=\"true\" fill=\"none\">\n",
                "    <rect x=\"{bx0:.3}\" y=\"{by0:.3}\" width=\"{new_vb_w:.3}\" height=\"{new_vb_h:.3}\" stroke=\"#e11d48\" stroke-width=\"{guide_sw:.4}\" stroke-dasharray=\"{dash:.3},{dash:.3}\" data-guide=\"bleed-box\"/>\n",
                "    <rect x=\"{tx0:.3}\" y=\"{ty0:.3}\" width=\"{trim_w_u:.3}\" height=\"{trim_h_u:.3}\" stroke=\"#0284c7\" stroke-width=\"{guide_sw:.4}\" stroke-dasharray=\"{dash:.3},{dash:.3}\" data-guide=\"trim-box\"/>\n",
                // Top-left crop marks
                "    <line x1=\"{bx0:.3}\" y1=\"{ty0:.3}\" x2=\"{tl_hx:.3}\" y2=\"{ty0:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"tl-h\"/>\n",
                "    <line x1=\"{tx0:.3}\" y1=\"{by0:.3}\" x2=\"{tx0:.3}\" y2=\"{tl_vy:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"tl-v\"/>\n",
                // Top-right crop marks
                "    <line x1=\"{tr_hx:.3}\" y1=\"{ty0:.3}\" x2=\"{bx1:.3}\" y2=\"{ty0:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"tr-h\"/>\n",
                "    <line x1=\"{tx1:.3}\" y1=\"{by0:.3}\" x2=\"{tx1:.3}\" y2=\"{tl_vy:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"tr-v\"/>\n",
                // Bottom-left crop marks
                "    <line x1=\"{bx0:.3}\" y1=\"{ty1:.3}\" x2=\"{tl_hx:.3}\" y2=\"{ty1:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"bl-h\"/>\n",
                "    <line x1=\"{tx0:.3}\" y1=\"{bl_vy:.3}\" x2=\"{tx0:.3}\" y2=\"{by1:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"bl-v\"/>\n",
                // Bottom-right crop marks
                "    <line x1=\"{tr_hx:.3}\" y1=\"{ty1:.3}\" x2=\"{bx1:.3}\" y2=\"{ty1:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"br-h\"/>\n",
                "    <line x1=\"{tx1:.3}\" y1=\"{bl_vy:.3}\" x2=\"{tx1:.3}\" y2=\"{by1:.3}\" stroke=\"#000000\" stroke-width=\"{crop_sw:.4}\" data-crop-mark=\"br-v\"/>\n",
                "  </g>\n"
            ),
            bx0 = bx0,
            by0 = by0,
            bx1 = bx1,
            by1 = by1,
            tx0 = tx0,
            ty0 = ty0,
            tx1 = tx1,
            ty1 = ty1,
            new_vb_w = new_vb_w,
            new_vb_h = new_vb_h,
            trim_w_u = trim_w_u,
            trim_h_u = trim_h_u,
            guide_sw = guide_sw,
            crop_sw = crop_sw,
            dash = dash,
            tl_hx = tl_hx,
            tl_vy = tl_vy,
            tr_hx = tr_hx,
            bl_vy = bl_vy,
        );
        (new_vb_x, new_vb_y, new_vb_w, new_vb_h, Some(overlay))
    } else {
        (
            check_svg_coord_bound(vb_x, "out_vb_x")?,
            check_svg_coord_bound(vb_y, "out_vb_y")?,
            check_svg_positive_bound(vb_w, "out_vb_w")?,
            check_svg_positive_bound(vb_h, "out_vb_h")?,
            None,
        )
    };

    // Build clean root `<svg ...>` attribute list with zero duplicate keys and strict XSS sanitization.
    // Always pin root `xmlns` to the SVG namespace (never inheriting a hostile foreign default namespace).
    let mut new_attrs: Vec<(String, String)> = Vec::new();
    new_attrs.push(("xmlns".into(), "http://www.w3.org/2000/svg".to_string()));
    new_attrs.push((
        "width".into(),
        format!("{}mm", format_clean_num(total_w_mm)),
    ));
    new_attrs.push((
        "height".into(),
        format!("{}mm", format_clean_num(total_h_mm)),
    ));
    new_attrs.push((
        "viewBox".into(),
        format!(
            "{} {} {} {}",
            format_clean_num(out_vb_x),
            format_clean_num(out_vb_y),
            format_clean_num(out_vb_w),
            format_clean_num(out_vb_h)
        ),
    ));
    new_attrs.push(("preserveAspectRatio".into(), "xMidYMid meet".into()));
    new_attrs.push(("shape-rendering".into(), "geometricPrecision".into()));
    new_attrs.push(("data-physical-medium".into(), spec.id.into()));
    if bleed_mm > 0.0 {
        new_attrs.push(("data-bleed-mm".into(), format_clean_num(bleed_mm)));
    }

    for (k, v) in &root.attrs {
        if matches!(
            k.as_str(),
            "xmlns"
                | "width"
                | "height"
                | "viewBox"
                | "preserveAspectRatio"
                | "shape-rendering"
                | "data-physical-medium"
                | "data-bleed-mm"
        ) {
            continue;
        }
        if !is_safe_svg_attribute("svg", k, v) {
            continue;
        }
        new_attrs.push((k.clone(), v.clone()));
    }

    let mut open_tag = String::from("<svg");
    for (k, v) in &new_attrs {
        open_tag.push(' ');
        open_tag.push_str(k);
        open_tag.push_str("=\"");
        open_tag.push_str(&xml_escape(v));
        open_tag.push('"');
    }

    let prefix = &svg[..root.tag_start];
    let out = if root.self_closing {
        if let Some(overlay) = bleed_overlay {
            let suffix = &svg[root.tag_end..];
            format!("{prefix}{open_tag}>\n{overlay}</svg>{suffix}")
        } else {
            let suffix = &svg[root.tag_end..];
            format!("{prefix}{open_tag}/>{suffix}")
        }
    } else {
        let (close_pos, close_end) = find_last_svg_close_tag(svg)
            .ok_or_else(|| HeyHoError::InvalidFormat("SVG missing closing </svg> tag".into()))?;
        if close_pos < root.tag_end {
            return Err(HeyHoError::InvalidFormat(
                "malformed SVG structure: </svg> precedes <svg>".into(),
            ));
        }
        let raw_inner = &svg[root.tag_end..close_pos];
        let stripped_inner = strip_existing_bleed_group(raw_inner);
        let cleaned_inner =
            sanitize_svg_fragment_strict_with_root_attrs(&stripped_inner, &root.attrs);
        let trailing = &svg[close_end..];
        if let Some(overlay) = bleed_overlay {
            let sep = if cleaned_inner.ends_with('\n') {
                ""
            } else {
                "\n"
            };
            format!("{prefix}{open_tag}>{cleaned_inner}{sep}{overlay}</svg>{trailing}")
        } else {
            format!("{prefix}{open_tag}>{cleaned_inner}</svg>{trailing}")
        }
    };

    validate_well_formed_xml(&out)?;
    Ok(out)
}

// ===========================================================================
// 4. Physical Optical Legibility Auditor (`audit_svg_optical_legibility`)
// ===========================================================================

/// Audits an SVG's rendered optical legibility when printed or projected onto `medium`.
///
/// Computes the exact physical scale (`viewBox -> mm -> pt`) under `xMidYMid meet`,
/// inspects every visible `<text>`/`<tspan>` and every stroked vector primitive
/// (including inherited group attributes, inline `style="..."` properties, and nested
/// `transform="scale(...)"` / `matrix(...)` CTMs), and flags any rendered body text,
/// headline title, or stroke width falling below `medium.spec()` physical floors.
#[must_use]
pub fn audit_svg_optical_legibility(svg: &str, medium: PhysicalMedium) -> OpticalAuditReport {
    let spec = medium.spec();
    let mut findings: Vec<OpticalFinding> = Vec::new();

    if let Err(e) = validate_well_formed_xml(svg) {
        findings.push(OpticalFinding {
            severity: AuditStatus::Fail,
            kind: OpticalFindingKind::InvalidSvg,
            element: "svg".into(),
            measured_pt: None,
            required_floor_pt: None,
            message: format!("SVG failed XML well-formedness check: {e}"),
        });
        return OpticalAuditReport {
            medium,
            status: AuditStatus::Fail,
            viewbox_width: 0.0,
            viewbox_height: 0.0,
            target_width_mm: spec.width_mm,
            target_height_mm: spec.height_mm,
            mm_per_user_unit: 0.0,
            pt_per_user_unit: 0.0,
            scale_factor: 0.0,
            text_elements_inspected: 0,
            stroke_elements_inspected: 0,
            min_rendered_font_pt: None,
            max_rendered_font_pt: None,
            min_rendered_stroke_pt: None,
            findings,
        };
    }

    let root = match locate_root_svg(svg) {
        Ok(r) => r,
        Err(e) => {
            findings.push(OpticalFinding {
                severity: AuditStatus::Fail,
                kind: OpticalFindingKind::InvalidSvg,
                element: "svg".into(),
                measured_pt: None,
                required_floor_pt: None,
                message: format!("root <svg> not found: {e}"),
            });
            return OpticalAuditReport {
                medium,
                status: AuditStatus::Fail,
                viewbox_width: 0.0,
                viewbox_height: 0.0,
                target_width_mm: spec.width_mm,
                target_height_mm: spec.height_mm,
                mm_per_user_unit: 0.0,
                pt_per_user_unit: 0.0,
                scale_factor: 0.0,
                text_elements_inspected: 0,
                stroke_elements_inspected: 0,
                min_rendered_font_pt: None,
                max_rendered_font_pt: None,
                min_rendered_stroke_pt: None,
                findings,
            };
        }
    };

    let has_viewbox = root.attrs.iter().any(|(k, _)| k == "viewBox");
    if !has_viewbox {
        findings.push(OpticalFinding {
            severity: AuditStatus::Warn,
            kind: OpticalFindingKind::MissingViewBox,
            element: "svg".into(),
            measured_pt: None,
            required_floor_pt: None,
            message:
                "root <svg> lacks a viewBox attribute; inferred coordinate frame from width/height"
                    .into(),
        });
    }

    let (_, _, vb_w, vb_h) = match resolve_svg_viewbox(&root.attrs, spec) {
        Ok(vb) => vb,
        Err(e) => {
            findings.push(OpticalFinding {
                severity: AuditStatus::Fail,
                kind: OpticalFindingKind::InvalidSvg,
                element: "svg".into(),
                measured_pt: None,
                required_floor_pt: None,
                message: format!("invalid SVG viewBox/dimensions: {e}"),
            });
            return OpticalAuditReport {
                medium,
                status: AuditStatus::Fail,
                viewbox_width: 0.0,
                viewbox_height: 0.0,
                target_width_mm: spec.width_mm,
                target_height_mm: spec.height_mm,
                mm_per_user_unit: 0.0,
                pt_per_user_unit: 0.0,
                scale_factor: 0.0,
                text_elements_inspected: 0,
                stroke_elements_inspected: 0,
                min_rendered_font_pt: None,
                max_rendered_font_pt: None,
                min_rendered_stroke_pt: None,
                findings,
            };
        }
    };

    // Account for PressForge bleed expansion if `data-bleed-mm` was stamped onto the root SVG.
    let stamped_bleed_mm = attr_lookup(&root.attrs, "data-bleed-mm")
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0 && *v <= 50.0)
        .unwrap_or(0.0);
    let eff_w_mm = spec.width_mm + 2.0 * stamped_bleed_mm;
    let eff_h_mm = spec.height_mm + 2.0 * stamped_bleed_mm;

    // Exact `viewBox -> mm -> pt` physical CTM scale (`PT_PER_MM = 72/25.4`): converts SVG
    // user units to rendered PostScript points under `xMidYMid meet`, while `scale_factor`
    // compares physical output against nominal 96-DPI SVG pixels (`PX_PER_MM = 96/25.4`).
    let mm_per_user_unit = (eff_w_mm / vb_w).min(eff_h_mm / vb_h);
    let pt_per_user_unit = mm_per_user_unit * PT_PER_MM;
    let scale_factor = mm_per_user_unit * PX_PER_MM;

    #[derive(Clone)]
    struct InheritedState {
        tag: String,
        skip_subtree: bool,
        font_size_u: f64,
        stroke: Option<String>,
        stroke_width_u: f64,
        ctm_scale: f64,
    }

    let mut stack: Vec<InheritedState> = Vec::new();
    let mut text_elements_inspected = 0usize;
    let mut stroke_elements_inspected = 0usize;
    let mut min_font_pt: Option<f64> = None;
    let mut max_font_pt: Option<f64> = None;
    let mut min_stroke_pt: Option<f64> = None;
    let mut saw_explicit_title_marker = false;

    const EPS: f64 = 1e-3;

    // Walk every XML tag cleanly while skipping comments and CDATA blocks.
    let bytes = svg.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            pos += 1;
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            if let Some(rel) = find_subslice(&bytes[pos + 4..], b"-->") {
                pos = pos + 4 + rel + 3;
                continue;
            }
            break;
        }
        if bytes[pos..].starts_with(b"<![CDATA[") {
            if let Some(rel) = find_subslice(&bytes[pos + 9..], b"]]>") {
                pos = pos + 9 + rel + 3;
                continue;
            }
            break;
        }
        if bytes[pos..].starts_with(b"<?") {
            if let Some(rel) = find_subslice(&bytes[pos + 2..], b"?>") {
                pos = pos + 2 + rel + 2;
                continue;
            }
            break;
        }
        let Some(end) = find_tag_end_in_slice(bytes, pos + 1) else {
            break;
        };
        let raw_tag = &svg[pos + 1..end];
        pos = end + 1;

        let trimmed = raw_tag.trim();
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if let Some(closing) = trimmed.strip_prefix('/') {
            let close_name = local_tag_name(closing.trim());
            if let Some(idx) = stack.iter().rposition(|s| s.tag == close_name) {
                stack.truncate(idx);
            }
            continue;
        }

        let self_closing = trimmed.ends_with('/');
        let inner = if self_closing {
            trimmed[..trimmed.len() - 1].trim()
        } else {
            trimmed
        };
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let tag_name = local_tag_name(&inner[..name_end]).to_string();
        let attrs = parse_tag_attrs(&inner[name_end..]);
        let style_map = attr_lookup(&attrs, "style")
            .map(parse_inline_style)
            .unwrap_or_default();

        let parent = stack.last();
        let parent_skip = parent.is_some_and(|p| p.skip_subtree);
        let parent_font_u = parent.map_or(16.0, |p| p.font_size_u);
        let parent_stroke = parent.and_then(|p| p.stroke.clone());
        let parent_sw_u = parent.map_or(1.0, |p| p.stroke_width_u);
        let parent_ctm = parent.map_or(1.0, |p| p.ctm_scale);

        let is_hidden = prop_lookup(&attrs, &style_map, "display")
            .is_some_and(|v| v.eq_ignore_ascii_case("none"))
            || prop_lookup(&attrs, &style_map, "visibility")
                .is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
            || prop_lookup(&attrs, &style_map, "opacity")
                .and_then(|v| v.trim().parse::<f64>().ok())
                .is_some_and(|o| o <= 0.0);

        let is_bleed_layer = attr_lookup(&attrs, "data-pressforge-bleed")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        let is_non_rendered_container = matches!(
            tag_name.as_str(),
            "defs"
                | "marker"
                | "clipPath"
                | "mask"
                | "pattern"
                | "symbol"
                | "metadata"
                | "title"
                | "desc"
        );

        let skip_subtree = parent_skip || is_hidden || is_bleed_layer || is_non_rendered_container;

        // Propagate cumulative `<g transform>` CTM scale and CSS `font-size` (`em`/`%`
        // resolved against parent font size, inline `style` taking precedence over attributes).
        let local_scale = attr_lookup(&attrs, "transform")
            .map(parse_transform_min_scale)
            .unwrap_or(1.0);
        let eff_ctm = parent_ctm * local_scale;

        let explicit_font_raw = prop_lookup(&attrs, &style_map, "font-size");
        let eff_font_u = explicit_font_raw
            .and_then(|raw| parse_svg_length_user_units(raw, parent_font_u))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(parent_font_u);

        let explicit_stroke = prop_lookup(&attrs, &style_map, "stroke").map(str::to_string);
        let eff_stroke = explicit_stroke.or(parent_stroke);

        let explicit_sw_raw = prop_lookup(&attrs, &style_map, "stroke-width");
        let eff_sw_u = explicit_sw_raw
            .and_then(|raw| parse_svg_length_user_units(raw, eff_font_u))
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(parent_sw_u);

        if !skip_subtree {
            // 1. Embedded raster warning inside vector SVG
            if tag_name == "image" {
                findings.push(OpticalFinding {
                    severity: AuditStatus::Warn,
                    kind: OpticalFindingKind::EmbeddedRasterImage,
                    element: "image".into(),
                    measured_pt: None,
                    required_floor_pt: None,
                    message: "SVG embeds a raster <image>; verify effective DPI or convert to pure vector for 400%-3200% zoom sharpness".into(),
                });
            }

            // 2. Typography inspection on <text> (and <tspan> with explicit font-size override)
            let inspect_text =
                tag_name == "text" || (tag_name == "tspan" && explicit_font_raw.is_some());
            if inspect_text {
                let rendered_pt = eff_font_u * eff_ctm * pt_per_user_unit;
                text_elements_inspected += 1;
                min_font_pt = Some(min_font_pt.map_or(rendered_pt, |cur| cur.min(rendered_pt)));
                max_font_pt = Some(max_font_pt.map_or(rendered_pt, |cur| cur.max(rendered_pt)));

                let elem_id = attr_lookup(&attrs, "id")
                    .or_else(|| attr_lookup(&attrs, "class"))
                    .or_else(|| attr_lookup(&attrs, "data-role"))
                    .unwrap_or("");
                let elem_desc = if elem_id.is_empty() {
                    tag_name.clone()
                } else {
                    format!("{tag_name}({elem_id})")
                };
                let is_explicit_title = {
                    let lc = elem_id.to_ascii_lowercase();
                    lc.contains("title") || lc.contains("heading") || lc.contains("headline")
                };
                if is_explicit_title {
                    saw_explicit_title_marker = true;
                    if rendered_pt + EPS < spec.min_title_font_pt {
                        findings.push(OpticalFinding {
                            severity: AuditStatus::Fail,
                            kind: OpticalFindingKind::TitleFontBelowFloor,
                            element: elem_desc.clone(),
                            measured_pt: Some(rendered_pt),
                            required_floor_pt: Some(spec.min_title_font_pt),
                            message: format!(
                                "Title text renders at {rendered_pt:.2} pt on {}, below {:.1} pt title floor",
                                spec.display_name, spec.min_title_font_pt
                            ),
                        });
                    }
                }
                if rendered_pt + EPS < spec.min_body_font_pt {
                    findings.push(OpticalFinding {
                        severity: AuditStatus::Fail,
                        kind: OpticalFindingKind::BodyFontBelowFloor,
                        element: elem_desc,
                        measured_pt: Some(rendered_pt),
                        required_floor_pt: Some(spec.min_body_font_pt),
                        message: format!(
                            "Text renders at {rendered_pt:.2} pt on {}, below {:.1} pt optical body legibility floor",
                            spec.display_name, spec.min_body_font_pt
                        ),
                    });
                }
            }

            // 3. Visible stroke-width inspection on geometric primitives
            let is_shape = matches!(
                tag_name.as_str(),
                "path" | "line" | "polyline" | "polygon" | "rect" | "circle" | "ellipse"
            );
            if is_shape {
                let stroke_visible = eff_stroke.as_deref().is_some_and(|s| {
                    let t = s.trim();
                    !t.is_empty()
                        && !t.eq_ignore_ascii_case("none")
                        && !t.eq_ignore_ascii_case("transparent")
                });
                let stroke_opacity_zero = prop_lookup(&attrs, &style_map, "stroke-opacity")
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .is_some_and(|o| o <= 0.0);

                if stroke_visible && !stroke_opacity_zero && eff_sw_u > 0.0 {
                    // `vector-effect="non-scaling-stroke"` pins stroke width in CSS px (`72/96 pt`),
                    // bypassing both viewBox shrink and nested `<g transform>` CTM scaling.
                    let non_scaling = prop_lookup(&attrs, &style_map, "vector-effect")
                        .is_some_and(|v| v.eq_ignore_ascii_case("non-scaling-stroke"));
                    let rendered_stroke_pt = if non_scaling {
                        eff_sw_u * (PT_PER_INCH / PX_PER_INCH)
                    } else {
                        eff_sw_u * eff_ctm * pt_per_user_unit
                    };
                    stroke_elements_inspected += 1;
                    min_stroke_pt = Some(
                        min_stroke_pt.map_or(rendered_stroke_pt, |cur| cur.min(rendered_stroke_pt)),
                    );

                    if rendered_stroke_pt + EPS < spec.min_stroke_pt {
                        let elem_id = attr_lookup(&attrs, "id").unwrap_or("");
                        let elem_desc = if elem_id.is_empty() {
                            tag_name.clone()
                        } else {
                            format!("{tag_name}#{elem_id}")
                        };
                        findings.push(OpticalFinding {
                            severity: AuditStatus::Fail,
                            kind: OpticalFindingKind::StrokeWidthBelowFloor,
                            element: elem_desc,
                            measured_pt: Some(rendered_stroke_pt),
                            required_floor_pt: Some(spec.min_stroke_pt),
                            message: format!(
                                "Stroke renders at {rendered_stroke_pt:.2} pt on {}, below {:.2} pt hairline-dropout floor",
                                spec.display_name, spec.min_stroke_pt
                            ),
                        });
                    }
                }
            }
        }

        if !self_closing {
            stack.push(InheritedState {
                tag: tag_name,
                skip_subtree,
                font_size_u: eff_font_u,
                stroke: eff_stroke,
                stroke_width_u: eff_sw_u,
                ctm_scale: eff_ctm,
            });
        }
    }

    // If text exists and no explicit title marker was checked, warn when even the largest
    // text element stays below the medium's title floor.
    if !saw_explicit_title_marker {
        if let Some(max_pt) = max_font_pt {
            if max_pt + EPS < spec.min_title_font_pt {
                findings.push(OpticalFinding {
                    severity: AuditStatus::Warn,
                    kind: OpticalFindingKind::TitleFontBelowFloor,
                    element: "text(max)".into(),
                    measured_pt: Some(max_pt),
                    required_floor_pt: Some(spec.min_title_font_pt),
                    message: format!(
                        "Largest text renders at {max_pt:.2} pt on {}, below recommended {:.1} pt title floor",
                        spec.display_name, spec.min_title_font_pt
                    ),
                });
            }
        }
    }

    let status = if findings.iter().any(|f| f.severity == AuditStatus::Fail) {
        AuditStatus::Fail
    } else if findings.iter().any(|f| f.severity == AuditStatus::Warn) {
        AuditStatus::Warn
    } else {
        AuditStatus::Pass
    };

    OpticalAuditReport {
        medium,
        status,
        viewbox_width: vb_w,
        viewbox_height: vb_h,
        target_width_mm: spec.width_mm,
        target_height_mm: spec.height_mm,
        mm_per_user_unit,
        pt_per_user_unit,
        scale_factor,
        text_elements_inspected,
        stroke_elements_inspected,
        min_rendered_font_pt: min_font_pt,
        max_rendered_font_pt: max_font_pt,
        min_rendered_stroke_pt: min_stroke_pt,
        findings,
    }
}

// ===========================================================================
// 5. Pure-Rust Raster Header Inspector & Effective-DPI Preflight
// ===========================================================================

/// Pure-Rust zero-dependency binary header inspector extracting `(width_px, height_px, format)`
/// from **PNG** (`IHDR`), **JPEG** (`SOF0`/`SOF2` and other SOF markers), **BMP**
/// (`BITMAPINFOHEADER` / `BITMAPCOREHEADER`), and **GIF** (`GIF87a` / `GIF89a`).
///
/// Returns `None` on truncated, unsupported, or zero-dimension headers without panicking.
#[must_use]
pub fn inspect_raster_dimensions(bytes: &[u8]) -> Option<(u32, u32, &'static str)> {
    if let Some((w, h)) = parse_png_ihdr(bytes) {
        return Some((w, h, "PNG"));
    }
    if let Some((w, h)) = parse_jpeg_sof(bytes) {
        return Some((w, h, "JPEG"));
    }
    if let Some((w, h)) = parse_bmp_header(bytes) {
        return Some((w, h, "BMP"));
    }
    if let Some((w, h)) = parse_gif_header(bytes) {
        return Some((w, h, "GIF"));
    }
    None
}

// Pure-Rust PNG `IHDR` parser: verifies 8-byte signature + `IHDR` chunk length >= 13,
// then reads big-endian width (bytes 16..20) and height (bytes 20..24) with zero allocations.
fn parse_png_ihdr(bytes: &[u8]) -> Option<(u32, u32)> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() < 24 || bytes[..8] != PNG_SIG {
        return None;
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len < 13 || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height))
}

// Pure-Rust JPEG marker walker: skips SOI, `0xFF` padding bytes, and non-frame segments
// with checked length arithmetic until `SOF0` (0xC0) / `SOF2` (0xC2) exposes height & width.
fn parse_jpeg_sof(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return None;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return None;
        }
        let marker = bytes[pos];
        pos += 1;

        // Standalone markers with no 2-byte length field
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) || marker == 0xD8 {
            continue;
        }
        // EOI (0xD9) or SOS (0xDA) reached before finding any SOF frame header
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        if pos + 2 > bytes.len() {
            return None;
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos.checked_add(seg_len).is_none_or(|end| end > bytes.len()) {
            return None;
        }

        // SOF0 (0xC0 baseline), SOF1 (0xC1), SOF2 (0xC2 progressive), SOF3 (0xC3),
        // SOF5..SOF7, SOF9..SOF11, SOF13..SOF15 (excluding DHT 0xC4, JPG 0xC8, DAC 0xCC)
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof {
            if seg_len < 7 || pos + 7 > bytes.len() {
                return None;
            }
            let height = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            if width == 0 || height == 0 {
                return None;
            }
            return Some((width, height));
        }

        pos += seg_len;
    }
    None
}

fn parse_bmp_header(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 22 || &bytes[..2] != b"BM" {
        return None;
    }
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    if dib_size == 12 {
        // OS/2 BITMAPCOREHEADER (16-bit unsigned LE width & height)
        let width = u32::from(u16::from_le_bytes([bytes[18], bytes[19]]));
        let height = u32::from(u16::from_le_bytes([bytes[20], bytes[21]]));
        if width == 0 || height == 0 {
            return None;
        }
        return Some((width, height));
    }
    if dib_size >= 40 && bytes.len() >= 26 {
        // Windows BITMAPINFOHEADER / V4 / V5 (32-bit signed LE width & height; height may be negative for top-down)
        let width_i32 = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
        let height_i32 = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
        if width_i32 <= 0 || height_i32 == 0 {
            return None;
        }
        return Some((width_i32 as u32, height_i32.unsigned_abs()));
    }
    None
}

fn parse_gif_header(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    if &bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a" {
        return None;
    }
    let width = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let height = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height))
}

/// Checks the exact effective raster DPI of an embedded image placed at
/// `(placed_width_mm, placed_height_mm)` on `medium`, classifying it as
/// [`AuditStatus::Pass`] (`>= target_dpi`), [`AuditStatus::Warn`]
/// (`min_effective_dpi <= dpi < target_dpi`), or [`AuditStatus::Fail`]
/// (`< min_effective_dpi` or unreadable/invalid geometry).
#[must_use]
pub fn check_effective_raster_dpi(
    bytes: &[u8],
    placed_width_mm: f64,
    placed_height_mm: f64,
    medium: PhysicalMedium,
) -> EffectiveDpiReport {
    let spec = medium.spec();

    if !placed_width_mm.is_finite()
        || !placed_height_mm.is_finite()
        || placed_width_mm <= 0.0
        || placed_height_mm <= 0.0
    {
        return EffectiveDpiReport {
            medium,
            status: AuditStatus::Fail,
            format: inspect_raster_dimensions(bytes).map(|(_, _, f)| f),
            pixel_width: 0,
            pixel_height: 0,
            placed_width_mm,
            placed_height_mm,
            effective_dpi_x: 0.0,
            effective_dpi_y: 0.0,
            effective_dpi: 0.0,
            target_dpi: spec.target_dpi,
            min_effective_dpi: spec.min_effective_dpi,
            message: "Invalid placed physical dimensions (must be finite positive mm)".into(),
            notes: Vec::new(),
        };
    }

    let Some((pixel_width, pixel_height, format)) = inspect_raster_dimensions(bytes) else {
        return EffectiveDpiReport {
            medium,
            status: AuditStatus::Fail,
            format: None,
            pixel_width: 0,
            pixel_height: 0,
            placed_width_mm,
            placed_height_mm,
            effective_dpi_x: 0.0,
            effective_dpi_y: 0.0,
            effective_dpi: 0.0,
            target_dpi: spec.target_dpi,
            min_effective_dpi: spec.min_effective_dpi,
            message: "Unable to parse raster image dimensions (expected valid PNG, JPEG, BMP, or GIF header)".into(),
            notes: Vec::new(),
        };
    };

    // Effective resolution per axis (`px / (mm / 25.4)`); take `min(x, y)` as the bottleneck
    // DPI so anisotropic upscaling along either axis cannot hide print pixelation.
    let effective_dpi_x = f64::from(pixel_width) * MM_PER_INCH / placed_width_mm;
    let effective_dpi_y = f64::from(pixel_height) * MM_PER_INCH / placed_height_mm;
    let effective_dpi = effective_dpi_x.min(effective_dpi_y);

    let mut notes = Vec::new();
    if format == "JPEG" {
        notes.push(
            "Lossy JPEG container detected; prefer pure vector SVG/PDF or lossless PNG for charts and line art".into(),
        );
    }
    let aspect_ratio_skew =
        (effective_dpi_x / effective_dpi_y).max(effective_dpi_y / effective_dpi_x);
    if aspect_ratio_skew > 1.05 {
        notes.push(format!(
            "Anisotropic placement scaling detected (X={effective_dpi_x:.1} DPI vs Y={effective_dpi_y:.1} DPI; ratio {aspect_ratio_skew:.2}x)"
        ));
    }

    const EPS: f64 = 1e-6;
    let (status, message) = if effective_dpi + EPS < f64::from(spec.min_effective_dpi) {
        (
            AuditStatus::Fail,
            format!(
                "{format} ({pixel_width}x{pixel_height} px at {placed_width_mm:.1}x{placed_height_mm:.1} mm) yields {effective_dpi:.1} effective DPI, below {} DPI hard floor for {}",
                spec.min_effective_dpi, spec.display_name
            ),
        )
    } else if effective_dpi + EPS < f64::from(spec.target_dpi) {
        (
            AuditStatus::Warn,
            format!(
                "{format} ({pixel_width}x{pixel_height} px at {placed_width_mm:.1}x{placed_height_mm:.1} mm) yields {effective_dpi:.1} effective DPI (>= {} DPI floor, below {} DPI target for {})",
                spec.min_effective_dpi, spec.target_dpi, spec.display_name
            ),
        )
    } else {
        (
            AuditStatus::Pass,
            format!(
                "{format} ({pixel_width}x{pixel_height} px at {placed_width_mm:.1}x{placed_height_mm:.1} mm) yields {effective_dpi:.1} effective DPI (meets >= {} DPI target for {})",
                spec.target_dpi, spec.display_name
            ),
        )
    };

    EffectiveDpiReport {
        medium,
        status,
        format: Some(format),
        pixel_width,
        pixel_height,
        placed_width_mm,
        placed_height_mm,
        effective_dpi_x,
        effective_dpi_y,
        effective_dpi,
        target_dpi: spec.target_dpi,
        min_effective_dpi: spec.min_effective_dpi,
        message,
        notes,
    }
}

// ===========================================================================
// Internal XML / SVG Parsing & Geometry Helpers
// ===========================================================================

struct RootSvgSpan {
    tag_start: usize,
    tag_end: usize,
    self_closing: bool,
    attrs: Vec<(String, String)>,
}

fn locate_root_svg(svg: &str) -> Result<RootSvgSpan> {
    let bytes = svg.as_bytes();
    let mut pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos..].starts_with(b"<?") {
            let rel = find_subslice(&bytes[pos + 2..], b"?>")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML declaration".into()))?;
            pos = pos + 2 + rel + 2;
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            let rel = find_subslice(&bytes[pos + 4..], b"-->")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML comment".into()))?;
            pos = pos + 4 + rel + 3;
            continue;
        }
        if bytes[pos] != b'<' {
            return Err(HeyHoError::InvalidFormat(
                "unexpected character data before root <svg> element".into(),
            ));
        }
        let end = find_tag_end_in_slice(bytes, pos + 1)
            .ok_or_else(|| HeyHoError::InvalidFormat("unterminated root tag".into()))?;
        let raw_tag = svg[pos + 1..end].trim();
        let self_closing = raw_tag.ends_with('/');
        let inner = if self_closing {
            raw_tag[..raw_tag.len() - 1].trim()
        } else {
            raw_tag
        };
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let name = local_tag_name(&inner[..name_end]);
        if name != "svg" {
            return Err(HeyHoError::InvalidFormat(format!(
                "expected root <svg> element, found <{name}>"
            )));
        }
        let attrs = parse_tag_attrs(&inner[name_end..]);
        return Ok(RootSvgSpan {
            tag_start: pos,
            tag_end: end + 1,
            self_closing,
            attrs,
        });
    }

    Err(HeyHoError::InvalidFormat(
        "SVG document missing root <svg> element".into(),
    ))
}

fn resolve_svg_viewbox(
    attrs: &[(String, String)],
    spec: &MediumSpec,
) -> Result<(f64, f64, f64, f64)> {
    if let Some(vb) = attr_lookup(attrs, "viewBox") {
        let nums: Vec<f64> = vb
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|p| !p.is_empty())
            .map(str::parse::<f64>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| HeyHoError::InvalidFormat(format!("malformed SVG viewBox '{vb}'")))?;
        if nums.len() != 4 {
            return Err(HeyHoError::InvalidFormat(format!(
                "SVG viewBox '{vb}' must contain 4 finite numbers with positive width and height"
            )));
        }
        let vx = check_svg_coord_bound(nums[0], "viewBox min-x")?;
        let vy = check_svg_coord_bound(nums[1], "viewBox min-y")?;
        let vw = check_svg_positive_bound(nums[2], "viewBox width")?;
        let vh = check_svg_positive_bound(nums[3], "viewBox height")?;
        return Ok((vx, vy, vw, vh));
    }

    let w_attr = attr_lookup(attrs, "width");
    let h_attr = attr_lookup(attrs, "height");
    match (w_attr, h_attr) {
        (Some(w_raw), Some(h_raw)) => {
            let w = parse_svg_length_user_units(w_raw, 16.0).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("invalid SVG width attribute '{w_raw}'"))
            })?;
            let h = parse_svg_length_user_units(h_raw, 16.0).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("invalid SVG height attribute '{h_raw}'"))
            })?;
            let vw = check_svg_positive_bound(w, "width")?;
            let vh = check_svg_positive_bound(h, "height")?;
            Ok((0.0, 0.0, vw, vh))
        }
        (None, None) => Ok((0.0, 0.0, spec.width_px_96dpi(), spec.height_px_96dpi())),
        _ => Err(HeyHoError::InvalidFormat(
            "SVG without viewBox must specify both positive width and height attributes".into(),
        )),
    }
}

fn parse_tag_attrs(raw: &str) -> Vec<(String, String)> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/' | b'"' | b'\'')
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = &raw[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                if i < bytes.len() {
                    let val = xml_unescape(&raw[val_start..i]);
                    out.push((name.to_string(), val));
                    i += 1;
                } else {
                    break;
                }
            }
        }
    }
    out
}

fn parse_inline_style(style: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for decl in style.split(';') {
        if let Some((k, v)) = decl.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.split("!important").next().unwrap_or(v).trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

fn attr_lookup<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn prop_lookup<'a>(
    attrs: &'a [(String, String)],
    style: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    // Inline `style` has higher CSS specificity than SVG presentation attributes.
    if let Some(v) = style.get(key) {
        return Some(v.as_str());
    }
    attr_lookup(attrs, key)
}

/// Converts a CSS/SVG length token (`px`, `pt`, `pc`, `mm`, `cm`, `in`, `em`, `rem`, `%`, or unitless)
/// into W3C SVG 2 user units (96-DPI CSS pixel basis).
fn parse_svg_length_user_units(raw: &str, parent_font_u: f64) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '+' | '-' | 'e' | 'E')))
        .unwrap_or(s.len());
    // Handle scientific notation suffix if `e`/`E` belongs to unit `em`
    let (num_str, unit_raw) = if s.ends_with("em") || s.ends_with("EM") {
        let idx = s
            .len()
            .saturating_sub(if s.ends_with("rem") || s.ends_with("REM") {
                3
            } else {
                2
            });
        (&s[..idx], &s[idx..])
    } else {
        (&s[..split], &s[split..])
    };

    let val: f64 = num_str.trim().parse().ok()?;
    if !val.is_finite() {
        return None;
    }
    match unit_raw.trim().to_ascii_lowercase().as_str() {
        "" | "px" => Some(val),
        "pt" => Some(val * (PX_PER_INCH / PT_PER_INCH)),
        "pc" => Some(val * 16.0),
        "mm" => Some(val * PX_PER_MM),
        "cm" => Some(val * (PX_PER_INCH / 2.54)),
        "in" => Some(val * PX_PER_INCH),
        "em" | "rem" => Some(val * parent_font_u),
        "%" => Some((val / 100.0) * parent_font_u),
        _ => None,
    }
}

/// Extracts the conservative (minimum) linear scale factor from an SVG `transform="..."` attribute.
fn parse_transform_min_scale(transform: &str) -> f64 {
    let mut scale = 1.0_f64;
    let lower = transform.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if let Some(open_rel) = lower[pos..].find('(') {
            let fn_name = lower[pos..pos + open_rel]
                .split(|c: char| !c.is_ascii_alphabetic())
                .next_back()
                .unwrap_or("");
            let arg_start = pos + open_rel + 1;
            let Some(close_rel) = lower[arg_start..].find(')') else {
                break;
            };
            let args: Vec<f64> = lower[arg_start..arg_start + close_rel]
                .split(|c: char| c.is_ascii_whitespace() || c == ',')
                .filter(|p| !p.is_empty())
                .filter_map(|p| p.parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .collect();

            match fn_name {
                "scale" => {
                    if args.len() == 1 {
                        let s = args[0].abs();
                        if s > 0.0 {
                            scale *= s;
                        }
                    } else if args.len() >= 2 {
                        let s = args[0].abs().min(args[1].abs());
                        if s > 0.0 {
                            scale *= s;
                        }
                    }
                }
                "matrix" if args.len() == 6 => {
                    // Column norms `||(a, b)||` and `||(c, d)||` of the 2x3 affine matrix yield
                    // conservative axis scale factors under arbitrary rotation + anisotropic scale.
                    let sx = args[0].hypot(args[1]);
                    let sy = args[2].hypot(args[3]);
                    let s = sx.min(sy);
                    if s > 0.0 {
                        scale *= s;
                    }
                }
                _ => {}
            }
            pos = arg_start + close_rel + 1;
        } else {
            break;
        }
    }
    scale
}

fn strip_existing_bleed_group(inner: &str) -> String {
    const MARKER: &str = "id=\"pressforge-bleed-marks\"";
    let Some(marker_pos) = inner.find(MARKER) else {
        return inner.to_string();
    };
    let Some(g_start) = inner[..marker_pos].rfind("<g") else {
        return inner.to_string();
    };
    let Some(g_end_rel) = inner[marker_pos..].find("</g>") else {
        return inner.to_string();
    };
    let g_end = marker_pos + g_end_rel + 4;
    let line_start = inner[..g_start].rfind('\n').map_or(g_start, |nl| {
        if inner[nl + 1..g_start].chars().all(char::is_whitespace) {
            nl + 1
        } else {
            g_start
        }
    });
    let after_end = if inner[g_end..].starts_with('\n') {
        g_end + 1
    } else {
        g_end
    };
    let mut out = String::with_capacity(inner.len());
    out.push_str(&inner[..line_start]);
    out.push_str(&inner[after_end..]);
    out
}

fn local_tag_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

fn find_last_svg_close_tag(svg: &str) -> Option<(usize, usize)> {
    let mut search_end = svg.len();
    while let Some(pos) = svg[..search_end].rfind("</") {
        if let Some(rel_gt) = svg[pos + 2..].find('>') {
            let tag_name = svg[pos + 2..pos + 2 + rel_gt].trim();
            if local_tag_name(tag_name).eq_ignore_ascii_case("svg") {
                return Some((pos, pos + 2 + rel_gt + 1));
            }
        }
        search_end = pos;
    }
    None
}

fn is_svg_namespace_uri(ns: &str) -> bool {
    let t = ns.trim();
    t.is_empty() || t.eq_ignore_ascii_case("http://www.w3.org/2000/svg")
}

fn is_blocked_svg_element(local_lower: &str) -> bool {
    matches!(
        local_lower,
        "script"
            | "style"
            | "foreignobject"
            | "iframe"
            | "object"
            | "embed"
            | "applet"
            | "handler"
            | "listener"
            | "set"
            | "animate"
            | "animatecolor"
            | "animatetransform"
            | "animatemotion"
            | "discard"
            | "html"
            | "head"
            | "body"
            | "base"
            | "link"
            | "meta"
            | "img"
            | "picture"
            | "source"
            | "video"
            | "audio"
            | "track"
            | "form"
            | "input"
            | "button"
            | "textarea"
            | "select"
            | "frame"
            | "frameset"
            | "table"
            | "tr"
            | "td"
            | "th"
            | "tbody"
            | "thead"
            | "tfoot"
    ) || local_lower.starts_with("animate")
}

/// Decodes named and numeric XML/HTML character references (`&#...;`, `&#x...;`, handling
/// arbitrary leading-zero padding) so obfuscated URI schemes cannot bypass sanitization.
fn decode_xml_entities_for_security(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = raw[i + 1..].find(';') {
                let ent = &raw[i + 1..i + 1 + rel_semi];
                let decoded =
                    if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                        let trimmed = hex.trim_start_matches('0');
                        let val = if trimmed.is_empty() && !hex.is_empty() {
                            Some(0u32)
                        } else if trimmed.len() <= 8 {
                            u32::from_str_radix(trimmed, 16).ok()
                        } else {
                            None
                        };
                        val.and_then(char::from_u32)
                    } else if let Some(dec) = ent.strip_prefix('#') {
                        let trimmed = dec.trim_start_matches('0');
                        let val = if trimmed.is_empty() && !dec.is_empty() {
                            Some(0u32)
                        } else if trimmed.len() <= 10 {
                            trimmed.parse::<u32>().ok()
                        } else {
                            None
                        };
                        val.and_then(char::from_u32)
                    } else {
                        match ent.to_ascii_lowercase().as_str() {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            "colon" => Some(':'),
                            "tab" => Some('\t'),
                            "newline" => Some('\n'),
                            "lpar" => Some('('),
                            "rpar" => Some(')'),
                            "sol" => Some('/'),
                            "bsol" => Some('\\'),
                            "semi" => Some(';'),
                            "commat" => Some('@'),
                            _ => None,
                        }
                    };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i = i + 1 + rel_semi + 1;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strips CSS `/* ... */` comments in strictly O(N) time (including unclosed trailing comments).
fn strip_css_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        if let Some(rel_start) = input[pos..].find("/*") {
            out.push_str(&input[pos..pos + rel_start]);
            let after_open = pos + rel_start + 2;
            if let Some(rel_end) = input[after_open..].find("*/") {
                pos = after_open + rel_end + 2;
            } else {
                break;
            }
        } else {
            out.push_str(&input[pos..]);
            break;
        }
    }
    out
}

/// Decodes CSS Syntax Level 3 backslash escapes (`\XXXXXX[ws]` hex codepoints and `\<char>`).
fn decode_css_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            if bytes[i].is_ascii_hexdigit() {
                let hex_start = i;
                while i < bytes.len() && (i - hex_start) < 6 && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if let Ok(cp) = u32::from_str_radix(&input[hex_start..i], 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
                if i < bytes.len() {
                    if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        i += 2;
                    } else if matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0c) {
                        i += 1;
                    }
                }
                continue;
            } else if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            } else if matches!(bytes[i], b'\n' | b'\r' | 0x0c) {
                i += 1;
                continue;
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn compact_lowercase_security(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
        .flat_map(char::to_lowercase)
        .collect()
}

fn contains_external_css_url(compact: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = compact[pos..].find("url(") {
        let arg_start = pos + rel + 4;
        let arg = &compact[arg_start..];
        let trimmed_arg = arg.trim_start_matches(['"', '\'']);
        if !trimmed_arg.starts_with('#') {
            return true;
        }
        let Some(close_rel) = trimmed_arg.find(')') else {
            return true;
        };
        let frag = trimmed_arg[..close_rel].trim_end_matches(['"', '\'']);
        if frag.len() <= 1 || frag.contains(':') || frag.contains("//") || frag.contains('\\') {
            return true;
        }
        pos = arg_start;
    }
    false
}

fn contains_dangerous_css_func(compact: &str) -> bool {
    const FUNCS: &[&str] = &["image-set(", "cross-fade(", "image(", "src(", "element("];
    let bytes = compact.as_bytes();
    for needle in FUNCS {
        let mut pos = 0usize;
        while let Some(rel) = compact[pos..].find(needle) {
            let start = pos + rel;
            let boundary_ok = if start == 0 {
                true
            } else {
                let prev = bytes[start - 1];
                !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
            };
            let vendor_prefixed = ["-webkit-", "-moz-", "-o-", "-ms-"]
                .iter()
                .any(|p| compact[..start].ends_with(p));
            if boundary_ok || vendor_prefixed {
                return true;
            }
            pos = start + needle.len();
        }
    }
    false
}

fn is_pure_internal_fragment(compact: &str) -> bool {
    compact.starts_with('#')
        && compact.len() > 1
        && !compact.contains(':')
        && !compact.contains("//")
        && !compact.contains('\\')
}

fn is_unsafe_background_attr_value(compact: &str) -> bool {
    if compact.is_empty() {
        return false;
    }
    if compact.starts_with('#')
        && matches!(compact.len(), 4 | 5 | 7 | 9)
        && compact[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    if compact.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    true
}

fn contains_blocked_svg_or_css_payload(compact: &str) -> bool {
    compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:text/html")
        || compact.contains("data:application/xhtml")
        || compact.contains("data:image/svg+xml")
        || compact.contains("data:text/xml")
        || compact.contains("data:application/xml")
        || compact.contains("expression(")
        || compact.contains("@import")
        || compact.contains("-moz-binding")
        || compact.contains("behavior:")
        || contains_dangerous_css_func(compact)
        || contains_external_css_url(compact)
}

/// Unified strict SVG attribute security predicate shared by `vector_scale` and `svg_annotator`.
pub(crate) fn is_safe_svg_attribute(
    tag_local_lower: &str,
    attr_name: &str,
    attr_value: &str,
) -> bool {
    let lower_full = attr_name.to_ascii_lowercase();
    if lower_full == "xmlns" || lower_full.starts_with("xmlns:") {
        return true;
    }
    let local_attr = local_tag_name(&lower_full);
    if local_attr.starts_with("on") {
        return false;
    }
    if matches!(
        local_attr,
        "base"
            | "manifest"
            | "profile"
            | "srcset"
            | "poster"
            | "ping"
            | "codebase"
            | "archive"
            | "longdesc"
            | "usemap"
            | "dynsrc"
            | "lowsrc"
            | "action"
            | "formaction"
    ) {
        return false;
    }

    let decoded_once = decode_xml_entities_for_security(attr_value);
    let decoded_twice = decode_xml_entities_for_security(&decoded_once);
    let css_cleaned = strip_css_comments(&decode_css_escapes(&strip_css_comments(&decoded_twice)));

    let compact_raw = compact_lowercase_security(&decoded_twice);
    let compact_css = compact_lowercase_security(&css_cleaned);

    if contains_blocked_svg_or_css_payload(&compact_raw)
        || contains_blocked_svg_or_css_payload(&compact_css)
    {
        return false;
    }

    if local_attr == "background"
        && (is_unsafe_background_attr_value(&compact_raw)
            || is_unsafe_background_attr_value(&compact_css))
    {
        return false;
    }

    if matches!(local_attr, "href" | "src" | "to" | "values" | "from" | "by") {
        for cand in [&compact_raw, &compact_css] {
            if cand.starts_with("http:")
                || cand.starts_with("https:")
                || cand.starts_with("//")
                || cand.starts_with("file:")
                || cand.starts_with("ftp:")
                || cand.starts_with("\\\\")
            {
                return false;
            }
        }
        if matches!(local_attr, "href" | "src")
            && matches!(
                tag_local_lower,
                "pattern" | "lineargradient" | "radialgradient" | "use" | "image" | "feimage"
            )
        {
            // Enforce strict same-document `#id`-only href on all SVG resource-referencing elements.
            if !is_pure_internal_fragment(&compact_raw) || !is_pure_internal_fragment(&compact_css)
            {
                return false;
            }
        }
    }

    true
}

/// Parses attribute `(name, value)` pairs from an SVG opening tag `<svg ...>` so callers
/// (such as `svg_annotator`) can seed XML namespace declarations into the fragment sanitizer.
pub(crate) fn parse_svg_open_tag_attrs(open_tag: &str) -> Vec<(String, String)> {
    let trimmed = open_tag
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim_end_matches('/')
        .trim();
    let name_end = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    parse_tag_attrs(&trimmed[name_end..])
}

/// Unified strict SVG fragment sanitizer shared by `vector_scale` and `svg_annotator`.
#[allow(dead_code)]
pub(crate) fn sanitize_svg_fragment_strict(inner: &str) -> String {
    sanitize_svg_fragment_strict_with_root_attrs(inner, &[])
}

/// Namespace-aware strict SVG fragment sanitizer seeded with root `<svg>` attributes.
pub(crate) fn sanitize_svg_fragment_strict_with_root_attrs(
    inner: &str,
    root_attrs: &[(String, String)],
) -> String {
    let mut out = String::with_capacity(inner.len());
    let bytes = inner.as_bytes();
    let mut pos = 0usize;
    let mut skip_depth = 0usize;

    let mut root_default_ns: Option<String> = None;
    let mut root_prefixes: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in root_attrs {
        if k == "xmlns" {
            root_default_ns = Some(v.trim().to_string());
        } else if let Some(pfx) = k.strip_prefix("xmlns:") {
            root_prefixes.insert(pfx.to_string(), v.trim().to_string());
        }
    }
    let mut ns_stack: Vec<(Option<String>, BTreeMap<String, String>)> =
        vec![(root_default_ns, root_prefixes)];

    while pos < bytes.len() {
        let Some(lt_rel) = inner[pos..].find('<') else {
            if skip_depth == 0 {
                out.push_str(&inner[pos..]);
            }
            break;
        };
        if skip_depth == 0 {
            out.push_str(&inner[pos..pos + lt_rel]);
        }
        let tag_start = pos + lt_rel;

        if inner[tag_start..].starts_with("<!--") {
            if let Some(end_rel) = inner[tag_start + 4..].find("-->") {
                pos = tag_start + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        if inner[tag_start..].starts_with("<![CDATA[") {
            if let Some(end_rel) = inner[tag_start + 9..].find("]]>") {
                let cdata_end = tag_start + 9 + end_rel + 3;
                if skip_depth == 0 {
                    out.push_str(&inner[tag_start..cdata_end]);
                }
                pos = cdata_end;
                continue;
            }
            break;
        }

        let Some(tag_end) = find_tag_end_in_slice(bytes, tag_start + 1) else {
            break;
        };
        let raw_tag = inner[tag_start + 1..tag_end].trim();
        pos = tag_end + 1;

        if raw_tag.starts_with('!') || raw_tag.starts_with('?') {
            continue;
        }

        let is_closing = raw_tag.starts_with('/');
        let is_self_closing = !is_closing && raw_tag.ends_with('/');

        if skip_depth > 0 {
            if is_closing {
                skip_depth -= 1;
            } else if !is_self_closing {
                skip_depth += 1;
            }
            continue;
        }

        if is_closing {
            if ns_stack.len() > 1 {
                ns_stack.pop();
            }
            out.push('<');
            out.push_str(raw_tag);
            out.push('>');
            continue;
        }

        let name_src = raw_tag.trim_start_matches('/').trim_end_matches('/').trim();
        let tag_name = name_src
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let attrs_raw = &name_src[tag_name.len()..];
        let parsed_attrs = parse_tag_attrs(attrs_raw);

        let (mut cur_default_ns, mut cur_prefixes) = ns_stack
            .last()
            .cloned()
            .unwrap_or_else(|| (None, BTreeMap::new()));
        for (k, v) in &parsed_attrs {
            if k == "xmlns" {
                cur_default_ns = Some(v.trim().to_string());
            } else if let Some(pfx) = k.strip_prefix("xmlns:") {
                cur_prefixes.insert(pfx.to_string(), v.trim().to_string());
            }
        }

        let (elem_prefix, elem_local) = match tag_name.split_once(':') {
            Some((p, l)) => (Some(p), l),
            None => (None, tag_name),
        };
        let local_lower = elem_local.to_ascii_lowercase();
        let is_foreign_ns = match elem_prefix {
            Some(pfx) => !cur_prefixes
                .get(pfx)
                .is_some_and(|uri| is_svg_namespace_uri(uri)),
            None => cur_default_ns
                .as_deref()
                .is_some_and(|uri| !is_svg_namespace_uri(uri)),
        };

        if is_foreign_ns || is_blocked_svg_element(&local_lower) {
            if !is_self_closing {
                skip_depth = 1;
            }
            continue;
        }

        if !is_self_closing {
            ns_stack.push((cur_default_ns, cur_prefixes));
        }

        out.push('<');
        out.push_str(tag_name);
        for (k, v) in parsed_attrs {
            if is_safe_svg_attribute(&local_lower, &k, &v) {
                out.push(' ');
                out.push_str(&k);
                out.push_str("=\"");
                out.push_str(&xml_escape(&v));
                out.push('"');
            }
        }
        if is_self_closing {
            out.push_str("/>");
        } else {
            out.push('>');
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_tag_end_in_slice(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

fn format_clean_num(val: f64) -> String {
    let rounded = if val.abs() < 1e-9 { 0.0 } else { val };
    let s = format!("{rounded:.2}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

// ===========================================================================
// 6. Comprehensive Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charts::{chart_from_csv, render_chart, render_multipanel};
    use crate::dashboard::{
        DiagramKind, FlowDirection, FlowEdge, FlowNode, FlowNodeShape, MultiPanelFigure,
        PanelChartKind, PlotPanel, PlotSeries, SmartDiagram,
    };
    use crate::mermaid::{compile_mermaid, MermaidTheme};
    use crate::smartart::{render_smartart, SmartArtLayout, SmartArtNode, SmartArtSpec};
    use crate::svg_annotator::{AnnotationItem, SvgCanvas};
    use heyho_core::xml::extract_attr;

    /// Builds a minimal valid PNG byte stream with exact `IHDR` dimensions.
    fn make_png_header(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth, RGBA, compression, filter, interlace
        out.extend_from_slice(&[0, 0, 0, 0]); // placeholder CRC
        out
    }

    /// Builds a minimal valid JPEG byte stream with APP0 + SOF0 (0xC0) or SOF2 (0xC2).
    fn make_jpeg_header(width: u16, height: u16, sof_marker: u8) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8]; // SOI
                                        // APP0 JFIF segment (length = 16)
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0");
        out.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 0, 0]);
        // Optional padding 0xFF + SOF segment (length = 11 for 1 component)
        out.extend_from_slice(&[0xFF, 0xFF, sof_marker, 0x00, 0x0B, 8]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out.extend_from_slice(&[0xFF, 0xD9]); // EOI
        out
    }

    /// Builds a minimal valid Windows BITMAPINFOHEADER BMP byte stream.
    fn make_bmp_header(width: i32, height: i32) -> Vec<u8> {
        let mut out = vec![b'B', b'M'];
        out.extend_from_slice(&54u32.to_le_bytes()); // file size
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        out.extend_from_slice(&54u32.to_le_bytes()); // pixel offset
        out.extend_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER size
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&24u16.to_le_bytes()); // bpp
        out
    }

    /// Builds a minimal valid GIF89a header.
    fn make_gif_header(width: u16, height: u16) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0x80, 0x00, 0x00]);
        out
    }

    #[test]
    fn physical_medium_specs_match_all_seven_media_contracts() {
        assert_eq!(PHYSICAL_MEDIUM_SPECS.len(), 7);
        assert_eq!(PhysicalMedium::ALL.len(), 7);

        let bc = PhysicalMedium::BusinessCard.spec();
        assert_eq!((bc.width_mm, bc.height_mm, bc.bleed_mm), (85.0, 55.0, 3.0));
        assert_eq!(
            (bc.min_body_font_pt, bc.min_title_font_pt, bc.min_stroke_pt),
            (6.5, 8.5, 0.5)
        );
        assert_eq!((bc.target_dpi, bc.min_effective_dpi), (600, 300));

        let j1 = PhysicalMedium::JournalSingleCol.spec();
        assert_eq!((j1.width_mm, j1.height_mm, j1.bleed_mm), (89.0, 68.0, 0.0));
        assert_eq!(
            (j1.min_body_font_pt, j1.min_title_font_pt, j1.min_stroke_pt),
            (7.0, 9.0, 0.5)
        );
        assert_eq!((j1.target_dpi, j1.min_effective_dpi), (600, 300));

        let j2 = PhysicalMedium::JournalDoubleCol.spec();
        assert_eq!(
            (j2.width_mm, j2.height_mm, j2.bleed_mm),
            (183.0, 120.0, 0.0)
        );
        assert_eq!(
            (j2.min_body_font_pt, j2.min_title_font_pt, j2.min_stroke_pt),
            (7.5, 10.0, 0.6)
        );
        assert_eq!((j2.target_dpi, j2.min_effective_dpi), (600, 300));

        let a4 = PhysicalMedium::A4Thesis.spec();
        assert_eq!(
            (a4.width_mm, a4.height_mm, a4.bleed_mm),
            (160.0, 110.0, 0.0)
        );
        assert_eq!(
            (a4.min_body_font_pt, a4.min_title_font_pt, a4.min_stroke_pt),
            (8.0, 11.0, 0.75)
        );
        assert_eq!((a4.target_dpi, a4.min_effective_dpi), (600, 300));

        let sl = PhysicalMedium::Slide16x9.spec();
        assert_eq!(
            (sl.width_mm, sl.height_mm, sl.bleed_mm),
            (338.67, 190.5, 0.0)
        );
        assert_eq!(
            (sl.min_body_font_pt, sl.min_title_font_pt, sl.min_stroke_pt),
            (14.0, 24.0, 1.25)
        );
        assert_eq!((sl.target_dpi, sl.min_effective_dpi), (300, 150));

        let a1 = PhysicalMedium::IsoA1Poster.spec();
        assert_eq!(
            (a1.width_mm, a1.height_mm, a1.bleed_mm),
            (594.0, 841.0, 3.0)
        );
        assert_eq!(
            (a1.min_body_font_pt, a1.min_title_font_pt, a1.min_stroke_pt),
            (20.0, 56.0, 1.5)
        );
        assert_eq!((a1.target_dpi, a1.min_effective_dpi), (300, 150));

        let a0 = PhysicalMedium::IsoA0Poster.spec();
        assert_eq!(
            (a0.width_mm, a0.height_mm, a0.bleed_mm),
            (841.0, 1189.0, 3.0)
        );
        assert_eq!(
            (a0.min_body_font_pt, a0.min_title_font_pt, a0.min_stroke_pt),
            (24.0, 72.0, 2.0)
        );
        assert_eq!((a0.target_dpi, a0.min_effective_dpi), (300, 150));

        for m in PhysicalMedium::ALL {
            assert_eq!(PhysicalMedium::parse(m.as_str()).unwrap(), m);
            assert!(matches!(m.spec().to_json(), JsonValue::Object(_)));
        }
    }

    #[test]
    fn scale_svg_for_all_seven_media_with_and_without_bleed_produces_valid_xml() {
        let base_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" width="600" height="400" viewBox="0 0 600 400" font-family="DejaVu Sans, sans-serif">
  <rect x="0" y="0" width="600" height="400" fill="#ffffff" stroke="#1e293b" stroke-width="2"/>
  <text x="300" y="200" text-anchor="middle" font-size="24" fill="#0f172a">Scale Test</text>
</svg>
"##;

        for medium in PhysicalMedium::ALL {
            let spec = medium.spec();

            let no_bleed = scale_svg_for_medium(base_svg, medium, false).unwrap();
            validate_well_formed_xml(&no_bleed).unwrap();
            let open_end = no_bleed.find('>').unwrap() + 1;
            let root_tag = &no_bleed[..open_end];
            assert_eq!(
                extract_attr(root_tag, "width").as_deref(),
                Some(format!("{}mm", format_clean_num(spec.width_mm)).as_str())
            );
            assert_eq!(
                extract_attr(root_tag, "height").as_deref(),
                Some(format!("{}mm", format_clean_num(spec.height_mm)).as_str())
            );
            assert_eq!(
                extract_attr(root_tag, "preserveAspectRatio").as_deref(),
                Some("xMidYMid meet")
            );
            assert_eq!(
                extract_attr(root_tag, "shape-rendering").as_deref(),
                Some("geometricPrecision")
            );
            assert!(extract_attr(root_tag, "viewBox").is_some());
            assert!(!no_bleed.contains("pressforge-bleed-marks"));

            let with_bleed = scale_svg_for_medium(base_svg, medium, true).unwrap();
            validate_well_formed_xml(&with_bleed).unwrap();
            let bleed_open_end = with_bleed.find('>').unwrap() + 1;
            let bleed_tag = &with_bleed[..bleed_open_end];
            let exp_w = format!("{}mm", format_clean_num(spec.width_with_bleed_mm(true)));
            let exp_h = format!("{}mm", format_clean_num(spec.height_with_bleed_mm(true)));
            assert_eq!(
                extract_attr(bleed_tag, "width").as_deref(),
                Some(exp_w.as_str())
            );
            assert_eq!(
                extract_attr(bleed_tag, "height").as_deref(),
                Some(exp_h.as_str())
            );
            assert_eq!(
                extract_attr(bleed_tag, "preserveAspectRatio").as_deref(),
                Some("xMidYMid meet")
            );
            assert_eq!(
                extract_attr(bleed_tag, "shape-rendering").as_deref(),
                Some("geometricPrecision")
            );
            if spec.bleed_mm > 0.0 {
                assert!(with_bleed.contains("pressforge-bleed-marks"));
                assert!(with_bleed.contains(r#"data-guide="bleed-box""#));
                assert!(with_bleed.contains(r#"data-guide="trim-box""#));
                assert_eq!(with_bleed.matches("data-crop-mark=").count(), 8);
            } else {
                assert!(!with_bleed.contains("pressforge-bleed-marks"));
            }
        }
    }

    #[test]
    fn optical_legibility_flags_microscopic_business_card_and_small_a0_poster_text() {
        // 1. Business card (85 x 55 mm): 960x540 viewBox shrunk onto 85x55 mm crushes 10px -> ~2.5 pt (FAIL!)
        let cramped_card = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 540">
  <rect x="10" y="10" width="940" height="520" fill="#fff" stroke="#000" stroke-width="1"/>
  <text x="40" y="60" font-size="10" fill="#111">Microscopic Label</text>
</svg>"##;
        let card_fail = audit_svg_optical_legibility(cramped_card, PhysicalMedium::BusinessCard);
        assert_eq!(card_fail.status, AuditStatus::Fail);
        assert!(card_fail.min_rendered_font_pt.unwrap() < 6.5);
        assert!(card_fail.min_rendered_stroke_pt.unwrap() < 0.5);
        assert!(card_fail
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::BodyFontBelowFloor));
        assert!(card_fail
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::StrokeWidthBelowFloor));

        // 2. Properly composed Business Card at true 72-DPI pt coordinates (240.94 x 155.91 pt) -> PASS!
        let crisp_card = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}">
  <rect x="6" y="6" width="228" height="143" fill="#fff" stroke="#0072B2" stroke-width="0.75"/>
  <text id="card-title" x="16" y="36" font-size="10.5" font-weight="700" fill="#0f172a">Dr A. Researcher</text>
  <text x="16" y="62" font-size="7.5" fill="#334155">Division of Human Genetics</text>
</svg>"##,
            PhysicalMedium::BusinessCard.spec().width_pt(),
            PhysicalMedium::BusinessCard.spec().height_pt()
        );
        let card_pass = audit_svg_optical_legibility(&crisp_card, PhysicalMedium::BusinessCard);
        assert_eq!(
            card_pass.status,
            AuditStatus::Pass,
            "{:?}",
            card_pass.findings
        );
        assert!((card_pass.min_rendered_font_pt.unwrap() - 7.5).abs() < 0.05);
        assert!((card_pass.max_rendered_font_pt.unwrap() - 10.5).abs() < 0.05);
        assert!((card_pass.min_rendered_stroke_pt.unwrap() - 0.75).abs() < 0.05);

        // Bleed-expanded version must preserve identical optical legibility & PASS!
        let card_bleed =
            scale_svg_for_medium(&crisp_card, PhysicalMedium::BusinessCard, true).unwrap();
        let card_bleed_audit =
            audit_svg_optical_legibility(&card_bleed, PhysicalMedium::BusinessCard);
        assert_eq!(
            card_bleed_audit.status,
            AuditStatus::Pass,
            "{:?}",
            card_bleed_audit.findings
        );

        // 3. ISO A0 Poster (841 x 1189 mm = 2383.94 x 3370.39 pt): 16 pt body text & 1.0 pt stroke -> FAIL (<24 pt, <2.0 pt)!
        let a0 = PhysicalMedium::IsoA0Poster.spec();
        let small_poster = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}">
  <line x1="80" y1="200" x2="2200" y2="200" stroke="#1e293b" stroke-width="1.0"/>
  <text id="poster-title" x="120" y="140" font-size="50" fill="#0f172a">Conference Title</text>
  <text x="120" y="280" font-size="16" fill="#334155">Unreadable 16 pt body text at 1.5 m viewing distance</text>
</svg>"##,
            a0.width_pt(),
            a0.height_pt()
        );
        let poster_fail = audit_svg_optical_legibility(&small_poster, PhysicalMedium::IsoA0Poster);
        assert_eq!(poster_fail.status, AuditStatus::Fail);
        assert!(poster_fail.min_rendered_font_pt.unwrap() < 24.0);
        assert!(poster_fail
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::BodyFontBelowFloor));
        assert!(poster_fail
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::TitleFontBelowFloor));
        assert!(poster_fail
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::StrokeWidthBelowFloor));

        // 4. Properly composed ISO A0 Poster (80 pt title, 28 pt body, 2.5 pt stroke) -> PASS!
        let crisp_poster = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}">
  <line x1="80" y1="220" x2="2300" y2="220" stroke="#0072B2" stroke-width="2.5"/>
  <text id="poster-title" x="120" y="160" font-size="80" font-weight="700" fill="#0f172a">Multi-Scale Vector Architecture</text>
  <text x="120" y="310" font-size="28" fill="#1e293b">Crisp body copy legible at 1.5 metres</text>
</svg>"##,
            a0.width_pt(),
            a0.height_pt()
        );
        let poster_pass = audit_svg_optical_legibility(&crisp_poster, PhysicalMedium::IsoA0Poster);
        assert_eq!(
            poster_pass.status,
            AuditStatus::Pass,
            "{:?}",
            poster_pass.findings
        );
        assert!(poster_pass.min_rendered_font_pt.unwrap() >= 27.9);
        assert!(poster_pass.max_rendered_font_pt.unwrap() >= 79.9);
        assert!(poster_pass.min_rendered_stroke_pt.unwrap() >= 2.49);
    }

    #[test]
    fn pure_rust_raster_header_reader_and_effective_dpi_preflight_work() {
        let png_hi = make_png_header(2008, 1300); // ~600 DPI on 85 x 55 mm BusinessCard
        assert_eq!(
            inspect_raster_dimensions(&png_hi),
            Some((2008, 1300, "PNG"))
        );

        let png_mid = make_png_header(1200, 780); // ~359 DPI on 85 x 55 mm -> WARN (300..600)
        assert_eq!(
            inspect_raster_dimensions(&png_mid),
            Some((1200, 780, "PNG"))
        );

        let jpg_sof0_lo = make_jpeg_header(640, 480, 0xC0); // baseline SOF0 -> ~191 DPI on 85x55 -> FAIL
        assert_eq!(
            inspect_raster_dimensions(&jpg_sof0_lo),
            Some((640, 480, "JPEG"))
        );

        let jpg_sof2_hi = make_jpeg_header(4008, 2256, 0xC2); // progressive SOF2 -> ~300.6 DPI on 338.67x190.5 -> PASS
        assert_eq!(
            inspect_raster_dimensions(&jpg_sof2_hi),
            Some((4008, 2256, "JPEG"))
        );

        let bmp_top_down = make_bmp_header(1800, -1200); // negative top-down height
        assert_eq!(
            inspect_raster_dimensions(&bmp_top_down),
            Some((1800, 1200, "BMP"))
        );

        let gif_sample = make_gif_header(1024, 768);
        assert_eq!(
            inspect_raster_dimensions(&gif_sample),
            Some((1024, 768, "GIF"))
        );

        // Truncated / malformed inputs must safely return None without panic
        assert_eq!(inspect_raster_dimensions(&[]), None);
        assert_eq!(inspect_raster_dimensions(&[0x89, b'P', b'N', b'G']), None);
        assert_eq!(
            inspect_raster_dimensions(&[0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x02]),
            None
        );
        assert_eq!(inspect_raster_dimensions(&make_png_header(0, 500)), None);

        // Effective DPI preflight: PASS / WARN / FAIL
        let r_pass = check_effective_raster_dpi(&png_hi, 85.0, 55.0, PhysicalMedium::BusinessCard);
        assert_eq!(r_pass.status, AuditStatus::Pass);
        assert!(r_pass.effective_dpi >= 600.0);

        let r_warn = check_effective_raster_dpi(&png_mid, 85.0, 55.0, PhysicalMedium::BusinessCard);
        assert_eq!(r_warn.status, AuditStatus::Warn);
        assert!(r_warn.effective_dpi >= 300.0 && r_warn.effective_dpi < 600.0);

        let r_fail =
            check_effective_raster_dpi(&jpg_sof0_lo, 85.0, 55.0, PhysicalMedium::BusinessCard);
        assert_eq!(r_fail.status, AuditStatus::Fail);
        assert!(r_fail.effective_dpi < 300.0);
        assert!(!r_fail.notes.is_empty());

        // ISO A0 poster: 9934 x 14044 px -> 300 DPI PASS; 1920 x 2714 px -> 58 DPI FAIL
        let a0_pass_png = make_png_header(9934, 14044);
        let a0_ok =
            check_effective_raster_dpi(&a0_pass_png, 841.0, 1189.0, PhysicalMedium::IsoA0Poster);
        assert_eq!(a0_ok.status, AuditStatus::Pass);
        assert!(a0_ok.effective_dpi >= 300.0);

        let a0_fail_jpg = make_jpeg_header(1920, 2714, 0xC2);
        let a0_bad =
            check_effective_raster_dpi(&a0_fail_jpg, 841.0, 1189.0, PhysicalMedium::IsoA0Poster);
        assert_eq!(a0_bad.status, AuditStatus::Fail);
        assert!(a0_bad.effective_dpi < 150.0);

        // Slide 16:9 with high-res progressive JPEG -> PASS
        let sl_ok =
            check_effective_raster_dpi(&jpg_sof2_hi, 338.67, 190.5, PhysicalMedium::Slide16x9);
        assert_eq!(sl_ok.status, AuditStatus::Pass);
        assert!(sl_ok.effective_dpi >= 300.0);

        // Corrupt bytes / invalid placement dimensions -> FAIL cleanly
        let bad_bytes =
            check_effective_raster_dpi(b"not-an-image", 100.0, 100.0, PhysicalMedium::A4Thesis);
        assert_eq!(bad_bytes.status, AuditStatus::Fail);
        let bad_dims = check_effective_raster_dpi(&png_hi, 0.0, 55.0, PhysicalMedium::BusinessCard);
        assert_eq!(bad_dims.status, AuditStatus::Fail);
    }

    #[test]
    fn all_five_svg_emitters_carry_multiscale_precision_attributes() {
        let bar = chart_from_csv("Group,Score\nA,0.91\nB,0.96\n", "bar", "Accuracy").unwrap();
        let chart_svg = render_chart(&bar).unwrap();
        let multi_svg = render_multipanel(std::slice::from_ref(&bar), 1).unwrap();

        let vp = MultiPanelFigure {
            rows: 1,
            cols: 1,
            panel_width: 360.0,
            panel_height: 260.0,
            title: Some("VectorPlot".into()),
            short_caption: Some("VectorPlot".into()),
            caption: None,
            panels: vec![PlotPanel::new(
                "Trend",
                PanelChartKind::Line {
                    series: vec![PlotSeries::new("S1", vec![1.0, 2.0], vec![0.8, 0.95])],
                },
            )],
        };
        let vp_svg = vp.render_svg().unwrap();

        let fs = SmartDiagram {
            title: "Pipeline".into(),
            width: 480.0,
            height: 240.0,
            kind: DiagramKind::Flowchart {
                direction: FlowDirection::LeftRight,
                nodes: vec![
                    FlowNode {
                        id: "a".into(),
                        label: "Input".into(),
                        shape: FlowNodeShape::Process,
                    },
                    FlowNode {
                        id: "b".into(),
                        label: "Output".into(),
                        shape: FlowNodeShape::Terminator,
                    },
                ],
                edges: vec![FlowEdge {
                    from: "a".into(),
                    to: "b".into(),
                    label: None,
                }],
            },
        };
        let fs_svg = fs.render_svg().unwrap();

        let sa = render_smartart(&SmartArtSpec::new(
            SmartArtLayout::ChevronProcess,
            "Workflow",
            vec![SmartArtNode::new("Step 1"), SmartArtNode::new("Step 2")],
        ))
        .unwrap()
        .svg;

        let mut canvas = SvgCanvas::new(500.0, 320.0);
        canvas.add_item(AnnotationItem::TextLabel {
            id: "t1".into(),
            x: 40.0,
            y: 60.0,
            text: "Annotated".into(),
            font_size: 14.0,
            color: "#111827".into(),
            bold: true,
        });
        let ann_svg = canvas.render_svg();

        let mmd_svg =
            compile_mermaid("flowchart LR\n  A[Start] --> B[End]\n", MermaidTheme::Light).unwrap();

        for (name, svg) in [
            ("charts::render_chart", chart_svg),
            ("charts::render_multipanel", multi_svg),
            ("dashboard::VectorPlot", vp_svg),
            ("dashboard::FlowSketch", fs_svg),
            ("smartart::render_smartart", sa),
            ("svg_annotator::SvgCanvas", ann_svg),
            ("mermaid::compile_mermaid", mmd_svg),
        ] {
            validate_well_formed_xml(&svg)
                .unwrap_or_else(|e| panic!("{name} emitted invalid XML: {e}"));
            assert!(
                svg.contains(r#"preserveAspectRatio="xMidYMid meet""#),
                "{name} missing preserveAspectRatio"
            );
            assert!(
                svg.contains(r#"shape-rendering="geometricPrecision""#),
                "{name} missing shape-rendering"
            );
            // Every emitted SVG must also round-trip cleanly into physical mm + bleed
            let scaled = scale_svg_for_medium(&svg, PhysicalMedium::IsoA0Poster, true)
                .unwrap_or_else(|e| panic!("{name} failed scale_svg_for_medium: {e}"));
            validate_well_formed_xml(&scaled)
                .unwrap_or_else(|e| panic!("{name} scaled SVG invalid XML: {e}"));
            assert!(scaled.contains(r#"width="847mm""#));
            assert!(scaled.contains(r#"height="1195mm""#));
        }
    }

    #[test]
    fn scale_svg_handles_missing_viewbox_xml_prolog_idempotent_bleed_and_xxe() {
        // Missing viewBox + XML declaration + comment + single-quoted width/height
        let raw = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- header -->\n<svg xmlns='http://www.w3.org/2000/svg' width='640' height='400'><rect width='640' height='400' fill='#fff'/></svg>";
        let scaled = scale_svg_for_medium(raw, PhysicalMedium::JournalDoubleCol, false).unwrap();
        validate_well_formed_xml(&scaled).unwrap();
        assert!(scaled.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(scaled.contains(r#"width="183mm""#));
        assert!(scaled.contains(r#"height="120mm""#));
        assert!(scaled.contains(r#"viewBox="0 0 640 400""#));
        assert!(scaled.contains(r#"preserveAspectRatio="xMidYMid meet""#));
        assert!(scaled.contains(r#"shape-rendering="geometricPrecision""#));

        // Idempotent bleed re-scaling must never duplicate pressforge-bleed-marks
        let once = scale_svg_for_medium(raw, PhysicalMedium::IsoA1Poster, true).unwrap();
        let twice = scale_svg_for_medium(&once, PhysicalMedium::IsoA1Poster, true).unwrap();
        validate_well_formed_xml(&twice).unwrap();
        assert_eq!(twice.matches("pressforge-bleed-marks").count(), 1);
        assert!(twice.contains(r#"width="600mm""#));
        assert!(twice.contains(r#"height="847mm""#));

        // XXE & malformed viewBox must be rejected cleanly
        let xxe = r#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg">&xxe;</svg>"#;
        assert!(matches!(
            scale_svg_for_medium(xxe, PhysicalMedium::A4Thesis, false),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let zero_vb = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 0 100"><rect width="10" height="10"/></svg>"#;
        assert!(scale_svg_for_medium(zero_vb, PhysicalMedium::A4Thesis, false).is_err());
    }

    #[test]
    fn optical_legibility_tracks_css_styles_group_transforms_defs_and_all_seven_media() {
        // Every one of the 7 physical media passes when authored at true physical pt scale
        for medium in PhysicalMedium::ALL {
            let s = medium.spec();
            let svg = format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}">
  <defs><marker id="m" viewBox="0 0 10 10"><path d="M0 0 L10 5 L0 10 z" stroke="#000" stroke-width="0.1"/></marker></defs>
  <rect x="0" y="0" width="{:.2}" height="{:.2}" fill="#ffffff" stroke="none"/>
  <line x1="10" y1="20" x2="100" y2="20" stroke="#0072B2" stroke-width="{:.2}"/>
  <text id="main-title" x="10" y="30" font-size="{:.2}" fill="#0f172a">Heading</text>
  <text x="10" y="50" font-size="{:.2}" fill="#334155">Body copy</text>
</svg>"##,
                s.width_pt(),
                s.height_pt(),
                s.width_pt(),
                s.height_pt(),
                s.min_stroke_pt + 0.2,
                s.min_title_font_pt + 2.0,
                s.min_body_font_pt + 1.0,
            );
            let rep = audit_svg_optical_legibility(&svg, medium);
            assert_eq!(
                rep.status,
                AuditStatus::Pass,
                "medium {} failed unexpectedly: {:?}",
                s.id,
                rep.findings
            );
            assert!(rep.is_pass());
            assert!(matches!(rep.to_json(), JsonValue::Object(_)));
        }

        // Nested transform="scale(0.5)" crushes a 20 pt slide label down to 10 pt (< 14 pt floor -> FAIL)
        let sl = PhysicalMedium::Slide16x9.spec();
        let shrunk_slide = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}">
  <text id="slide-title" x="20" y="40" font-size="28" fill="#111">Slide Headline</text>
  <g transform="scale(0.5)">
    <text x="20" y="120" style="font-size: 20; fill: #222;">Halved label</text>
  </g>
  <image x="10" y="10" width="50" height="50" href="data:image/png;base64,AAAA"/>
</svg>"##,
            sl.width_pt(),
            sl.height_pt()
        );
        let rep = audit_svg_optical_legibility(&shrunk_slide, PhysicalMedium::Slide16x9);
        assert_eq!(rep.status, AuditStatus::Fail);
        assert!((rep.min_rendered_font_pt.unwrap() - 10.0).abs() < 0.05);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::BodyFontBelowFloor));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.kind == OpticalFindingKind::EmbeddedRasterImage));

        // OS/2 BITMAPCOREHEADER (dib_size = 12) and GIF87a header inspection
        let mut bmp_core = vec![b'B', b'M'];
        bmp_core.extend_from_slice(&26u32.to_le_bytes());
        bmp_core.extend_from_slice(&0u32.to_le_bytes());
        bmp_core.extend_from_slice(&26u32.to_le_bytes());
        bmp_core.extend_from_slice(&12u32.to_le_bytes());
        bmp_core.extend_from_slice(&1200u16.to_le_bytes());
        bmp_core.extend_from_slice(&800u16.to_le_bytes());
        assert_eq!(
            inspect_raster_dimensions(&bmp_core),
            Some((1200, 800, "BMP"))
        );

        let mut gif87 = b"GIF87a".to_vec();
        gif87.extend_from_slice(&640u16.to_le_bytes());
        gif87.extend_from_slice(&480u16.to_le_bytes());
        assert_eq!(inspect_raster_dimensions(&gif87), Some((640, 480, "GIF")));

        // Verify JSON serialization on EffectiveDpiReport + anisotropic placement note
        let aniso_png = make_png_header(3000, 1500);
        let aniso_rep =
            check_effective_raster_dpi(&aniso_png, 100.0, 100.0, PhysicalMedium::A4Thesis);
        assert_eq!(aniso_rep.status, AuditStatus::Warn); // min axis = 381 DPI (in 300..600)
        assert!(aniso_rep.notes.iter().any(|n| n.contains("Anisotropic")));
        assert!(matches!(aniso_rep.to_json(), JsonValue::Object(_)));
    }

    #[test]
    fn rt1_vector_scale_sanitizes_svg_xss_smil_and_event_handlers() {
        let hostile_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 200 100" onload="alert('root')" onclick="pwn()">
  <script>alert(1)</script>
  <svg:script>alert(2)</svg:script>
  <foreignObject width="100" height="50"><div xmlns="http://www.w3.org/1999/xhtml"><p>injected</p></div></foreignObject>
  <iframe src="https://evil.example/x"/>
  <object data="https://evil.example/o"></object>
  <embed src="https://evil.example/e"/>
  <set attributeName="onmouseover" to="alert(3)"/>
  <animate attributeName="href" values="javascript:alert(4)"/>
  <animateTransform attributeName="transform" type="rotate" from="0" to="360"/>
  <rect x="10" y="10" width="80" height="40" fill="#0072B2" onload="alert(5)" onmouseover="alert(6)"/>
  <a href="javascript:alert(7)" xlink:href="&#106;avascript:alert(8)"><text x="20" y="35" font-size="12">Safe Label</text></a>
  <a href="vbscript:msgbox(1)"><rect x="2" y="2" width="4" height="4"/></a>
  <a xlink:href="data:text/html,&lt;script&gt;alert(9)&lt;/script&gt;"><rect x="6" y="6" width="4" height="4"/></a>
</svg>"##;

        let scaled = scale_svg_for_medium(hostile_svg, PhysicalMedium::A4Thesis, true)
            .expect("sanitized scale should succeed");
        validate_well_formed_xml(&scaled).expect("sanitized SVG must be well-formed XML");

        let lower = scaled.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains(":script"));
        assert!(!lower.contains("foreignobject"));
        assert!(!lower.contains("<iframe"));
        assert!(!lower.contains("<object"));
        assert!(!lower.contains("<embed"));
        assert!(!lower.contains("<set "));
        assert!(!lower.contains("<animate"));
        assert!(!lower.contains("onload="));
        assert!(!lower.contains("onclick="));
        assert!(!lower.contains("onmouseover="));
        assert!(!lower.contains("javascript:"));
        assert!(!lower.contains("vbscript:"));
        assert!(!lower.contains("data:text/html"));
        // Safe vector geometry & text remain intact.
        assert!(scaled.contains("Safe Label"));
        assert!(scaled.contains("fill=\"#0072B2\""));
    }

    #[test]
    fn rt2_vector_scale_blocks_style_css_obfuscation_discard_external_href_and_inf_viewbox() {
        let hostile_css_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 200 100">
  <style>@import url("https://evil.example/a.css");</style>
  <svg:style>body { background: url(https://evil.example/b.png); }</svg:style>
  <svg:discard begin="0s"/>
  <animateColor attributeName="fill" from="red" to="blue"/>
  <animateMotion path="M0,0 L10,10"/>
  <rect x="10" y="10" width="50" height="20" style="background: url(/*c*/\6a avascript:alert(1));" fill="#0072B2"/>
  <rect x="10" y="40" width="50" height="20" style="\40 import url(https://evil.example/c.css);"/>
  <rect x="70" y="10" width="50" height="20" style="background-image: image-set(url('https://evil.example/x.png') 1x);"/>
  <rect x="70" y="40" width="50" height="20" style="width: exp/**/ression(alert(1));"/>
  <use href="https://evil.example/sprite.svg#icon"/>
  <use xlink:href="evil.svg#icon"/>
  <use href="#safe-local-icon"/>
  <image href="https://evil.example/track.png" width="10" height="10"/>
  <image href="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=" width="10" height="10"/>
  <feImage href="http://evil.example/x.png"/>
  <text x="15" y="25" font-size="10">Clean Text</text>
</svg>"##;

        let scaled = scale_svg_for_medium(hostile_css_svg, PhysicalMedium::A4Thesis, true)
            .expect("sanitized scale");
        validate_well_formed_xml(&scaled).expect("valid xml");
        let lower = scaled.to_ascii_lowercase();
        assert!(!lower.contains("<style"));
        assert!(!lower.contains(":style"));
        assert!(!lower.contains("discard"));
        assert!(!lower.contains("animatecolor"));
        assert!(!lower.contains("animatemotion"));
        assert!(!lower.contains("evil.example"));
        assert!(!lower.contains("evil.svg"));
        assert!(!lower.contains("image-set("));
        assert!(!lower.contains("expression("));
        assert!(!lower.contains("data:image/svg+xml"));
        assert!(!lower.contains("\\6a"));
        assert!(!lower.contains("\\40"));
        assert!(scaled.contains("href=\"#safe-local-icon\""));
        assert!(scaled.contains("Clean Text"));

        // Overflow / infinite / huge viewBox coordinates must be rejected cleanly (zero `inf` output).
        for bad_svg in [
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e308 1e308"><rect width="1" height="1"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e10 100"><rect width="1" height="1"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="-1e10 0 100 100"><rect width="1" height="1"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e9 1e9"><rect width="1" height="1"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e-308 1e-308"><rect width="1" height="1"/></svg>"#,
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="1e308" height="1e308"><rect width="1" height="1"/></svg>"#,
        ] {
            let res = scale_svg_for_medium(bad_svg, PhysicalMedium::IsoA0Poster, true);
            assert!(
                matches!(res, Err(HeyHoError::InvalidFormat(_))),
                "expected huge/overflow viewBox SVG to fail cleanly, got {res:?}"
            );
        }
    }

    #[test]
    fn rt3_vector_scale_enforces_id_only_resource_hrefs_presentation_attrs_and_foreign_ns() {
        let hostile = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 200 100" xml:base="https://evil.test/root/">
  <defs>
    <pattern id="p1" href="https://evil.test/p.svg#p"/>
    <pattern id="p2" xlink:href="evil.svg#p"/>
    <pattern id="p3" href="#p-ok"/>
    <linearGradient id="lg1" href="https://evil.test/g.svg#g"/>
    <linearGradient id="lg2" href="#lg-ok"/>
    <radialGradient id="rg1" xlink:href="other.svg#r"/>
    <radialGradient id="rg2" href="#rg-ok"/>
  </defs>
  <h:body background="https://evil.test/body.png"><h:img srcset="https://evil.test/img.png 2x"/></h:body>
  <body xmlns="http://www.w3.org/1999/xhtml" background="https://evil.test/b2.png">bad</body>
  <g xml:base="https://evil.test/g/" srcset="a.png" poster="b.png" ping="https://evil.test/p">
    <rect fill="url(evil.svg#g)" stroke="src(https://evil.test/s.svg)" filter="image(https://evil.test/f.png)" clip-path="u/*c*/rl(evil.svg#c)" mask="cross-fade(url(evil.png), white)" marker-end="\75 rl(https://evil.test/m.svg#a)" cursor="url(https://evil.test/c.cur), auto" background="https://evil.test/bg.png" width="40" height="20"/>
    <rect fill="url(#lg-ok)" stroke="#0072B2" marker-end="url(#hh-arrow)" width="20" height="10"/>
    <image href="data:image/png;base64,AAAA" width="5" height="5"/>
    <image href="#img-local" width="5" height="5"/>
    <feImage href="https://evil.test/fe.png"/>
    <feImage href="#fe-local"/>
  </g>
</svg>"##;

        let scaled = scale_svg_for_medium(hostile, PhysicalMedium::A4Thesis, false)
            .expect("sanitized scale");
        validate_well_formed_xml(&scaled).expect("valid xml");
        let lower = scaled.to_ascii_lowercase();
        for forbidden in [
            "evil.test",
            "evil.svg",
            "other.svg",
            "evil.png",
            "h:body",
            "<body",
            "h:img",
            "xml:base",
            "srcset=",
            "poster=",
            "ping=",
            "src(",
            "image(",
            "cross-fade(",
            "data:image/png",
        ] {
            assert!(
                !lower.contains(forbidden),
                "H3 payload '{forbidden}' leaked into vector_scale output:\n{scaled}"
            );
        }
        // Legitimate same-document `#id` references survive intact!
        assert!(scaled.contains(r##"href="#p-ok""##));
        assert!(scaled.contains(r##"href="#lg-ok""##));
        assert!(scaled.contains(r##"href="#rg-ok""##));
        assert!(scaled.contains(r##"href="#img-local""##));
        assert!(scaled.contains(r##"href="#fe-local""##));
        assert!(scaled.contains(r##"fill="url(#lg-ok)""##));
        assert!(scaled.contains(r##"marker-end="url(#hh-arrow)""##));
    }
}
