// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **FlowSketch** — 9-Layout Geometric SmartArt Visual Gallery & Bullet-Outline Compiler.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory SVG synthesis; strict `xml_escape` XSS protection on all text/metadata; UTF-8 char-safe `<tspan>` wrapping; LaTeX metacharacter escaping on generated figure snippets.
//! - **Key Public APIs:** `SmartArtLayout`, `SmartArtPalette`, `SmartArtNode`, `SmartArtMetadata`, `SmartArtSpec`, `SmartArtOutput`, `parse_smartart_outline`, `wrap_text`, `render_smartart`
//!
//! Compiles Markdown bullet outlines into 9 standalone infinite-zoom vector SmartArt layouts
//! (`ChevronProcess`, `CircularCycle`, `Pyramid`, `InvertedFunnel`, `VennDiagram`, `Matrix2x2`,
//! `RadialHub`, `ConcentricTarget`, `PillarCards`) across 4 publication palettes with LOF captions.

use crate::charts::OKABE_ITO_PALETTE;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;
use std::collections::BTreeMap;
use std::f64::consts::PI;

/// All 9 geometric SmartArt layouts in the **FlowSketch** gallery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartArtLayout {
    ChevronProcess,
    CircularCycle,
    Pyramid,
    InvertedFunnel,
    VennDiagram,
    Matrix2x2,
    RadialHub,
    ConcentricTarget,
    PillarCards,
}

impl SmartArtLayout {
    /// Complete ordered list of all 9 supported SmartArt layouts.
    pub const ALL: [SmartArtLayout; 9] = [
        Self::ChevronProcess,
        Self::CircularCycle,
        Self::Pyramid,
        Self::InvertedFunnel,
        Self::VennDiagram,
        Self::Matrix2x2,
        Self::RadialHub,
        Self::ConcentricTarget,
        Self::PillarCards,
    ];

    /// Parses a layout identifier string.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "chevron" | "chevron_process" | "process" => Ok(Self::ChevronProcess),
            "cycle" | "circular_cycle" => Ok(Self::CircularCycle),
            "pyramid" | "hierarchy_pyramid" => Ok(Self::Pyramid),
            "funnel" | "inverted_funnel" | "attrition" => Ok(Self::InvertedFunnel),
            "venn" | "venn_diagram" => Ok(Self::VennDiagram),
            "matrix" | "matrix2x2" | "matrix_2x2" | "quadrant" => Ok(Self::Matrix2x2),
            "radial" | "radial_hub" | "hub" => Ok(Self::RadialHub),
            "concentric" | "concentric_target" | "target" => Ok(Self::ConcentricTarget),
            "pillars" | "pillar_cards" | "cards" => Ok(Self::PillarCards),
            other => Err(HeyHoError::InvalidFormat(format!(
                "FlowSketch unknown SmartArt layout '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChevronProcess => "chevron_process",
            Self::CircularCycle => "circular_cycle",
            Self::Pyramid => "pyramid",
            Self::InvertedFunnel => "inverted_funnel",
            Self::VennDiagram => "venn_diagram",
            Self::Matrix2x2 => "matrix_2x2",
            Self::RadialHub => "radial_hub",
            Self::ConcentricTarget => "concentric_target",
            Self::PillarCards => "pillar_cards",
        }
    }
}

/// 4 publication-grade colour palettes for **FlowSketch** SmartArt diagrams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartArtPalette {
    OkabeIto,
    ClinicalNavy,
    AcademicSage,
    MonochromePrint,
}

impl SmartArtPalette {
    pub const ALL: [SmartArtPalette; 4] = [
        Self::OkabeIto,
        Self::ClinicalNavy,
        Self::AcademicSage,
        Self::MonochromePrint,
    ];

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "okabe_ito" | "okabeito" | "colorblind" => Ok(Self::OkabeIto),
            "clinical_navy" | "navy" | "clinical" => Ok(Self::ClinicalNavy),
            "academic_sage" | "sage" | "academic" => Ok(Self::AcademicSage),
            "monochrome_print" | "monochrome" | "print" | "bw" => Ok(Self::MonochromePrint),
            other => Err(HeyHoError::InvalidFormat(format!(
                "FlowSketch unknown SmartArt palette '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OkabeIto => "okabe_ito",
            Self::ClinicalNavy => "clinical_navy",
            Self::AcademicSage => "academic_sage",
            Self::MonochromePrint => "monochrome_print",
        }
    }

    #[must_use]
    pub fn colors(self) -> [&'static str; 6] {
        match self {
            Self::OkabeIto => [
                OKABE_ITO_PALETTE[0], // #0072B2
                OKABE_ITO_PALETTE[2], // #009E73
                OKABE_ITO_PALETTE[1], // #E69F00
                OKABE_ITO_PALETTE[5], // #CC79A7
                OKABE_ITO_PALETTE[4], // #56B4E9
                OKABE_ITO_PALETTE[3], // #D55E00
            ],
            Self::ClinicalNavy => [
                "#1B365D", // Deep Navy
                "#2B5C8F", // Clinical Blue
                "#0F766E", // Medical Teal
                "#475569", // Slate Steel
                "#0369A1", // Cerulean
                "#B45309", // Muted Amber
            ],
            Self::AcademicSage => [
                "#2F5233", // Forest Sage
                "#4E7A51", // Academic Green
                "#7C6A46", // Warm Ochre
                "#3B6978", // Deep Petrol
                "#9A5B3E", // Terracotta
                "#374151", // Charcoal
            ],
            Self::MonochromePrint => [
                "#111827", // Rich Black
                "#374151", // Charcoal
                "#4B5563", // Dark Gray
                "#6B7280", // Mid Gray
                "#334155", // Slate Dark
                "#1F2937", // Ink Gray
            ],
        }
    }

    #[must_use]
    fn fill_for(self, idx: usize) -> &'static str {
        let c = self.colors();
        c[idx % c.len()]
    }

    #[must_use]
    fn soft_tint_for(self, idx: usize) -> &'static str {
        match self {
            Self::OkabeIto => {
                const T: [&str; 6] = [
                    "#E8F3FA", "#E6F6F0", "#FEF5E4", "#F9EDF4", "#EAF6FD", "#FCEEE8",
                ];
                T[idx % T.len()]
            }
            Self::ClinicalNavy => {
                const T: [&str; 6] = [
                    "#E9EFF6", "#EBF3FA", "#E6F4F2", "#EEF2F6", "#E8F4FA", "#FAF2E6",
                ];
                T[idx % T.len()]
            }
            Self::AcademicSage => {
                const T: [&str; 6] = [
                    "#ECF3EC", "#EFF6EF", "#F6F2E9", "#EAF2F4", "#F8EFEA", "#EEF0F2",
                ];
                T[idx % T.len()]
            }
            Self::MonochromePrint => {
                const T: [&str; 6] = [
                    "#F3F4F6", "#E5E7EB", "#F9FAFB", "#E2E8F0", "#F1F5F9", "#ECEFF1",
                ];
                T[idx % T.len()]
            }
        }
    }

    #[must_use]
    fn stroke_dash_for(self, idx: usize) -> &'static str {
        // In monochrome print mode, pair gray fills with distinct stroke dash patterns so
        // adjacent tiers and cards remain distinguishable without colour cues.
        if self == Self::MonochromePrint {
            const DASHES: [&str; 4] = ["", "6,3", "2,2", "8,3,2,3"];
            DASHES[idx % DASHES.len()]
        } else {
            ""
        }
    }
}

/// One node / tier / quadrant / pillar / set inside a SmartArt diagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartArtNode {
    pub title: String,
    pub subtitle: Option<String>,
    pub bullets: Vec<String>,
}

impl SmartArtNode {
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            subtitle: None,
            bullets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.subtitle = Some(subtitle.into());
        self
    }

    #[must_use]
    pub fn with_bullets(mut self, bullets: Vec<String>) -> Self {
        self.bullets = bullets;
        self
    }
}

/// Publication figure metadata supporting short List-of-Figures (LOF) headings and full captions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartArtMetadata {
    pub short_lof_title: String,
    pub full_caption: String,
    pub figure_label: Option<String>,
}

impl Default for SmartArtMetadata {
    fn default() -> Self {
        Self {
            short_lof_title: "SmartArt Schematic Diagram".into(),
            full_caption: "Standalone vector SmartArt diagram rendered by FlowSketch.".into(),
            figure_label: None,
        }
    }
}

/// Complete specification for rendering a **FlowSketch** SmartArt SVG figure.
#[derive(Clone, Debug)]
pub struct SmartArtSpec {
    pub layout: SmartArtLayout,
    pub palette: SmartArtPalette,
    pub title: String,
    pub nodes: Vec<SmartArtNode>,
    pub metadata: SmartArtMetadata,
    pub width: f64,
    pub height: f64,
    /// Optional intersection label for [`SmartArtLayout::VennDiagram`].
    pub venn_intersection_label: Option<String>,
    /// Optional `(x_axis_label, y_axis_label)` for [`SmartArtLayout::Matrix2x2`].
    pub matrix_axes: Option<(String, String)>,
}

impl SmartArtSpec {
    #[must_use]
    pub fn new(layout: SmartArtLayout, title: impl Into<String>, nodes: Vec<SmartArtNode>) -> Self {
        let title_str = title.into();
        let short = if title_str.is_empty() {
            format!("FlowSketch {} Diagram", layout.as_str())
        } else {
            title_str.clone()
        };
        Self {
            layout,
            palette: SmartArtPalette::OkabeIto,
            title: title_str,
            nodes,
            metadata: SmartArtMetadata {
                short_lof_title: short.clone(),
                full_caption: format!("{short}."),
                figure_label: None,
            },
            width: 960.0,
            height: 540.0,
            venn_intersection_label: None,
            matrix_axes: None,
        }
    }
}

/// Rendered SmartArt SVG artifact plus short LOF title and full caption metadata.
#[derive(Clone, Debug)]
pub struct SmartArtOutput {
    pub layout: SmartArtLayout,
    pub palette: SmartArtPalette,
    pub svg: String,
    pub metadata: SmartArtMetadata,
}

impl SmartArtOutput {
    /// Formats a LaTeX figure snippet using `\caption[short_lof_title]{full_caption}`,
    /// strictly validating `image_path` and `figure_label` (falling back to safe defaults on
    /// invalid inputs) and escaping `]` in `short_lof_title`.
    #[must_use]
    pub fn to_latex_figure(&self, image_path: &str) -> String {
        let short = escape_latex_opt_arg(&self.metadata.short_lof_title);
        let full = escape_basic_latex(&self.metadata.full_caption);
        let safe_path = validate_latex_image_path(image_path)
            .unwrap_or_else(|_| "figures/flowsketch_smartart.pdf".to_string());
        let safe_label = self
            .metadata
            .figure_label
            .as_deref()
            .and_then(|raw| validate_figure_label(raw).ok())
            .unwrap_or_else(|| "fig:flowsketch_smartart".to_string());
        format!(
            "\\begin{{figure}}[htbp]\n  \\centering\n  \\includegraphics[width=\\linewidth]{{{safe_path}}}\n  \\caption[{short}]{{{full}}}\n  \\label{{{safe_label}}}\n\\end{{figure}}\n"
        )
    }

    /// Fallible variant of [`Self::to_latex_figure`] that returns `Err` if `image_path` or
    /// `metadata.figure_label` fails strict LaTeX injection validation.
    pub fn to_latex_figure_checked(&self, image_path: &str) -> Result<String> {
        let safe_path = validate_latex_image_path(image_path)?;
        let safe_label = match self.metadata.figure_label.as_deref() {
            Some(raw) => validate_figure_label(raw)?,
            None => "fig:flowsketch_smartart".to_string(),
        };
        let short = escape_latex_opt_arg(&self.metadata.short_lof_title);
        let full = escape_basic_latex(&self.metadata.full_caption);
        Ok(format!(
            "\\begin{{figure}}[htbp]\n  \\centering\n  \\includegraphics[width=\\linewidth]{{{safe_path}}}\n  \\caption[{short}]{{{full}}}\n  \\label{{{safe_label}}}\n\\end{{figure}}\n"
        ))
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("engine".into(), JsonValue::String("FlowSketch".into()));
        m.insert(
            "layout".into(),
            JsonValue::String(self.layout.as_str().into()),
        );
        m.insert(
            "palette".into(),
            JsonValue::String(self.palette.as_str().into()),
        );
        m.insert(
            "short_lof_title".into(),
            JsonValue::String(self.metadata.short_lof_title.clone()),
        );
        m.insert(
            "full_caption".into(),
            JsonValue::String(self.metadata.full_caption.clone()),
        );
        if let Some(ref lbl) = self.metadata.figure_label {
            m.insert("figure_label".into(), JsonValue::String(lbl.clone()));
        }
        m.insert("svg".into(), JsonValue::String(self.svg.clone()));
        JsonValue::Object(m)
    }
}

// ---------------------------------------------------------------------------
// 1. Markdown Bullet-Outline Parser
// ---------------------------------------------------------------------------

/// Parses a Markdown bullet outline into a [`SmartArtSpec`].
///
/// Supported directives (optional lines before bullets):
/// - `# Diagram Title`
/// - `@layout: chevron_process | circular_cycle | pyramid | inverted_funnel | venn_diagram | matrix_2x2 | radial_hub | concentric_target | pillar_cards`
/// - `@palette: okabe_ito | clinical_navy | academic_sage | monochrome_print`
/// - `@short_title: Concise List-of-Figures heading`
/// - `@caption: Complete publication figure caption`
/// - `@label: fig:my_diagram`
/// - `@intersection: Shared overlap label` (for Venn diagrams)
/// - `@axes: Horizontal Axis | Vertical Axis` (for Matrix 2x2)
///
/// Top-level bullets (`- `, `* `, `1. `) create [`SmartArtNode`] entries (splitting optional
/// `Title: subtitle` on the first `:` if followed by a space); indented sub-bullets attach
/// to the most recent node's `bullets` vector.
pub fn parse_smartart_outline(markdown: &str) -> Result<SmartArtSpec> {
    let mut layout = SmartArtLayout::ChevronProcess;
    let mut palette = SmartArtPalette::OkabeIto;
    let mut title = String::new();
    let mut short_title: Option<String> = None;
    let mut full_caption: Option<String> = None;
    let mut figure_label: Option<String> = None;
    let mut venn_intersection: Option<String> = None;
    let mut matrix_axes: Option<(String, String)> = None;
    let mut nodes: Vec<SmartArtNode> = Vec::new();

    for raw_line in markdown.replace("\r\n", "\n").lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("# ") {
            if title.is_empty() {
                title = h.trim().to_string();
            }
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@layout:") {
            layout = SmartArtLayout::parse(val)?;
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@palette:") {
            palette = SmartArtPalette::parse(val)?;
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@short_title:") {
            short_title = Some(val.to_string());
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@caption:") {
            full_caption = Some(val.to_string());
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@label:") {
            figure_label = Some(validate_figure_label(val)?);
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@intersection:") {
            venn_intersection = Some(val.to_string());
            continue;
        }
        if let Some(val) = strip_directive(trimmed, "@axes:") {
            if let Some((x, y)) = val.split_once('|') {
                matrix_axes = Some((x.trim().to_string(), y.trim().to_string()));
            }
            continue;
        }

        let leading_spaces = raw_line
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .map(|c| if c == '\t' { 4 } else { 1 })
            .sum::<usize>();

        // Indented bullets (`>= 2` spaces or tab) attach as detail sub-bullets of the
        // preceding top-level node; top-level `Title: subtitle` splits on the first `": "`.
        if let Some(raw_item_text) = strip_bullet_prefix(trimmed) {
            let item_text = strip_inline_markdown_markers(raw_item_text);
            if leading_spaces >= 2 && !nodes.is_empty() {
                if let Some(last) = nodes.last_mut() {
                    last.bullets.push(item_text);
                }
            } else {
                let (node_title, node_sub) = match item_text.split_once(": ") {
                    Some((t, sub)) if !t.trim().is_empty() && !sub.trim().is_empty() => {
                        (t.trim().to_string(), Some(sub.trim().to_string()))
                    }
                    _ => (item_text, None),
                };
                nodes.push(SmartArtNode {
                    title: node_title,
                    subtitle: node_sub,
                    bullets: Vec::new(),
                });
            }
        }
    }

    if nodes.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "FlowSketch outline contained no bullet items".into(),
        ));
    }

    let resolved_title = if title.is_empty() {
        "FlowSketch Diagram".to_string()
    } else {
        title
    };
    let resolved_short = short_title.unwrap_or_else(|| resolved_title.clone());
    let resolved_caption = full_caption.unwrap_or_else(|| format!("{resolved_short}."));

    let mut spec = SmartArtSpec::new(layout, resolved_title, nodes);
    spec.palette = palette;
    spec.metadata = SmartArtMetadata {
        short_lof_title: resolved_short,
        full_caption: resolved_caption,
        figure_label,
    };
    spec.venn_intersection_label = venn_intersection;
    spec.matrix_axes = matrix_axes;
    Ok(spec)
}

fn strip_directive<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    if line.len() >= key.len() && line[..key.len()].eq_ignore_ascii_case(key) {
        Some(line[key.len()..].trim())
    } else {
        None
    }
}

fn strip_inline_markdown_markers(s: &str) -> String {
    let mut out = s.replace("**", "").replace("__", "").replace('`', "");
    // Strip single-asterisk italics only when balanced around non-space text
    while let Some(a) = out.find('*') {
        if let Some(rel) = out[a + 1..].find('*') {
            let b = a + 1 + rel;
            if b > a + 1 {
                let inner = out[a + 1..b].to_string();
                out.replace_range(a..=b, &inner);
                continue;
            }
        }
        break;
    }
    out.trim().to_string()
}

fn strip_bullet_prefix(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        return Some(rest.trim());
    }
    // Numbered outline: `1. Item` or `1) Item`
    let digit_len = trimmed.chars().take_while(|c| c.is_ascii_digit()).count();
    if digit_len > 0 {
        let rest = &trimmed[digit_len..];
        if let Some(body) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(body.trim());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 2. XML-Safe Multi-Line Text Wrapping & SVG Rendering Engine
// ---------------------------------------------------------------------------

/// Word-boundary text wrapper for SVG `<tspan>` blocks.
#[must_use]
pub fn wrap_text(text: &str, max_chars_per_line: usize, max_lines: usize) -> Vec<String> {
    let cap = max_chars_per_line.max(6);
    let max_l = max_lines.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();

    // Count Unicode scalar values (`chars().count()`) rather than UTF-8 bytes so accents,
    // Greek symbols, and non-Latin glyphs wrap cleanly at visual column widths without panics.
    for word in text.split_whitespace() {
        let wlen = word.chars().count();
        let clen = cur.chars().count();
        if cur.is_empty() {
            if wlen <= cap {
                cur.push_str(word);
            } else {
                let clipped: String = word.chars().take(cap.saturating_sub(1)).collect();
                cur.push_str(&clipped);
                cur.push('…');
            }
        } else if clen + 1 + wlen <= cap {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            if lines.len() >= max_l {
                if let Some(last) = lines.last_mut() {
                    if !last.ends_with('…') {
                        let clipped: String = last.chars().take(cap.saturating_sub(1)).collect();
                        *last = format!("{clipped}…");
                    }
                }
                return lines;
            }
            if wlen <= cap {
                cur.push_str(word);
            } else {
                let clipped: String = word.chars().take(cap.saturating_sub(1)).collect();
                cur.push_str(&clipped);
                cur.push('…');
            }
        }
    }
    if !cur.is_empty() && lines.len() < max_l {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[allow(clippy::too_many_arguments)]
fn push_wrapped_text(
    svg: &mut String,
    text: &str,
    x: f64,
    y_center: f64,
    max_chars: usize,
    max_lines: usize,
    font_size: f64,
    line_height: f64,
    fill: &str,
    weight: &str,
    anchor: &str,
) {
    let lines = wrap_text(text, max_chars, max_lines);
    let total_h = (lines.len().saturating_sub(1)) as f64 * line_height;
    let first_y = y_center - total_h / 2.0 + font_size * 0.35;
    svg.push_str(&format!(
        "  <text x=\"{x:.1}\" y=\"{first_y:.1}\" text-anchor=\"{anchor}\" font-size=\"{font_size:.1}\" font-weight=\"{weight}\" fill=\"{fill}\">"
    ));
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            svg.push_str(&format!(
                "<tspan x=\"{x:.1}\" dy=\"0\">{}</tspan>",
                xml_escape(line)
            ));
        } else {
            svg.push_str(&format!(
                "<tspan x=\"{x:.1}\" dy=\"{line_height:.1}\">{}</tspan>",
                xml_escape(line)
            ));
        }
    }
    svg.push_str("</text>\n");
}

/// Renders any of the 9 **FlowSketch** SmartArt layouts into a standalone, XML-validated SVG.
pub fn render_smartart(spec: &SmartArtSpec) -> Result<SmartArtOutput> {
    if spec.nodes.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "FlowSketch SmartArt requires at least 1 node".into(),
        ));
    }
    if let Some(ref lbl) = spec.metadata.figure_label {
        validate_figure_label(lbl)?;
    }
    if !spec.width.is_finite()
        || !spec.height.is_finite()
        || spec.width < 320.0
        || spec.height < 240.0
    {
        return Err(HeyHoError::InvalidFormat(
            "FlowSketch width must be >= 320 and height >= 240".into(),
        ));
    }

    let w = spec.width.clamp(320.0, 4096.0);
    let h = spec.height.clamp(240.0, 4096.0);
    let mut body = String::with_capacity(8192);

    // Header title band.
    if !spec.title.trim().is_empty() {
        body.push_str(&format!(
            "  <text x=\"{cx:.1}\" y=\"38.0\" text-anchor=\"middle\" font-size=\"20\" font-weight=\"700\" fill=\"#0F172A\">{title}</text>\n",
            cx = w / 2.0,
            title = xml_escape(spec.title.trim())
        ));
    }

    match spec.layout {
        SmartArtLayout::ChevronProcess => render_chevron_process(spec, w, h, &mut body),
        SmartArtLayout::CircularCycle => render_circular_cycle(spec, w, h, &mut body),
        SmartArtLayout::Pyramid => render_pyramid(spec, w, h, &mut body),
        SmartArtLayout::InvertedFunnel => render_inverted_funnel(spec, w, h, &mut body),
        SmartArtLayout::VennDiagram => render_venn_diagram(spec, w, h, &mut body),
        SmartArtLayout::Matrix2x2 => render_matrix_2x2(spec, w, h, &mut body),
        SmartArtLayout::RadialHub => render_radial_hub(spec, w, h, &mut body),
        SmartArtLayout::ConcentricTarget => render_concentric_target(spec, w, h, &mut body),
        SmartArtLayout::PillarCards => render_pillar_cards(spec, w, h, &mut body),
    }

    // Footer caption bar (short LOF title metadata).
    let footer_label = xml_escape(&spec.metadata.short_lof_title);
    body.push_str(&format!(
        "  <text x=\"{cx:.1}\" y=\"{fy:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"#64748B\">{footer_label}</text>\n",
        cx = w / 2.0,
        fy = h - 14.0
    ));

    let svg = format!(
        concat!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{wi}\" height=\"{hi}\" viewBox=\"0 0 {wi} {hi}\" ",
            "preserveAspectRatio=\"xMidYMid meet\" shape-rendering=\"geometricPrecision\" ",
            "role=\"img\" font-family=\"-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif\">\n",
            "  <title>{short_title}</title>\n",
            "  <desc>{full_caption}</desc>\n",
            "  <defs>\n",
            "    <marker id=\"fs-arrow\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n",
            "      <path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#475569\"/>\n",
            "    </marker>\n",
            "  </defs>\n",
            "  <rect width=\"{wi}\" height=\"{hi}\" rx=\"8\" fill=\"#FFFFFF\" stroke=\"#E2E8F0\" stroke-width=\"1\"/>\n",
            "{body}",
            "</svg>\n"
        ),
        wi = w.round() as i32,
        hi = h.round() as i32,
        short_title = xml_escape(&spec.metadata.short_lof_title),
        full_caption = xml_escape(&spec.metadata.full_caption),
        body = body,
    );

    Ok(SmartArtOutput {
        layout: spec.layout,
        palette: spec.palette,
        svg,
        metadata: spec.metadata.clone(),
    })
}

// --- Layout 1: ChevronProcess ---
fn render_chevron_process(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(1, 8);
    let pad_x = 36.0;
    let gap = 10.0;
    let tip = 22.0;
    let avail_w = w - 2.0 * pad_x;
    let step_w = (avail_w - gap * (n.saturating_sub(1) as f64)) / n as f64;
    let chev_y = 86.0;
    let chev_h = 112.0;
    let card_y = chev_y + chev_h + 20.0;
    let card_h = (h - card_y - 44.0).max(120.0);

    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let x = pad_x + i as f64 * (step_w + gap);
        let fill = spec.palette.fill_for(i);
        let tint = spec.palette.soft_tint_for(i);
        let dash = spec.palette.stroke_dash_for(i);
        let dash_attr = if dash.is_empty() {
            String::new()
        } else {
            format!(" stroke-dasharray=\"{dash}\"")
        };

        let mid_y = chev_y + chev_h / 2.0;
        let pts = if i == 0 {
            format!(
                "{x:.1},{y:.1} {xr:.1},{y:.1} {xt:.1},{my:.1} {xr:.1},{yb:.1} {x:.1},{yb:.1}",
                y = chev_y,
                xr = x + step_w - tip,
                xt = x + step_w,
                my = mid_y,
                yb = chev_y + chev_h,
            )
        } else {
            format!(
                "{x:.1},{y:.1} {xr:.1},{y:.1} {xt:.1},{my:.1} {xr:.1},{yb:.1} {x:.1},{yb:.1} {xi:.1},{my:.1}",
                y = chev_y,
                xr = x + step_w - tip,
                xt = x + step_w,
                my = mid_y,
                yb = chev_y + chev_h,
                xi = x + tip,
            )
        };
        svg.push_str(&format!(
            "  <polygon points=\"{pts}\" fill=\"{fill}\" stroke=\"#FFFFFF\" stroke-width=\"2\"/>\n"
        ));

        let cx = x + step_w / 2.0 + if i == 0 { -4.0 } else { 4.0 };
        let max_chars = ((step_w - tip * 1.5) / 7.5).max(8.0) as usize;
        svg.push_str(&format!(
            "  <text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" font-weight=\"700\" fill=\"#E2E8F0\">STEP {}</text>\n",
            chev_y + 24.0,
            i + 1
        ));
        push_wrapped_text(
            svg,
            &node.title,
            cx,
            chev_y + chev_h * 0.62,
            max_chars,
            3,
            13.0,
            16.0,
            "#FFFFFF",
            "700",
            "middle",
        );

        // Supporting detail card beneath each chevron.
        svg.push_str(&format!(
            "  <rect x=\"{x:.1}\" y=\"{card_y:.1}\" width=\"{:.1}\" height=\"{card_h:.1}\" rx=\"8\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"1.5\"{dash_attr}/>\n",
            step_w - 4.0
        ));
        let mut cursor_y = card_y + 24.0;
        let card_chars = ((step_w - 22.0) / 6.8).max(10.0) as usize;
        if let Some(ref sub) = node.subtitle {
            push_wrapped_text(
                svg,
                sub,
                x + 12.0,
                cursor_y,
                card_chars,
                2,
                12.0,
                15.0,
                "#1E293B",
                "600",
                "start",
            );
            cursor_y += 38.0;
        }
        for b in node.bullets.iter().take(4) {
            let bullet_line = format!("• {b}");
            push_wrapped_text(
                svg,
                &bullet_line,
                x + 12.0,
                cursor_y,
                card_chars,
                2,
                11.0,
                14.0,
                "#334155",
                "400",
                "start",
            );
            cursor_y += 30.0;
        }
    }
}

// --- Layout 2: CircularCycle ---
fn render_circular_cycle(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(2, 8);
    let cx = w / 2.0;
    let cy = h / 2.0 + 10.0;
    let ring_r = (w.min(h) * 0.34).min(170.0);
    let node_w = 152.0;
    let node_h = 68.0;

    // Guide cycle ring.
    svg.push_str(&format!(
        "  <circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{ring_r:.1}\" fill=\"none\" stroke=\"#CBD5E1\" stroke-width=\"2.5\" stroke-dasharray=\"6,5\"/>\n"
    ));

    // Trim `0.24 * step_ang` off each end of the circular SVG arc so directional ring
    // arrows clear the rounded node boxes instead of terminating underneath them.
    let step_ang = 2.0 * PI / n as f64;
    for i in 0..n {
        let a1 = -PI / 2.0 + i as f64 * step_ang + step_ang * 0.24;
        let a2 = -PI / 2.0 + (i + 1) as f64 * step_ang - step_ang * 0.24;
        let x1 = cx + ring_r * a1.cos();
        let y1 = cy + ring_r * a1.sin();
        let x2 = cx + ring_r * a2.cos();
        let y2 = cy + ring_r * a2.sin();
        svg.push_str(&format!(
            "  <path d=\"M {x1:.1} {y1:.1} A {ring_r:.1} {ring_r:.1} 0 0 1 {x2:.1} {y2:.1}\" fill=\"none\" stroke=\"#475569\" stroke-width=\"2.2\" marker-end=\"url(#fs-arrow)\"/>\n"
        ));
    }

    // Center hub badge.
    svg.push_str(&format!(
        "  <circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"58\" fill=\"#F8FAFC\" stroke=\"#94A3B8\" stroke-width=\"1.5\"/>\n"
    ));
    push_wrapped_text(
        svg,
        if spec.title.is_empty() {
            "Cycle"
        } else {
            &spec.title
        },
        cx,
        cy,
        14,
        3,
        12.0,
        14.0,
        "#0F172A",
        "700",
        "middle",
    );

    // Cycle nodes.
    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let ang = -PI / 2.0 + i as f64 * step_ang;
        let nx = cx + ring_r * ang.cos();
        let ny = cy + ring_r * ang.sin();
        let fill = spec.palette.fill_for(i);
        let rx = nx - node_w / 2.0;
        let ry = ny - node_h / 2.0;
        svg.push_str(&format!(
            "  <rect x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"{node_w:.1}\" height=\"{node_h:.1}\" rx=\"12\" fill=\"{fill}\" stroke=\"#FFFFFF\" stroke-width=\"2\"/>\n"
        ));
        push_wrapped_text(
            svg,
            &node.title,
            nx,
            if node.subtitle.is_some() {
                ny - 10.0
            } else {
                ny
            },
            19,
            2,
            12.5,
            15.0,
            "#FFFFFF",
            "700",
            "middle",
        );
        if let Some(ref sub) = node.subtitle {
            push_wrapped_text(
                svg,
                sub,
                nx,
                ny + 16.0,
                22,
                2,
                10.5,
                12.5,
                "#F1F5F9",
                "400",
                "middle",
            );
        }
    }
}

// --- Layout 3: Pyramid ---
fn render_pyramid(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(1, 7);
    let top_y = 66.0;
    let bot_y = h - 48.0;
    let total_h = bot_y - top_y;
    let gap = 5.0;
    let tier_h = (total_h - gap * (n.saturating_sub(1) as f64)) / n as f64;
    let cx = w * 0.38;
    let max_half_w = w * 0.30;

    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let y0 = top_y + i as f64 * (tier_h + gap);
        let y1 = y0 + tier_h;
        let frac0 = i as f64 / n as f64;
        let frac1 = (i + 1) as f64 / n as f64;
        let hw0 = max_half_w * frac0;
        let hw1 = max_half_w * frac1;
        let fill = spec.palette.fill_for(i);
        let tint = spec.palette.soft_tint_for(i);

        let pts = format!(
            "{:.1},{y0:.1} {:.1},{y0:.1} {:.1},{y1:.1} {:.1},{y1:.1}",
            cx - hw0,
            cx + hw0,
            cx + hw1,
            cx - hw1
        );
        svg.push_str(&format!(
            "  <polygon points=\"{pts}\" fill=\"{fill}\" stroke=\"#FFFFFF\" stroke-width=\"2\"/>\n"
        ));

        let mid_y = (y0 + y1) / 2.0;
        let inner_chars = (((hw0 + hw1) / 8.5).max(8.0)) as usize;
        push_wrapped_text(
            svg,
            &node.title,
            cx,
            mid_y,
            inner_chars,
            2,
            12.5,
            14.5,
            "#FFFFFF",
            "700",
            "middle",
        );

        // Right-side aligned detail banner with leader line.
        let right_edge = cx + (hw0 + hw1) / 2.0;
        let box_x = w * 0.72;
        let box_w = w - box_x - 28.0;
        svg.push_str(&format!(
            "  <line x1=\"{right_edge:.1}\" y1=\"{mid_y:.1}\" x2=\"{box_x:.1}\" y2=\"{mid_y:.1}\" stroke=\"{fill}\" stroke-width=\"1.8\" stroke-dasharray=\"4,3\"/>\n"
        ));
        svg.push_str(&format!(
            "  <rect x=\"{box_x:.1}\" y=\"{y0:.1}\" width=\"{box_w:.1}\" height=\"{tier_h:.1}\" rx=\"6\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"1.4\"/>\n"
        ));
        let detail = node
            .subtitle
            .clone()
            .or_else(|| {
                if node.bullets.is_empty() {
                    None
                } else {
                    Some(node.bullets.join(" • "))
                }
            })
            .unwrap_or_else(|| format!("Tier {}: {}", i + 1, node.title));
        push_wrapped_text(
            svg,
            &detail,
            box_x + 12.0,
            mid_y,
            ((box_w - 20.0) / 6.8).max(12.0) as usize,
            3,
            11.5,
            14.0,
            "#1E293B",
            "500",
            "start",
        );
    }
}

// --- Layout 4: InvertedFunnel ---
fn render_inverted_funnel(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(1, 7);
    let top_y = 68.0;
    let bot_y = h - 48.0;
    let total_h = bot_y - top_y;
    let gap = 6.0;
    let tier_h = (total_h - gap * (n.saturating_sub(1) as f64)) / n as f64;
    let cx = w * 0.44;
    let top_half_w = w * 0.36;
    let min_half_w = 56.0;

    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let y0 = top_y + i as f64 * (tier_h + gap);
        let y1 = y0 + tier_h;
        let f0 = i as f64 / n as f64;
        let f1 = (i + 1) as f64 / n as f64;
        let hw0 = top_half_w - (top_half_w - min_half_w) * f0;
        let hw1 = top_half_w - (top_half_w - min_half_w) * f1;
        let fill = spec.palette.fill_for(i);

        let pts = format!(
            "{:.1},{y0:.1} {:.1},{y0:.1} {:.1},{y1:.1} {:.1},{y1:.1}",
            cx - hw0,
            cx + hw0,
            cx + hw1,
            cx - hw1
        );
        svg.push_str(&format!(
            "  <polygon points=\"{pts}\" fill=\"{fill}\" stroke=\"#FFFFFF\" stroke-width=\"2\"/>\n"
        ));

        let mid_y = (y0 + y1) / 2.0;
        let label = match &node.subtitle {
            Some(sub) => format!("{} ({sub})", node.title),
            None => node.title.clone(),
        };
        let max_chars = (((hw0 + hw1) / 7.2).max(12.0)) as usize;
        push_wrapped_text(
            svg, &label, cx, mid_y, max_chars, 2, 12.5, 15.0, "#FFFFFF", "700", "middle",
        );

        // Right-hand stage annotation if bullets are supplied.
        if !node.bullets.is_empty() {
            let rx = cx + (hw0 + hw1) / 2.0 + 18.0;
            let note = node.bullets.join("; ");
            push_wrapped_text(
                svg,
                &note,
                rx,
                mid_y,
                ((w - rx - 20.0) / 6.5).max(10.0) as usize,
                2,
                11.0,
                13.5,
                "#334155",
                "500",
                "start",
            );
        }
    }
}

// --- Layout 5: VennDiagram (2-set & 3-set) ---
fn render_venn_diagram(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let cx = w / 2.0;
    let cy = h / 2.0 + 12.0;
    let is_three_set = spec.nodes.len() >= 3;

    if !is_three_set {
        let r = (w.min(h) * 0.32).min(156.0);
        let dx = r * 0.56;
        let centers = [(cx - dx, cy), (cx + dx, cy)];
        for (i, &(x, y)) in centers.iter().enumerate() {
            let fill = spec.palette.fill_for(i);
            let dash = spec.palette.stroke_dash_for(i);
            let dash_attr = if dash.is_empty() {
                String::new()
            } else {
                format!(" stroke-dasharray=\"{dash}\"")
            };
            svg.push_str(&format!(
                "  <circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"{r:.1}\" fill=\"{fill}\" fill-opacity=\"0.28\" stroke=\"{fill}\" stroke-width=\"2.8\"{dash_attr}/>\n"
            ));
        }
        for (i, node) in spec.nodes.iter().take(2).enumerate() {
            let lx = if i == 0 {
                cx - dx - r * 0.34
            } else {
                cx + dx + r * 0.34
            };
            let fill = spec.palette.fill_for(i);
            push_wrapped_text(
                svg,
                &node.title,
                lx,
                cy - 22.0,
                16,
                2,
                14.0,
                17.0,
                fill,
                "700",
                "middle",
            );
            let detail = node
                .subtitle
                .clone()
                .unwrap_or_else(|| node.bullets.join(" • "));
            if !detail.is_empty() {
                push_wrapped_text(
                    svg,
                    &detail,
                    lx,
                    cy + 20.0,
                    18,
                    3,
                    11.0,
                    14.0,
                    "#1E293B",
                    "400",
                    "middle",
                );
            }
        }
        let overlap = spec
            .venn_intersection_label
            .as_deref()
            .unwrap_or("Consensus");
        push_wrapped_text(
            svg, overlap, cx, cy, 12, 3, 12.5, 15.0, "#0F172A", "700", "middle",
        );
    } else {
        let r = (w.min(h) * 0.27).min(132.0);
        let offset = r * 0.56;
        let centers = [
            (cx, cy - offset * 0.85),
            (cx - offset * 0.95, cy + offset * 0.62),
            (cx + offset * 0.95, cy + offset * 0.62),
        ];
        for (i, &(x, y)) in centers.iter().enumerate() {
            let fill = spec.palette.fill_for(i);
            let dash = spec.palette.stroke_dash_for(i);
            let dash_attr = if dash.is_empty() {
                String::new()
            } else {
                format!(" stroke-dasharray=\"{dash}\"")
            };
            svg.push_str(&format!(
                "  <circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"{r:.1}\" fill=\"{fill}\" fill-opacity=\"0.26\" stroke=\"{fill}\" stroke-width=\"2.6\"{dash_attr}/>\n"
            ));
        }
        let label_pos = [
            (cx, cy - offset * 1.45),
            (cx - offset * 1.42, cy + offset * 0.88),
            (cx + offset * 1.42, cy + offset * 0.88),
        ];
        for (i, node) in spec.nodes.iter().take(3).enumerate() {
            let (lx, ly) = label_pos[i];
            let fill = spec.palette.fill_for(i);
            push_wrapped_text(
                svg,
                &node.title,
                lx,
                ly - 10.0,
                15,
                2,
                13.0,
                15.5,
                fill,
                "700",
                "middle",
            );
            let detail = node
                .subtitle
                .clone()
                .unwrap_or_else(|| node.bullets.join(" • "));
            if !detail.is_empty() {
                push_wrapped_text(
                    svg,
                    &detail,
                    lx,
                    ly + 18.0,
                    16,
                    2,
                    10.5,
                    13.0,
                    "#1E293B",
                    "400",
                    "middle",
                );
            }
        }
        let overlap = spec
            .venn_intersection_label
            .as_deref()
            .unwrap_or("3-Way Core");
        push_wrapped_text(
            svg,
            overlap,
            cx,
            cy + 8.0,
            11,
            2,
            11.5,
            14.0,
            "#0F172A",
            "700",
            "middle",
        );
    }
}

// --- Layout 6: Matrix2x2 ---
fn render_matrix_2x2(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let left = 84.0;
    let top = 84.0;
    let right = w - 36.0;
    let bottom = h - 46.0;
    let gap = 14.0;
    let cell_w = (right - left - gap) / 2.0;
    let cell_h = (bottom - top - gap) / 2.0;

    let (x_axis, y_axis) = spec.matrix_axes.clone().unwrap_or_else(|| {
        (
            "Horizontal Dimension →".into(),
            "Vertical Dimension ↑".into(),
        )
    });

    svg.push_str(&format!(
        "  <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"12.5\" font-weight=\"700\" fill=\"#334155\">{}</text>\n",
        (left + right) / 2.0,
        top - 14.0,
        xml_escape(&x_axis)
    ));
    let mid_y = (top + bottom) / 2.0;
    svg.push_str(&format!(
        "  <text x=\"34.0\" y=\"{mid_y:.1}\" text-anchor=\"middle\" font-size=\"12.5\" font-weight=\"700\" fill=\"#334155\" transform=\"rotate(-90 34.0 {mid_y:.1})\">{}</text>\n",
        xml_escape(&y_axis)
    ));

    for idx in 0..4 {
        let col = idx % 2;
        let row = idx / 2;
        let x = left + col as f64 * (cell_w + gap);
        let y = top + row as f64 * (cell_h + gap);
        let fill = spec.palette.fill_for(idx);
        let tint = spec.palette.soft_tint_for(idx);
        let dash = spec.palette.stroke_dash_for(idx);
        let dash_attr = if dash.is_empty() {
            String::new()
        } else {
            format!(" stroke-dasharray=\"{dash}\"")
        };

        svg.push_str(&format!(
            "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{cell_w:.1}\" height=\"{cell_h:.1}\" rx=\"10\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"2\"{dash_attr}/>\n"
        ));
        svg.push_str(&format!(
            "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{cell_w:.1}\" height=\"36\" rx=\"10\" fill=\"{fill}\"/>\n"
        ));

        if let Some(node) = spec.nodes.get(idx) {
            push_wrapped_text(
                svg,
                &node.title,
                x + cell_w / 2.0,
                y + 18.0,
                ((cell_w - 20.0) / 7.5).max(12.0) as usize,
                1,
                13.0,
                15.0,
                "#FFFFFF",
                "700",
                "middle",
            );
            let mut cy = y + 58.0;
            let chars = ((cell_w - 28.0) / 6.8).max(14.0) as usize;
            if let Some(ref sub) = node.subtitle {
                push_wrapped_text(
                    svg,
                    sub,
                    x + 16.0,
                    cy,
                    chars,
                    2,
                    12.0,
                    15.0,
                    "#0F172A",
                    "600",
                    "start",
                );
                cy += 36.0;
            }
            for b in node.bullets.iter().take(4) {
                let line = format!("• {b}");
                push_wrapped_text(
                    svg,
                    &line,
                    x + 16.0,
                    cy,
                    chars,
                    2,
                    11.5,
                    14.0,
                    "#334155",
                    "400",
                    "start",
                );
                cy += 28.0;
            }
        }
    }
}

// --- Layout 7: RadialHub ---
fn render_radial_hub(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let cx = w / 2.0;
    let cy = h / 2.0 + 10.0;
    let hub_r = 68.0;
    let orbit_rx = (w * 0.34).min(310.0);
    let orbit_ry = (h * 0.34).min(170.0);

    let (hub_title, satellites): (&str, &[SmartArtNode]) = if spec.nodes.len() >= 2 {
        (&spec.nodes[0].title, &spec.nodes[1..])
    } else {
        (
            if spec.title.is_empty() {
                "Core Hub"
            } else {
                &spec.title
            },
            &spec.nodes[..],
        )
    };
    let sat_count = satellites.len().clamp(1, 8);
    let card_w = 166.0;
    let card_h = 66.0;

    // Spokes first so hub & cards sit cleanly above lines.
    for i in 0..sat_count {
        let ang = -PI / 2.0 + 2.0 * PI * i as f64 / sat_count as f64;
        let sx = cx + orbit_rx * ang.cos();
        let sy = cy + orbit_ry * ang.sin();
        let fill = spec.palette.fill_for(i + 1);
        svg.push_str(&format!(
            "  <line x1=\"{cx:.1}\" y1=\"{cy:.1}\" x2=\"{sx:.1}\" y2=\"{sy:.1}\" stroke=\"{fill}\" stroke-width=\"2.4\"/>\n"
        ));
    }

    // Center hub circle.
    let hub_fill = spec.palette.fill_for(0);
    svg.push_str(&format!(
        "  <circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{hub_r:.1}\" fill=\"{hub_fill}\" stroke=\"#FFFFFF\" stroke-width=\"3\"/>\n"
    ));
    push_wrapped_text(
        svg, hub_title, cx, cy, 14, 3, 13.5, 16.0, "#FFFFFF", "700", "middle",
    );

    // Satellite cards.
    for (i, sat) in satellites.iter().take(sat_count).enumerate() {
        let ang = -PI / 2.0 + 2.0 * PI * i as f64 / sat_count as f64;
        let sx = cx + orbit_rx * ang.cos();
        let sy = cy + orbit_ry * ang.sin();
        let fill = spec.palette.fill_for(i + 1);
        let tint = spec.palette.soft_tint_for(i + 1);
        svg.push_str(&format!(
            "  <rect x=\"{:.1}\" y=\"{:.1}\" width=\"{card_w:.1}\" height=\"{card_h:.1}\" rx=\"10\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"2\"/>\n",
            sx - card_w / 2.0,
            sy - card_h / 2.0
        ));
        push_wrapped_text(
            svg,
            &sat.title,
            sx,
            if sat.subtitle.is_some() {
                sy - 11.0
            } else {
                sy
            },
            20,
            2,
            12.0,
            14.5,
            fill,
            "700",
            "middle",
        );
        if let Some(ref sub) = sat.subtitle {
            push_wrapped_text(
                svg,
                sub,
                sx,
                sy + 15.0,
                22,
                2,
                10.5,
                12.5,
                "#334155",
                "400",
                "middle",
            );
        }
    }
}

// --- Layout 8: ConcentricTarget ---
fn render_concentric_target(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(1, 6);
    let cx = w * 0.30;
    let cy = h / 2.0 + 12.0;
    let max_r = (w * 0.24).min(h * 0.38).min(185.0);
    let min_r = 40.0;

    // Draw outer rings first down to innermost core (index 0 = core, index n-1 = outermost).
    for rev in (0..n).rev() {
        let frac = if n == 1 {
            1.0
        } else {
            rev as f64 / (n - 1) as f64
        };
        let r = min_r + (max_r - min_r) * frac;
        let fill = spec.palette.fill_for(rev);
        let opacity = 0.22 + 0.12 * ((n - rev) as f64);
        svg.push_str(&format!(
            "  <circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{r:.1}\" fill=\"{fill}\" fill-opacity=\"{op:.2}\" stroke=\"{fill}\" stroke-width=\"2.2\"/>\n",
            op = opacity.min(0.92)
        ));
    }

    // Callout leader cards cleanly stacked on the right (zero label collision).
    let list_top = 74.0;
    let list_bot = h - 50.0;
    let gap = 10.0;
    let card_h = ((list_bot - list_top) - gap * (n.saturating_sub(1) as f64)) / n as f64;
    let card_x = w * 0.57;
    let card_w = w - card_x - 30.0;

    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let frac = if n == 1 {
            1.0
        } else {
            i as f64 / (n - 1) as f64
        };
        let r = min_r + (max_r - min_r) * frac;
        let card_y = list_top + i as f64 * (card_h + gap);
        let card_mid_y = card_y + card_h / 2.0;
        let fill = spec.palette.fill_for(i);
        let tint = spec.palette.soft_tint_for(i);

        // Anchor point on the right hemisphere of ring i.
        let ring_x = cx + r * 0.88;
        let ring_y = cy + ((i as f64 - (n as f64 - 1.0) / 2.0) * 18.0).clamp(-r * 0.55, r * 0.55);
        svg.push_str(&format!(
            "  <circle cx=\"{ring_x:.1}\" cy=\"{ring_y:.1}\" r=\"4\" fill=\"{fill}\"/>\n"
        ));
        svg.push_str(&format!(
            "  <polyline points=\"{ring_x:.1},{ring_y:.1} {:.1},{card_mid_y:.1} {card_x:.1},{card_mid_y:.1}\" fill=\"none\" stroke=\"{fill}\" stroke-width=\"1.8\"/>\n",
            card_x - 24.0
        ));
        svg.push_str(&format!(
            "  <rect x=\"{card_x:.1}\" y=\"{card_y:.1}\" width=\"{card_w:.1}\" height=\"{card_h:.1}\" rx=\"8\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"1.6\"/>\n"
        ));

        let label = match &node.subtitle {
            Some(sub) => format!("Ring {} — {}: {sub}", i + 1, node.title),
            None => format!("Ring {} — {}", i + 1, node.title),
        };
        push_wrapped_text(
            svg,
            &label,
            card_x + 14.0,
            card_mid_y,
            ((card_w - 26.0) / 6.8).max(16.0) as usize,
            3,
            12.0,
            14.5,
            "#0F172A",
            "600",
            "start",
        );
    }
}

// --- Layout 9: PillarCards ---
fn render_pillar_cards(spec: &SmartArtSpec, w: f64, h: f64, svg: &mut String) {
    let n = spec.nodes.len().clamp(1, 6);
    let pad_x = 34.0;
    let gap = 14.0;
    let col_w = (w - 2.0 * pad_x - gap * (n.saturating_sub(1) as f64)) / n as f64;
    let col_top = 66.0;
    let col_bot = h - 38.0;
    let col_h = (col_bot - col_top).max(160.0);

    for (i, node) in spec.nodes.iter().take(n).enumerate() {
        let x = pad_x + i as f64 * (col_w + gap);
        let fill = spec.palette.fill_for(i);
        let tint = spec.palette.soft_tint_for(i);
        let dash = spec.palette.stroke_dash_for(i);
        let dash_attr = if dash.is_empty() {
            String::new()
        } else {
            format!(" stroke-dasharray=\"{dash}\"")
        };

        // Pillar shaft card.
        svg.push_str(&format!(
            "  <rect x=\"{x:.1}\" y=\"{col_top:.1}\" width=\"{col_w:.1}\" height=\"{col_h:.1}\" rx=\"8\" fill=\"{tint}\" stroke=\"{fill}\" stroke-width=\"1.8\"{dash_attr}/>\n"
        ));
        // Pillar capital cap.
        svg.push_str(&format!(
            "  <rect x=\"{x:.1}\" y=\"{col_top:.1}\" width=\"{col_w:.1}\" height=\"54\" rx=\"8\" fill=\"{fill}\"/>\n"
        ));
        push_wrapped_text(
            svg,
            &node.title,
            x + col_w / 2.0,
            col_top + 27.0,
            ((col_w - 18.0) / 7.5).max(10.0) as usize,
            2,
            13.0,
            15.5,
            "#FFFFFF",
            "700",
            "middle",
        );

        let mut cy = col_top + 78.0;
        let chars = ((col_w - 22.0) / 6.8).max(10.0) as usize;
        if let Some(ref sub) = node.subtitle {
            let sub_lines = wrap_text(sub, chars, 10).len();
            push_wrapped_text(
                svg,
                sub,
                x + 12.0,
                cy + (sub_lines.saturating_sub(1) as f64) * 7.2,
                chars,
                10,
                11.5,
                15.0,
                "#0F172A",
                "600",
                "start",
            );
            cy += (sub_lines as f64) * 16.0 + 14.0;
        }
        for b in node.bullets.iter().take(6) {
            let line = format!("• {b}");
            let b_lines = wrap_text(&line, chars, 4).len();
            push_wrapped_text(
                svg,
                &line,
                x + 12.0,
                cy + (b_lines.saturating_sub(1) as f64) * 6.8,
                chars,
                4,
                11.0,
                14.0,
                "#334155",
                "400",
                "start",
            );
            cy += (b_lines as f64) * 15.0 + 10.0;
        }
    }

    // Subtle divider line instead of hardcoded corporate placeholder text.
    let base_y = col_top + col_h + 10.0;
    svg.push_str(&format!(
        "  <line x1=\"{pad_x:.1}\" y1=\"{base_y:.1}\" x2=\"{:.1}\" y2=\"{base_y:.1}\" stroke=\"#CBD5E1\" stroke-width=\"1.5\"/>\n",
        w - pad_x
    ));
}

fn validate_figure_label(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid FlowSketch figure_label '{raw}': must match [A-Za-z0-9:_-]+"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_latex_image_path(raw: &str) -> Result<String> {
    if raw.chars().any(char::is_control) {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX image_path '{raw}': control characters forbidden"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| {
            matches!(
                c,
                '\\' | '{' | '}' | '%' | '$' | '#' | '~' | '^' | '&' | '[' | ']' | '"' | '\''
            )
        })
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid LaTeX image_path '{raw}': unsafe TeX metacharacter or traversal sequence"
        )));
    }
    Ok(trimmed.to_string())
}

fn escape_basic_latex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '%' => out.push_str("\\%"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '_' => out.push_str("\\_"),
            '$' => out.push_str("\\$"),
            '~' => out.push_str("\\textasciitilde{}"),
            '^' => out.push_str("\\textasciicircum{}"),
            '\r' => {}
            '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_latex_opt_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 12);
    for ch in escape_basic_latex(s).chars() {
        match ch {
            ']' => out.push_str("{]}"),
            '[' => out.push_str("{[}"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    fn sample_nodes() -> Vec<SmartArtNode> {
        vec![
            SmartArtNode::new("Cohort QC")
                .with_subtitle("505 exomes screened")
                .with_bullets(vec!["Coverage uniformity".into(), "Sex concordance".into()]),
            SmartArtNode::new("Multi-Caller Ensemble")
                .with_subtitle("8 orthogonal callers")
                .with_bullets(vec![
                    "Read-depth & assembly".into(),
                    "Consensus clustering".into(),
                ]),
            SmartArtNode::new("ML Prioritisation")
                .with_subtitle("Calibrated gradient trees")
                .with_bullets(vec!["GroupKFold CV".into(), "Prior-shift guard".into()]),
            SmartArtNode::new("Clinical Sign-Out")
                .with_subtitle("ACMG / ClinGen tiers")
                .with_bullets(vec![
                    "Trio inheritance".into(),
                    "Orthogonal validation".into(),
                ]),
        ]
    }

    #[test]
    fn all_nine_smartart_layouts_render_well_formed_svg() {
        assert_eq!(SmartArtLayout::ALL.len(), 9);
        for (idx, layout) in SmartArtLayout::ALL.iter().enumerate() {
            let mut spec = SmartArtSpec::new(*layout, format!("Test {:?}", layout), sample_nodes());
            spec.palette = SmartArtPalette::ALL[idx % SmartArtPalette::ALL.len()];
            spec.metadata = SmartArtMetadata {
                short_lof_title: format!("Short LOF {}", layout.as_str()),
                full_caption: format!("Full publication caption for {}.", layout.as_str()),
                figure_label: Some(format!("fig:{}", layout.as_str())),
            };
            let out = render_smartart(&spec).expect("layout render must succeed");
            validate_well_formed_xml(&out.svg)
                .unwrap_or_else(|e| panic!("invalid SVG for {:?}: {e}", layout));
            assert!(out.svg.contains("<svg "));
            assert!(out
                .svg
                .contains(&format!("<title>Short LOF {}</title>", layout.as_str())));
            assert!(out.svg.contains(&format!(
                "<desc>Full publication caption for {}.</desc>",
                layout.as_str()
            )));
            let latex = out.to_latex_figure("figures/smartart.pdf");
            assert!(latex.contains("\\caption[Short LOF "));
            assert!(latex.contains("\\label{fig:"));
        }
    }

    #[test]
    fn venn_supports_both_two_set_and_three_set_modes() {
        let two_spec = SmartArtSpec::new(
            SmartArtLayout::VennDiagram,
            "2-Set Caller Overlap",
            vec![
                SmartArtNode::new("Read-Depth").with_subtitle("Exon coverage"),
                SmartArtNode::new("Split-Read").with_subtitle("Breakpoint assembly"),
            ],
        );
        let two_out = render_smartart(&two_spec).unwrap();
        validate_well_formed_xml(&two_out.svg).unwrap();
        assert_eq!(two_out.svg.matches("<circle ").count(), 2);

        let three_spec = SmartArtSpec::new(
            SmartArtLayout::VennDiagram,
            "3-Set Cohort Intersection",
            vec![
                SmartArtNode::new("Set A"),
                SmartArtNode::new("Set B"),
                SmartArtNode::new("Set C"),
            ],
        );
        let three_out = render_smartart(&three_spec).unwrap();
        validate_well_formed_xml(&three_out.svg).unwrap();
        assert_eq!(three_out.svg.matches("<circle ").count(), 3);
    }

    #[test]
    fn markdown_outline_parser_and_xss_xml_escaping_hold() {
        let md = "\
# Clinical Filtering <script>alert(1)</script>
@layout: inverted_funnel
@palette: clinical_navy
@short_title: Variant Attrition Cascade
@caption: Sequential variant filtering from raw calls & quality gates to confirmed findings.
@label: fig:attrition
- Raw Ensemble Calls: 12,400 events
  - Includes <unfiltered> calls & \"quoted\" tags
- Rare Cohort Filter: 412 events
- Pathogenic Sign-Out: 28 events
";
        let spec = parse_smartart_outline(md).unwrap();
        assert_eq!(spec.layout, SmartArtLayout::InvertedFunnel);
        assert_eq!(spec.palette, SmartArtPalette::ClinicalNavy);
        assert_eq!(spec.nodes.len(), 3);
        assert_eq!(spec.metadata.short_lof_title, "Variant Attrition Cascade");

        let out = render_smartart(&spec).unwrap();
        validate_well_formed_xml(&out.svg).unwrap();
        assert!(!out.svg.contains("<script>"));
        assert!(out.svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(out.svg.contains("&amp;"));
    }

    #[test]
    fn all_four_palettes_and_text_wrapping_work() {
        assert_eq!(SmartArtPalette::ALL.len(), 4);
        for pal in SmartArtPalette::ALL {
            assert_eq!(SmartArtPalette::parse(pal.as_str()).unwrap(), pal);
            assert_eq!(pal.colors().len(), 6);
        }
        let wrapped = wrap_text(
            "Multi-caller copy number variant prioritisation pipeline",
            16,
            4,
        );
        assert!(wrapped.len() >= 3);
        assert!(wrapped.iter().all(|l| l.chars().count() <= 16));
    }

    #[test]
    fn rt1_smartart_blocks_latex_injection_in_label_image_path_and_short_title() {
        // 1. Malicious @label in outline is rejected immediately by parse_smartart_outline.
        let bad_md = "\
# Diagram
@label: fig:x}\\write18{canary}\\iffalse{
- Step A
- Step B
";
        assert!(matches!(
            parse_smartart_outline(bad_md),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // 2. Malicious figure_label passed programmatically is rejected by render_smartart.
        let mut bad_spec =
            SmartArtSpec::new(SmartArtLayout::ChevronProcess, "Test", sample_nodes());
        bad_spec.metadata.figure_label = Some(r"fig:a}\immediate\write18{pwn}".into());
        assert!(matches!(
            render_smartart(&bad_spec),
            Err(HeyHoError::InvalidFormat(_))
        ));

        // 3. Even a manually constructed SmartArtOutput neutralizes label, image_path, and `]` in short_lof_title.
        let hostile_out = SmartArtOutput {
            layout: SmartArtLayout::ChevronProcess,
            palette: SmartArtPalette::OkabeIto,
            svg: "<svg xmlns=\"http://www.w3.org/2000/svg\"/>".into(),
            metadata: SmartArtMetadata {
                short_lof_title: r"Short]\write18{canary}[Title".into(),
                full_caption: "Safe caption.".into(),
                figure_label: Some(r"fig:a}\write18{canary}".into()),
            },
        };
        let latex = hostile_out.to_latex_figure(r"fig.pdf}\write18{canary}\iffalse{");
        assert!(!latex.contains(r"\write18"));
        assert!(
            latex.contains(r"\includegraphics[width=\linewidth]{figures/flowsketch_smartart.pdf}")
        );
        assert!(latex.contains(r"\label{fig:flowsketch_smartart}"));
        assert!(latex.contains(r"\caption[Short{]}\textbackslash{}write18\{canary\}{[}Title]"));

        // 4. Fallible checked helper explicitly rejects traversal / TeX metacharacters / control chars.
        for bad_path in [
            r"fig.pdf}\write18{id}",
            "../secret.pdf",
            "fig%comment.pdf",
            "fig$math.pdf",
            "fig#1.pdf",
            "fig\n.pdf",
        ] {
            assert!(matches!(
                hostile_out.to_latex_figure_checked(bad_path),
                Err(HeyHoError::InvalidFormat(_))
            ));
        }
    }
}
